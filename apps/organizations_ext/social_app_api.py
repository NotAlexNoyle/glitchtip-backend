"""
Organization-managed single sign-on.

Lets organization managers configure their own OpenID Connect provider
(Okta, Entra ID, Auth0, Keycloak, Google Workspace, ...) without instance
admin access. The created SocialApp is linked to the organization through
OrganizationSocialApp, which both auto-joins users who authenticate with it
(see apps.users.signals) and, when non-public, keeps it off the instance-wide
login page in favor of the organization's own login page.
"""

import re
import secrets
from ipaddress import ip_address
from urllib.parse import urlsplit

from allauth.socialaccount.models import SocialApp
from asgiref.sync import sync_to_async
from django.db import transaction
from django.db.models import QuerySet
from django.shortcuts import aget_object_or_404
from ninja import Router, Status
from ninja.errors import HttpError
from yarl import URL

from glitchtip.api.permissions import OrgScopedHttpRequest, org_scoped
from glitchtip.url_validation import is_ip_blocked

from .constants import OrganizationUserRole
from .models import Organization, OrganizationSocialApp
from .queryset_utils import annotate_actor_role
from .schema import (
    OrganizationSocialAppIn,
    OrganizationSocialAppSchema,
    OrganizationSocialAppUpdateIn,
)
from .utils import organization_can_customize_sso

router = Router()

MAX_SOCIAL_APPS_PER_ORGANIZATION = 10

# Preconfigured brands: identity providers that speak OIDC and have a fixed,
# well-known issuer, so org managers only supply a client id and secret.
PRECONFIGURED_SERVER_URLS = {
    "google": "https://accounts.google.com",
}

"""
GET /api/0/organizations/{organization_slug}/social-apps/
POST /api/0/organizations/{organization_slug}/social-apps/
PUT /api/0/organizations/{organization_slug}/social-apps/{social_app_id}/
DELETE /api/0/organizations/{organization_slug}/social-apps/{social_app_id}/
"""


WELL_KNOWN_PATH = "/.well-known/openid-configuration"


def normalize_server_url(url: str) -> str:
    """
    The URL as it will be requested: yarl, which aiohttp uses, resolves dots and
    escaped letters in the path. Raises ValueError for one it can't parse.
    """
    return str(URL(url.strip().rstrip("/"))).rstrip("/")


def is_same_issuer(url: str, other: str) -> bool:
    try:
        issuers = {
            normalize_server_url(u).removesuffix(WELL_KNOWN_PATH) for u in (url, other)
        }
    except ValueError:
        return url == other
    return len(issuers) == 1


def validate_server_url(url: str) -> str:
    """
    Sanity-check an org-supplied OIDC issuer / discovery URL.

    Fast feedback only, NOT the SSRF control: a public hostname may still
    resolve to a private address, and the discovery document's endpoints are
    attacker-chosen. The real enforcement is connection-time blocking of
    non-public destinations (SOCIAL_AUTH_BLOCK_PRIVATE_IPS, on by default
    whenever non-admin org managers can exist).
    """
    url = url.strip()
    # A lookalike letter would pass for a trusted issuer when an admin approves
    # it. International domains work in their xn-- form.
    if not re.fullmatch(r"[!-~]+", url):
        raise HttpError(400, "Server URL must contain only plain ASCII characters")
    try:
        url = normalize_server_url(url)
        parts = urlsplit(url)
    except ValueError:
        raise HttpError(400, "Server URL is not valid")
    if parts.scheme != "https" or not parts.hostname:
        raise HttpError(400, "Server URL must be an https:// URL")
    if "@" in parts.netloc:
        raise HttpError(400, "Server URL must not contain credentials")
    # allauth appends the well-known path unless the URL has one, so either of
    # these could make it fetch something other than what it looks like.
    if "?" in url or "#" in url:
        raise HttpError(400, "Server URL must not contain a query or fragment")
    if "/.well-known/" in url and not url.endswith(WELL_KNOWN_PATH):
        raise HttpError(400, f"Server URL must end with {WELL_KNOWN_PATH}")
    hostname = parts.hostname
    try:
        ip = ip_address(hostname)
    except ValueError:
        if "." not in hostname or hostname.endswith((".localhost", ".internal")):
            raise HttpError(400, "Server URL must be a public hostname")
    else:
        if is_ip_blocked(str(ip)):
            raise HttpError(400, "Server URL must be a public address")
    return url


def get_social_apps_queryset(organization: Organization):
    return (
        SocialApp.objects.filter(organizationsocialapp__organization=organization)
        .select_related("organizationsocialapp__organization")
        .order_by("name")
    )


async def generate_provider_id(organization: Organization) -> str:
    """
    Unique SocialApp.provider_id, which becomes part of the OIDC callback URL
    registered at the IdP — readable, instance-unique, and never regenerated
    for the app's lifetime.
    """
    for _ in range(10):
        provider_id = f"{organization.slug[:150]}-{secrets.token_hex(3)}"
        if not await SocialApp.objects.filter(provider_id=provider_id).aexists():
            return provider_id
    raise HttpError(500, "Unable to generate a unique provider id")


@sync_to_async
def create_linked_social_app(
    organization: Organization, provider_id: str, payload, app_settings: dict
) -> SocialApp:
    """
    Create a SocialApp and its organization link as one unit.

    Both rows must land together: a SocialApp with no OrganizationSocialApp is
    indistinguishable from an instance-wide app, so a half-finished create would
    leave the organization's provider listed on the instance-wide login page.

    Sync because the transaction has to span allauth's SocialApp, which cannot
    carry an async manager. async_atomic() covers async_connections, while
    Django's native acreate() runs on the sync connection, so it would not
    actually enclose these writes. Nothing awaits inside, so the transaction
    opens and closes within this one thread-sensitive call.

    is_public and is_approved are deliberately not settable here: listing a
    sign-in option on the instance-wide login page, and trusting a provider to
    say who someone is, are server-level decisions made in Django admin.
    """
    with transaction.atomic():
        social_app = SocialApp.objects.create(
            provider="openid_connect",
            provider_id=provider_id,
            name=payload.name,
            client_id=payload.client_id,
            secret=payload.client_secret,
            settings=app_settings,
        )
        OrganizationSocialApp.objects.create(
            organization=organization, social_app=social_app
        )
    return social_app


@sync_to_async
def save_linked_social_app(social_app_id: int, payload) -> None:
    """Apply an update, withdrawing the approval if the issuer changes."""
    with transaction.atomic():
        # Django admin takes the same lock to approve, so an approval can't
        # land on an issuer that is being replaced.
        link = OrganizationSocialApp.objects.select_for_update().get(
            social_app_id=social_app_id
        )
        social_app = SocialApp.objects.get(pk=social_app_id)
        app_settings = social_app.settings or {}
        social_app.name = payload.name
        social_app.client_id = payload.client_id
        if app_settings.get("brand") in PRECONFIGURED_SERVER_URLS:
            pass  # The issuer of a preconfigured brand is fixed
        elif not payload.server_url:
            raise HttpError(400, "Server URL is required")
        elif not is_same_issuer(
            payload.server_url, app_settings.get("server_url") or ""
        ):
            server_url = validate_server_url(payload.server_url)
            # The token exchange sends the secret to whatever host is set here.
            if not payload.client_secret:
                raise HttpError(
                    400, "Enter the client secret again to change the server URL"
                )
            link.withdraw_approval(social_app)
            link.save(update_fields=["is_approved", "previous_issuer"])
            social_app.settings = {**app_settings, "server_url": server_url}
        if payload.client_secret:
            social_app.secret = payload.client_secret
        social_app.save(update_fields=["name", "client_id", "secret", "settings"])


@router.get(
    "organizations/{slug:organization_id_or_slug}/social-apps/",
    response=list[OrganizationSocialAppSchema],
    by_alias=True,
)
@org_scoped(["org:read", "org:write", "org:admin"], Organization)
async def list_organization_social_apps(
    request: OrgScopedHttpRequest,
    qs: QuerySet[Organization],
    organization_id_or_slug: str,
):
    # Tokens need only org:read here, but the caller must still be a manager,
    # which no scope list expresses.
    organization = await aget_object_or_404(
        annotate_actor_role(qs, request.auth.user_id, "pk")
    )
    if organization.actor_role < OrganizationUserRole.MANAGER:
        raise HttpError(403, "forbidden")
    return [app async for app in get_social_apps_queryset(organization)]


@router.post(
    "organizations/{slug:organization_id_or_slug}/social-apps/",
    response={201: OrganizationSocialAppSchema},
    by_alias=True,
)
@org_scoped(["org:write", "org:admin"], Organization)
async def create_organization_social_app(
    request: OrgScopedHttpRequest,
    qs: QuerySet[Organization],
    organization_id_or_slug: str,
    payload: OrganizationSocialAppIn,
):
    organization = await aget_object_or_404(qs)
    if not await organization_can_customize_sso(organization):
        raise HttpError(403, "Custom SSO is not included in your plan")
    if (
        await OrganizationSocialApp.objects.filter(organization=organization).acount()
        >= MAX_SOCIAL_APPS_PER_ORGANIZATION
    ):
        raise HttpError(400, "Maximum number of SSO providers reached")
    app_settings = {}
    if preconfigured_url := PRECONFIGURED_SERVER_URLS.get(payload.provider):
        app_settings["server_url"] = preconfigured_url
        app_settings["brand"] = payload.provider
    elif payload.server_url:
        app_settings["server_url"] = validate_server_url(payload.server_url)
    else:
        raise HttpError(400, "Server URL is required")
    social_app = await create_linked_social_app(
        organization,
        provider_id=await generate_provider_id(organization),
        payload=payload,
        app_settings=app_settings,
    )
    return Status(
        201, await get_social_apps_queryset(organization).aget(id=social_app.id)
    )


@router.put(
    "organizations/{slug:organization_id_or_slug}/social-apps/{int:social_app_id}/",
    response=OrganizationSocialAppSchema,
    by_alias=True,
)
@org_scoped(["org:write", "org:admin"], Organization)
async def update_organization_social_app(
    request: OrgScopedHttpRequest,
    qs: QuerySet[Organization],
    organization_id_or_slug: str,
    social_app_id: int,
    payload: OrganizationSocialAppUpdateIn,
):
    organization = await aget_object_or_404(qs)
    social_app = await aget_object_or_404(
        get_social_apps_queryset(organization), id=social_app_id
    )
    if social_app.provider != "openid_connect":
        raise HttpError(400, "Only OpenID Connect apps can be edited with this API")
    await save_linked_social_app(social_app.pk, payload)
    return await get_social_apps_queryset(organization).aget(pk=social_app.pk)


@router.delete(
    "organizations/{slug:organization_id_or_slug}/social-apps/{int:social_app_id}/",
    response={204: None},
)
@org_scoped(["org:write", "org:admin"], Organization)
async def delete_organization_social_app(
    request: OrgScopedHttpRequest,
    qs: QuerySet[Organization],
    organization_id_or_slug: str,
    social_app_id: int,
):
    organization = await aget_object_or_404(qs)
    social_app = await aget_object_or_404(
        get_social_apps_queryset(organization), id=social_app_id
    )
    # Cascades to OrganizationSocialApp. The users themselves remain.
    await social_app.adelete()
    return Status(204, None)
