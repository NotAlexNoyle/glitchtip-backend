import logging

from allauth.account.internal.flows.login import record_authentication
from allauth.socialaccount import app_settings as socialaccount_app_settings
from allauth.socialaccount.models import SocialAccount, SocialApp
from allauth_async.account.adapter import AsyncDefaultAccountAdapter
from allauth_async.account.internal.flows.login import arecord_authentication
from allauth_async.socialaccount.adapter import AsyncDefaultSocialAccountAdapter
from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db.models import Q

from apps.organizations_ext.models import OrganizationSocialApp, get_app_fingerprint
from apps.users.utils import (
    ais_social_apps_user_registration_open,
    ais_user_registration_open,
    is_social_apps_user_registration_open,
    is_user_registration_open,
    org_social_apps_for_login,
)
from glitchtip.email import GlitchTipEmail

logger = logging.getLogger(__name__)


class CustomSocialAccountAdapter(AsyncDefaultSocialAccountAdapter):
    # An organization-linked social app is an implicit invitation: proving
    # identity at the organization's IdP is what grants membership (see
    # apps.users.signals.add_user_to_socialapp_organization), so account
    # creation stays possible even when open social signup is disabled.
    #
    # The check in apre_social_login is repeated here because a signup waiting
    # for an email address resumes from the session, without going through it.
    def is_open_for_signup(self, request, sociallogin):
        # Sync logins refuse organization providers, see pre_social_login.
        return (
            not self._is_org_provider(sociallogin)
            and is_social_apps_user_registration_open()
        )

    async def ais_open_for_signup(self, request, sociallogin):
        return not await self._is_blocked(sociallogin) and (
            await ais_social_apps_user_registration_open()
            or await org_social_apps_for_login(sociallogin).aexists()
        )

    # Only the sync views described under get_requests_session reach this one.
    # They accept a token issued to a client the organization's manager chose,
    # possibly on another site, so refuse organization providers entirely.
    def pre_social_login(self, request, sociallogin):
        if self._is_org_provider(sociallogin):
            raise PermissionDenied

    def _is_org_provider(self, sociallogin):
        # An app that is gone counts: it was deleted during this login, and its
        # link with it. Apps without a pk come from settings.
        pk = sociallogin.provider.app.pk
        return (
            pk is not None
            and not SocialApp.objects.filter(
                pk=pk, organizationsocialapp__isnull=True
            ).exists()
        )

    # Runs before every other login, signup and connect. allauth turns the
    # exception into an error on the login page.
    async def apre_social_login(self, request, sociallogin):
        if await self._is_blocked(sociallogin):
            raise PermissionDenied

    async def aget_app(self, request, provider, client_id=None):
        # allauth loads the app several times during a callback, between slow
        # requests to the issuer. One copy keeps the secret, the issuer it is
        # sent to and what _is_blocked checks from belonging to different ones.
        if request is None:
            return await super().aget_app(request, provider, client_id)
        loaded = request.__dict__.setdefault("_social_apps", {})
        key = (provider, client_id)
        if key not in loaded:
            loaded[key] = await super().aget_app(request, provider, client_id)
        return loaded[key]

    async def _is_blocked(self, sociallogin):
        app = sociallogin.provider.app
        # Kept with a login that waits in the session, for an email address or a
        # second factor. It then resumes with the app as it is by that time.
        fingerprint = get_app_fingerprint(app)
        is_replaced = sociallogin.state.setdefault("app", fingerprint) != fingerprint
        unusable = Q(is_approved=False)
        if settings.BILLING_ENABLED:
            unusable |= Q(organization__is_deleted=True)
        blocked = (
            is_replaced
            or await OrganizationSocialApp.objects.filter(
                unusable,
                Q(social_app_id=app.pk)
                # A resumed signup may carry a different app with the same client_id
                | Q(
                    social_app__provider_id=sociallogin.account.provider,
                    social_app__client_id=app.client_id,
                ),
            ).aexists()
        )
        # The approval must be for the issuer that vouched for this user, not one
        # that replaced it since. Deleting an app also deletes the link that would
        # block it. One query, so that neither can happen halfway.
        if not blocked and app.pk is not None:
            blocked = not await SocialApp.objects.filter(
                Q(organizationsocialapp__isnull=True)
                | Q(organizationsocialapp__is_approved=True),
                pk=app.pk,
                client_id=app.client_id,
                settings=app.settings,
            ).aexists()
        # Loaded before this check. Approving can remove it at the same time, so
        # look after seeing the approval.
        account = sociallogin.account
        if not blocked and account.pk is not None:
            blocked = not await SocialAccount.objects.filter(pk=account.pk).aexists()
        if blocked:
            # The login page only shows a general error.
            logger.warning(
                "Social login through %s refused: not approved, or changed or removed since",
                sociallogin.account.provider,
            )
        return blocked

    # allauth sends these to anonymous visitors, in its config endpoint and in
    # every "not authenticated" response. An organization's provider belongs
    # only on that organization's login page.
    def list_providers(self, request):
        hidden = set(self._unlisted_app_ids())
        return [p for p in super().list_providers(request) if p.app.pk not in hidden]

    async def alist_providers(self, request):
        hidden = {pk async for pk in self._unlisted_app_ids()}
        return [
            p for p in await super().alist_providers(request) if p.app.pk not in hidden
        ]

    def _unlisted_app_ids(self):
        return OrganizationSocialApp.objects.exclude(
            is_public=True, is_approved=True
        ).values_list("social_app_id", flat=True)

    def open_http_session(self):
        # The project-wide session config (User-Agent, PROXY_ENV proxy trust)
        # applies here too. Social-auth calls override the generic 30s timeout with
        # allauth's own REQUESTS_TIMEOUT, the same bound the sync `requests`
        # path used. Organization-managed OIDC providers make these URLs
        # partially user-controlled -- not just the issuer an org manager
        # types, but every endpoint its discovery document lists -- so they
        # get the same connect-time SSRF guard as webhooks and uptime checks.
        import aiohttp

        from glitchtip.ssrf_protection import safe_session

        return safe_session(
            allow_private=not settings.SOCIAL_AUTH_BLOCK_PRIVATE_IPS,
            timeout=aiohttp.ClientTimeout(
                total=socialaccount_app_settings.REQUESTS_TIMEOUT
            ),
        )

    def get_requests_session(self):
        # Only upstream's sync views still reach this: those allauth_async has
        # not twinned. Today that is id_token login -- headless provider/token
        # (any provider) and Google One Tap (accounts/google/login/token/) --
        # which fetches the IdP's discovery document and JWKS. `requests` has
        # no connect-time address check, so with blocking on, refuse rather
        # than let those paths skip the guard open_http_session applies. Both
        # views turn the RequestException into an "invalid token" response;
        # GlitchTip's frontend uses the redirect flow, not id_token login.
        if settings.SOCIAL_AUTH_BLOCK_PRIVATE_IPS:
            import requests

            raise requests.RequestException(
                "Sync social-auth HTTP is disabled while "
                "SOCIAL_AUTH_BLOCK_PRIVATE_IPS is on"
            )
        return super().get_requests_session()


class CustomDefaultAccountAdapter(AsyncDefaultAccountAdapter):
    def send_mail(self, template_prefix, email, context):
        # Single chokepoint for all allauth mail (email confirmation, password
        # reset, MFA notices). When email is disabled, skip without rendering or
        # sending -- callers like the password-reset endpoint still return their
        # normal response, they just don't deliver mail.
        if not settings.EMAIL_ENABLED:
            return
        return super().send_mail(template_prefix, email, context)

    async def asend_mail(self, template_prefix, email, context):
        if not settings.EMAIL_ENABLED:
            return
        return await super().asend_mail(template_prefix, email, context)

    def render_mail(self, template_prefix, email, context, headers=None):
        headers = headers or {}
        default_headers = GlitchTipEmail.get_default_headers()
        for key, value in default_headers.items():
            if key not in headers:
                headers[key] = value
        return super().render_mail(template_prefix, email, context, headers)

    def is_open_for_signup(self, request):
        return is_user_registration_open()

    async def ais_open_for_signup(self, request):
        return await ais_user_registration_open()

    def save_user(self, request, user, form, commit=True):
        # Consider a signup a form of authentication
        user = super().save_user(request, user, form, commit)
        if commit:
            record_authentication(request, user, method="signup")
        return user

    async def asave_user(self, request, user, form, commit=True):
        user = await super().asave_user(request, user, form, commit)
        if commit:
            await arecord_authentication(request, user, method="signup")
        return user
