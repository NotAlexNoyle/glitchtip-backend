"""Attack every API route from another organization.

Two organizations, ``mine`` and ``theirs``, hold the same kinds of rows. For
every route, the owner of ``mine`` sends a valid request with one or more values
swapped for the ones in ``theirs``. The test fails when the response holds
anything of theirs, or when a row that belongs to or points at them changes.

A route added later is attacked without being listed. It fails the test until
each of its inputs is known here: add a value to ``PATH``, or a request to
``REQUESTS``, or the input to ``HARMLESS`` when it can't name another
organization's data.
"""

import inspect
import io
import itertools
import json
import logging
import re
import uuid
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha1
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import quote, urlencode

from asgiref.sync import async_to_sync
from django.contrib.auth.models import update_last_login
from django.contrib.auth.signals import user_logged_in
from django.contrib.postgres.search import SearchVector
from django.core import mail
from django.core.cache import cache
from django.core.files.base import ContentFile
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection, transaction
from django.db.models import Value
from django.test import Client, TestCase
from django.test.client import BOUNDARY, MULTIPART_CONTENT, encode_multipart
from django.urls import URLResolver, get_resolver
from django.utils import timezone
from django_vtasks.backends.immediate import ImmediateBackend
from mcp.server.auth.provider import AccessToken
from mcp.server.mcpserver.exceptions import ToolError
from model_bakery import baker
from ninja.errors import HttpError

from apps.api_tokens.models import TOKEN_SCOPES
from apps.issue_events.models import IssueIndex, TagKey, TagValue
from apps.logs.models import compute_hash_bucket
from apps.mcp.server import mcp
from apps.organizations_ext.constants import OrganizationUserRole
from apps.organizations_ext.invites import InvitationTokenGenerator
from apps.organizations_ext.models import OrganizationUser
from apps.performance.models import TransactionGroup
from apps.stripe.exceptions import StripeResourceNotFound
from apps.stripe.models import StripeSubscription
from apps.teams.models import Team
from apps.uptime.constants import MonitorType
from apps.wizard.constants import SETUP_WIZARD_CACHE_EMPTY, SETUP_WIZARD_CACHE_KEY
from glitchtip.api.api import api
from glitchtip.api.permissions import ORG_PARAM
from glitchtip.partition_manager import UUID7Helper
from glitchtip.test_utils.issue import make_issue

# Every text and id of theirs is recognizable wherever it turns up.
SECRET = "zebra"
# ``setUpTestData`` starts their sequences at 77... and 88...; mine are 80....
SECRET_ID = r"\b(?:77|88)\d{7}\b"
SECRET_NUMBER = 779_999_999
UUID = re.compile(r"[0-9a-f]{32}")
SECRET_TOKEN = re.compile(rf"{SECRET_ID}|{SECRET}[\w.@-]*", re.IGNORECASE)

# Names that rows of both organizations have, since rows are often looked up by
# name alone. Requests that create something call it "new".
SHARED_NAMES = ("new", "shared")


def fill(t: SimpleNamespace, name: str, number: int, now) -> None:
    """Add a project with a row of every kind, called ``name`` where it has a name.

    What identifies a row to its own organization is ``name``, which others may
    use too. The rest of its text is ``t.text``.
    """
    text, org = t.text, t.org
    called = {"organization": org, "name": name}
    t.known_id = uuid.uuid5(uuid.NAMESPACE_DNS, name)

    t.team = baker.make("teams.Team", slug=name, organization=org)
    t.team.members.add(t.member)
    t.project = baker.make("projects.Project", name=f"{text}-app", organization=org)
    t.project.slug = name  # saving makes one from the name
    t.project.save(update_fields=["slug"])
    t.project.teams.add(t.team)
    t.key = t.project.projectkey_set.first()
    baker.make("projects.UserProjectAlert", user=t.user, project=t.project, status=1)
    t.release = baker.make(
        "releases.Release",
        organization=org,
        version=name,
        ref=text,
        data={"commits": [{"id": f"{text}-commit"}]},
    )
    t.release.projects.add(t.project)
    baker.make("releases.Deploy", release=t.release, environment=text)
    t.environment = baker.make("environments.Environment", **called)
    baker.make(
        "environments.EnvironmentProject", project=t.project, environment=t.environment
    )
    t.repository = baker.make("sourcecode.Repository", **called, url=text)

    t.issue, t.issue_2 = (
        make_issue(
            project=t.project,
            title=f"{text}-issue",
            culprit=text,
            metadata={"title": text},
            short_id=short_id,
            first_release=t.release,
        )
        for short_id in (1, 2)
    )
    t.short_id = t.issue.short_id_display
    IssueIndex.objects.filter(issue=t.issue).update(
        fts_document=SearchVector(Value(text), config="english")
    )
    t.event = baker.make(
        "issue_events.IssueEvent",
        issue=t.issue,
        organization=org,
        event_id=t.known_id,
        release=t.release,
        title=f"{text}-event",
        timestamp=now,
        data={"message": text, "extra": {"key": text}},
        tags={"environment": name, text: text},
        hashes=[t.known_id.hex],
    )
    for value in (uuid.uuid4(), t.known_id):
        t.hash = baker.make(
            "issue_events.IssueHash", issue=t.issue, project=t.project, value=value
        )
    t.comment = baker.make(
        "issue_events.Comment", issue=t.issue, user=t.user, text=f"{text}-comment"
    )
    baker.make(
        "issue_events.UserReport",
        project=t.project,
        issue=t.issue,
        event_id=t.known_id,
        name=text,
        email=f"{text}@example.com",
        comments=text,
    )
    baker.make(
        "issue_events.IssueTag",
        issue=t.issue,
        organization=org,
        date=now,
        tag_key=TagKey.objects.get(key="environment"),
        tag_value=TagValue.objects.get(value=name),
        count=number,
    )
    counted = {"organization": org, "date": now, "count": number}
    baker.make("issue_events.IssueAggregate", issue=t.issue, **counted)
    for model in ("IssueEvent", "TransactionEvent", "Log"):
        buckets = {
            "level": 1,
            "service_bucket": compute_hash_bucket(text),
            "environment_bucket": compute_hash_bucket(name),
        }
        baker.make(
            f"projects.{model}ProjectHourlyStatistic",
            project=t.project,
            **counted,
            **(buckets if model == "Log" else {}),
        )

    t.alert = baker.make("alerts.ProjectAlert", project=t.project, name=name)
    t.recipient = baker.make(
        "alerts.AlertRecipient",
        alert=t.alert,
        recipient_type="discord",
        url=f"https://{text}.example.com",
    )
    baker.make("alerts.Notification", project_alert=t.alert).issues.add(t.issue)

    t.monitor = baker.make(
        "uptime.Monitor",
        organization=org,
        name=f"{text}-monitor",
        project=t.project,
        environment=t.environment,
        monitor_type="Ping",
        url=f"https://{text}.example.com",
    )
    baker.make(
        "uptime.MonitorCheck",
        id=UUID7Helper.from_datetime(now),
        monitor=t.monitor,
        organization=org,
        is_up=True,
        is_change=True,
        response_time=number,
    )
    t.status_page = baker.make("uptime.StatusPage", **called, is_public=False)
    t.status_page.monitors.add(t.monitor)

    checksum = sha1(f"{text} {name}".encode()).hexdigest()
    t.blob = baker.make(
        "files.FileBlob",
        blob=ContentFile(text.encode(), name=text),
        size=len(text),
        checksum=checksum,
    )
    file = baker.make(
        "files.File", name=text, type="release.file", blob=t.blob, checksum=checksum
    )
    t.release_file = baker.make(
        "sourcecode.DebugSymbolBundle",
        organization=org,
        release=t.release,
        file=file,
        sourcemap_file=file,
        debug_id=t.known_id,
    )
    baker.make(
        "difs.DebugInformationFile", project=t.project, name=text, file=file, data={}
    )

    t.trace_id = uuid.uuid4()
    t.log_id = UUID7Helper.from_datetime(now)
    baker.make(
        "logs.LogEvent",
        id=t.log_id,
        organization=org,
        project=t.project,
        trace_id=t.trace_id,
        body=f"{text}-body",
        service=text,
        environment=name,
        host=text,
        data={},
    )
    baker.make("logs.LogResource", **called, type=1)
    t.group = TransactionGroup.objects.create(
        project=t.project,
        organization=org,
        transaction=f"/{text}-path/",
        op="http.server",
        first_seen=now - timedelta(days=1),
        last_seen=now,
        count=1,
    )
    baker.make(
        "performance.SpanStaging",
        organization=org,
        project_id=t.project.id,
        transaction_name=text,
        op="db",
        description=text,
        duration=1,
        timestamp=now,
    )


def make_tenant(text: str, number: int, names: tuple[str, ...]) -> SimpleNamespace:
    """An organization with a project for each of ``names``.

    ``text`` marks its strings and ``number`` its counts. Requests use the rows
    of the last name.
    """
    now = timezone.now()
    t = SimpleNamespace(text=text)
    t.user = baker.make("users.User", email=f"{text}@example.com", name=f"{text}-user")
    t.org = baker.make(
        "organizations_ext.Organization",
        name=f"{text}-org",
        slug=f"{text}-org",
        stripe_customer_id=f"cus_{text}",
        overage_spend_cap_cents=number,
    )
    t.member = t.org.add_user(t.user)
    other_user = baker.make("users.User", email=f"{text}-2@example.com")
    t.other_member = t.org.add_user(other_user, OrganizationUserRole.MEMBER)
    for name in names:
        # Zero for the others, so that a sum is still ``number``.
        fill(t, name, number if name == names[-1] else 0, now)

    baker.make(
        "uptime.UptimeCheckHourlyStatistic",
        organization=t.org,
        date=now,
        count=number,
    )
    t.social_app = baker.make(
        "socialaccount.SocialApp",
        name=text,
        provider="openid_connect",
        provider_id=text,
        client_id=text,
        secret=text,
        settings={"server_url": f"https://{text}.example.com"},
    )
    baker.make(
        "organizations_ext.OrganizationSocialApp",
        is_approved=True,
        organization=t.org,
        social_app=t.social_app,
    )
    t.token = baker.make("api_tokens.APIToken", user=t.user, label=text)
    baker.make(
        "account.EmailAddress",
        user=t.user,
        email=t.user.email,
        primary=True,
        verified=True,
    )
    t.email = baker.make(
        "account.EmailAddress",
        user=t.user,
        email=f"{text}-alt@example.com",
        verified=True,
    )
    t.unverified_email = baker.make(
        "account.EmailAddress", user=t.user, email=f"{text}-new@example.com"
    )
    t.price = baker.make(
        "stripe.StripePrice",
        product=baker.make(
            "stripe.StripeProduct", is_public=True, active=True, allow_sso=True
        ),
        is_public=True,
        active=True,
        is_metered=False,
        price=0,
    )
    t.org.stripe_primary_subscription = baker.make(
        "stripe.StripeSubscription",
        stripe_id=f"sub_{text}",
        organization=t.org,
        price=t.price,
        status="active",
        current_period_start=now - timedelta(days=1),
        current_period_end=now + timedelta(days=1),
    )
    t.org.save()
    return t


# Path parameters, by name.
PATH = {
    "organization_id_or_slug": lambda t: t.org.slug,
    "project_slug": lambda t: t.project.slug,
    "team_slug": lambda t: t.team.slug,
    "issue_id": lambda t: t.issue.id,
    "comment_id": lambda t: t.comment.id,
    "event_id": lambda t: t.event.id.hex,
    "short_id": lambda t: t.short_id,
    "alert_id": lambda t: t.alert.id,
    "name": lambda t: t.environment.name,
    "key_id": lambda t: t.key.public_key,
    "member_id": lambda t: t.other_member.id,
    "monitor_id": lambda t: t.monitor.id,
    "file_id": lambda t: t.release_file.id,
    "version": lambda t: t.release.version,
    "id": lambda t: t.group.id,
    "log_id": lambda t: t.log_id,
    "social_app_id": lambda t: t.social_app.id,
    "token_id": lambda t: t.token.id,
    "user_id": lambda t: t.user.id,
    "organization": lambda t: t.org.slug,
    "slug": lambda t: t.status_page.slug,
}


def issue_filters(t):
    return {
        "project": [t.project.id],
        "id": [t.issue.id],
        "environment": [t.environment.name],
        "query": t.text,
    }


def edit_issue(t):
    return {
        "status": "resolved",
        "statusDetails": {"inRelease": t.release.version},
        "assignedTo": f"team:{t.team.slug}",
    }


def merge_issue(t):
    return {"merge": t.issue_2.id}


def monitor(t):
    return {
        "name": "new",
        "monitorType": "Heartbeat",
        "interval": 60,
        "timeout": 20,
        "expectedStatus": 200,
        "expectedBody": "",
        "project": str(t.project.id),
        "environmentID": t.environment.id,
        "url": "",
    }


def assemble(t):
    return {
        "checksum": t.blob.checksum,
        "chunks": [t.blob.checksum],
        "projects": [t.project.slug],
        "version": t.release.version,
    }


def in_period(t):
    today = timezone.now().replace(hour=0, minute=0, second=0, microsecond=0)
    return {
        "project": [t.project.id],
        "start": (today - timedelta(days=1)).isoformat(),
        "end": (today + timedelta(days=2)).isoformat(),
    }


@dataclass(frozen=True)
class Upload:
    """A multipart body with one file."""

    name: str
    content: bytes
    field: str = "file"


def proguard_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"proguard/{uuid.UUID(int=0)}.txt", "a -> b:\n")
    return buffer.getvalue()


WIZARD_HASH = "x" * 64
COMMENT = {"data": {"text": "new"}}
ALERT = {
    "name": "new",
    "timespanMinutes": 1,
    "quantity": 1,
    "alertRecipients": [{"recipientType": "email"}],
}
RELEASE = {"ref": "new", "released": None}
SOCIAL_APP = {
    "name": "new",
    "client_id": "new",
    "client_secret": "new",
    "server_url": "https://example.com",
}
LIST_ISSUES = [
    (lambda t: issue_filters(t) | in_period(t), None),
    (lambda t: {"query": t.short_id, "shortIdLookup": 1}, None),
]
UPDATE_ISSUES = [
    (lambda t: issue_filters(t) | in_period(t), edit_issue),
    (lambda t: {"id": [t.issue.id, t.issue_2.id]}, merge_issue),
]

# The valid request of each route that takes a query or a body, by view name:
# (query, body), each None or a function of the organization that sends it, or a
# list of such pairs. A value that names something of the organization must come
# from ``t``; it is what the attack swaps.
REQUESTS = {
    "get_organization_release_file": (
        lambda t: {"project_slug": t.project.slug},
        None,
    ),
    "create_api_token": (None, lambda t: {"label": "new", "scopes": ["org:read"]}),
    "create_project_alert": (None, lambda t: ALERT),
    "update_project_alert": (None, lambda t: ALERT),
    "test_project_alert": (lambda t: {"recipient_id": t.recipient.id}, None),
    "difs_assemble_api": (
        None,
        lambda t: {
            "f" * 40: {
                "name": "new",
                "debug_id": None,
                "chunks": [t.blob.checksum],
            }
        },
    ),
    "dsyms": (None, lambda t: Upload("new.zip", proguard_zip())),
    "chunk_upload": (None, lambda t: Upload(sha1(b"new").hexdigest(), b"new")),
    "list_environments": (lambda t: {"visibility": "all"}, None),
    "list_environment_projects": (lambda t: {"visibility": "all"}, None),
    "update_environment_project": (
        None,
        lambda t: {"name": t.environment.name, "isHidden": True},
    ),
    "importer": (
        None,
        lambda t: {
            "url": "https://example.com",
            "authToken": "x",
            "organizationSlug": t.org.slug,
        },
    ),
    "add_comment": (None, lambda t: COMMENT),
    "add_organization_comment": (None, lambda t: COMMENT),
    "update_comment": (None, lambda t: COMMENT),
    "update_organization_comment": (None, lambda t: COMMENT),
    "update_issue": [(None, edit_issue), (None, merge_issue)],
    "update_organization_issue": [(None, edit_issue), (None, merge_issue)],
    "list_issues": LIST_ISSUES,
    "delete_issues": (lambda t: issue_filters(t) | in_period(t), None),
    "update_issues": UPDATE_ISSUES,
    "list_project_issues": LIST_ISSUES,
    "update_project_issues": UPDATE_ISSUES,
    "list_issue_tags": (lambda t: {"key": "environment"}, None),
    "list_organization_issue_tags": (lambda t: {"key": "environment"}, None),
    "issue_stats": (lambda t: {"groups": [t.issue.id], "statsPeriod": "24h"}, None),
    "delete_hash": (lambda t: {"id": [t.hash.value.hex]}, None),
    "list_logs": (
        lambda t: (
            in_period(t)
            | {
                "service": t.text,
                "environment": t.environment.name,
                "host": t.text,
                "query": t.text,
                "traceId": t.trace_id.hex,
            }
        ),
        None,
    ),
    "get_log_stats": (
        lambda t: in_period(t) | {"service": t.text, "environment": t.environment.name},
        None,
    ),
    "list_log_resources": (lambda t: {"resource_type": 1}, None),
    "list_organizations": (lambda t: {"query": t.text, "owner": 1}, None),
    "create_organization": (None, lambda t: {"name": "new"}),
    "update_organization": (None, lambda t: {"name": "new"}),
    "create_organization_member": (
        None,
        lambda t: {
            "email": "new@example.com",
            "orgRole": "member",
            "teamRoles": [{"teamSlug": t.team.slug, "role": ""}],
            "sendInvite": False,
        },
    ),
    "update_organization_member": (
        None,
        lambda t: {
            "orgRole": "admin",
            "teamRoles": [{"teamSlug": t.team.slug, "role": ""}],
        },
    ),
    "create_organization_social_app": (None, lambda t: SOCIAL_APP),
    "update_organization_social_app": (None, lambda t: SOCIAL_APP),
    "list_transaction_groups": (lambda t: in_period(t) | {"query": t.text}, None),
    "list_transaction_spans": (in_period, None),
    "list_span_groups": (lambda t: in_period(t) | {"op": "db"}, None),
    "list_n_plus_one_patterns": (
        lambda t: in_period(t) | {"op": "db", "threshold": 0},
        None,
    ),
    "get_transaction_trend": (in_period, None),
    "update_project": (None, lambda t: {"name": "new", "slug": "new"}),
    "create_project": (None, lambda t: {"name": "new", "slug": "new"}),
    "list_organization_projects": (lambda t: {"query": f"team:{t.team.slug}"}, None),
    "list_project_keys": (lambda t: {"status": "active"}, None),
    "create_project_key": (None, lambda t: {"name": "new"}),
    "update_project_key": (None, lambda t: {"name": "new"}),
    "update_user_notification_alerts": (None, lambda t: {str(t.project.id): 0}),
    "stats_v2": (
        lambda t: (
            in_period(t)
            | {"category": "error", "interval": "1h", "field": "sum(quantity)"}
        ),
        None,
    ),
    "create_stripe_session": (None, lambda t: {"price": t.price.stripe_id}),
    "stripe_create_subscription": (
        None,
        lambda t: {"price": t.price.stripe_id, "organization": str(t.org.id)},
    ),
    "configure_overage": (None, lambda t: {"enabled": False}),
    "subscription_events_count_for_period": (lambda t: {"periods_ago": 0}, None),
    "create_repository": (None, lambda t: {"name": "new"}),
    "artifact_bundle_assemble": (None, assemble),
    "assemble_release": (
        None,
        lambda t: {"checksum": t.blob.checksum, "chunks": [t.blob.checksum]},
    ),
    "update_team": (None, lambda t: {"slug": "new"}),
    "create_team": (None, lambda t: {"slug": "new"}),
    "create_monitor": (None, monitor),
    "update_monitor": (None, monitor),
    "create_status_page": (None, lambda t: {"name": "new", "isPublic": True}),
    "update_user": (None, lambda t: {"name": "new", "options": {}}),
    "create_email": (None, lambda t: {"email": "new@example.com"}),
    "set_email_as_primary": (None, lambda t: {"email": t.email.email}),
    "delete_email": (None, lambda t: {"email": t.email.email}),
    "send_confirm_email": (None, lambda t: {"email": t.unverified_email.email}),
    "update_notifications": (None, lambda t: {"subscribeByDefault": False}),
    "setup_wizard_set_token": (None, lambda t: {"hash": WIZARD_HASH}),
    "create_release": (
        None,
        lambda t: RELEASE | {"version": "new", "projects": [t.project.slug]},
    ),
    "create_project_release": (None, lambda t: RELEASE | {"version": "new"}),
    "update_release": (None, lambda t: RELEASE),
    "update_project_release": (None, lambda t: RELEASE),
    "create_deploy": (None, lambda t: {"environment": "new"}),
    "create_commits": (None, lambda t: [{"id": "new"}]),
}

# Routes that aren't attacked, and why.
SKIPPED = {
    "health": "about the instance",
    "full_health": "about the instance",
    "internal_health": "about the instance",
    "index": "the frontend",
    "oauth_consent": "acts on the signed-in user's own sign-in",
    "stripe_webhook_view": "authenticated by Stripe's signature",
    "event_envelope_view": "authenticated by the project's public key",
    "minidump_view": "authenticated by the project's public key",
    "otlp_logs_view": "authenticated by the project's public key",
    "api_fallback_404": "matches what no route does",
    "event_store": "authenticated by the project's public key",
    "event_security": "authenticated by the project's public key",
    "get_embed_error_page": "authenticated by the project's public key",
    "submit_embed_error_page": "authenticated by the project's public key",
    "get_accept_invite": "authenticated by the invite token",
    "accept_invite": "authenticated by the invite token",
    "heartbeat_check": "authenticated by the monitor's secret id",
    "get_organization_login_settings": "public, for the login page",
    "setup_wizard_hash": "authenticated by the hash",
    "setup_wizard_delete": "authenticated by the hash",
    "generate_recovery_codes": "takes no input",
    "set_recovery_codes": "acts on the signed-in user's own session",
}

# Inputs a request may leave out, because they can't name another
# organization's data.
HARMLESS = {"cursor", "limit", "sort", "sortBy", "level", "is_change", "file_gzip"}
# The same, but only in a body: as a filter, a name could find theirs.
HARMLESS_IN_BODY = {
    # New text, settings and dates.
    *("name", "message", "authorName", "authorEmail", "url", "platform", "provider"),
    *("dateReleased", "dateStarted", "dateFinished", "eventThrottleRate"),
    *("count", "window", "rateLimit", "capCents", "confirmationThreshold"),
    *("inNextRelease", "reinvite", "uptime", "environments", "tagsToAdd"),
    *("apiKey", "botEmail", "channel", "topic"),
    *("clock24Hours", "language", "preferredTheme", "stacktraceOrder", "timezone"),
    # Other spellings of an input that is attacked.
    *("clientID", "clientSecret", "serverUrl"),
}


def other_urls(patterns=None, prefix="") -> Iterator[tuple[object, str]]:
    """(view, path) of our views outside the API."""
    for pattern in get_resolver().url_patterns if patterns is None else patterns:
        url = prefix + str(pattern.pattern)
        if isinstance(pattern, URLResolver):
            if pattern.namespace != api.urls_namespace:
                yield from other_urls(pattern.url_patterns, url)
        elif pattern.callback.__module__.startswith(("apps.", "glitchtip.")):
            yield pattern.callback, "/" + url


def routes() -> Iterator[tuple[str, str, object]]:
    """(method, path, operation) of every API route, hidden ones included."""
    seen = set()
    for prefix, router in api._routers:
        for path, view in router.path_operations.items():
            for operation in view.operations:
                url = "/api/" + "/".join(
                    part for part in (prefix.strip("/"), path.lstrip("/")) if part
                )
                for method in operation.methods:
                    # optional_slash() registers a view twice.
                    route = (method, url.rstrip("/"), operation.view_func)
                    if route not in seen:
                        seen.add(route)
                        yield method, url, operation


def unknown_inputs(operation, requests) -> set[str]:
    """Names of the values a route takes that ``requests`` don't attack."""
    names = set()

    def walk(schema, definitions):
        if isinstance(schema, dict):
            if "$ref" in schema:
                name = schema["$ref"].rsplit("/", 1)[-1]
                if name in definitions:
                    walk(definitions.pop(name), definitions)
            names.update(schema.get("properties", ()))
            for value in schema.values():
                walk(value, definitions)
        elif isinstance(schema, list):
            for value in schema:
                walk(value, definitions)

    unknown = set()
    for model in operation.models if operation else ():
        schema = model.model_json_schema(by_alias=True)
        names.clear()
        definitions = schema.pop("$defs", {})
        # The view's argument for a whole schema isn't an input.
        arguments = {
            name
            for name, value in schema.get("properties", {}).items()
            if "$ref" in json.dumps(value)
        }
        walk(schema, definitions)
        in_body = model.__ninja_param_source__ in ("body", "form")
        unknown |= names - arguments - (HARMLESS_IN_BODY if in_body else set())
    return unknown - HARMLESS - names_in(requests)


def names_in(request) -> set[str]:
    if isinstance(request, dict):
        return set(request).union(*map(names_in, request.values()))
    if isinstance(request, list):
        return set().union(*map(names_in, request))
    return {request.field} if isinstance(request, Upload) else set()


def differing(mine: dict, theirs: dict) -> Iterator[tuple]:
    """(part, name) of each value that differs, or (part, None) for a whole part."""
    for part, values in mine.items():
        if not isinstance(values, dict) or values.keys() != theirs[part].keys():
            if values != theirs[part]:
                yield part, None
        else:
            for name, value in values.items():
                if value != theirs[part][name]:
                    yield part, name


def swap(mine: dict, theirs: dict, points) -> dict:
    """``mine`` with the values at ``points`` taken from ``theirs``."""
    swapped = dict(mine)
    for part, name in points:
        if name is None:
            swapped[part] = theirs[part]
        else:
            swapped[part] = swapped[part] | {name: theirs[part][name]}
    return swapped


def joined(mine, theirs):
    """``mine`` with what is in each list and mapping of ``theirs`` added."""
    if isinstance(mine, dict):
        return theirs | {
            k: joined(v, theirs[k]) if k in theirs else v for k, v in mine.items()
        }
    return mine + theirs if isinstance(mine, list) else mine


def without(request, names) -> dict:
    query = {k: v for k, v in request["query"].items() if k not in names}
    return request | {"query": query}


def attacks(mine: dict, theirs: dict, org_ids: dict) -> Iterator[dict]:
    """``mine``, then with values of ``theirs`` in it.

    Every mix of path values is sent with the rest mine, with the rest theirs,
    with the organization's id for its slug, and without filters. After that
    each other value goes alone, then lists of both. A filter goes without the
    other filters: rows of theirs match none of mine, which would hide a leak.
    """
    points = list(differing(mine, theirs))
    in_path = [p for p in points if p[0] == "path"]
    others = [p for p in points if p[0] != "path"]
    filters = {name for part, name in others if part == "query"}
    for size in range(len(in_path) + 1):
        for chosen in itertools.combinations(in_path, size):
            yield swap(mine, theirs, chosen)
            rest_theirs = swap(mine, theirs, [*chosen, *others])
            if others:
                yield rest_theirs
            if filters:
                yield without(swap(mine, theirs, chosen), filters)
            slug = mine["path"].get(ORG_PARAM)
            if slug and (chosen or others):
                org_id = org_ids[rest_theirs["path"][ORG_PARAM]]
                yield swap(
                    rest_theirs, {"path": {ORG_PARAM: org_id}}, [("path", ORG_PARAM)]
                )
    both = joined(mine, theirs)
    for point in others:
        other_filters = filters - {point[1]} if point[0] == "query" else set()
        if other_filters or len(others) > 1:
            yield without(swap(mine, theirs, [point]), other_filters)
        mixed = swap(mine, both, [point])
        if mixed != mine:
            yield without(mixed, other_filters)


class SecretScanner:
    """Finds their data in a response and in the database."""

    def __init__(self):
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT relname FROM pg_class WHERE relkind IN ('r', 'p')"
                " AND NOT relispartition AND relname NOT LIKE 'auth_%'"
                " AND relnamespace = 'public'::regnamespace"
            )
            self.sql = " UNION ALL ".join(
                f"SELECT '{table}', t::text FROM \"{table}\" t"
                f" WHERE t::text ~* '\\m(77|88)\\d{{7}}\\M|{SECRET}'"
                for (table,) in cursor.fetchall()
            )

    # UUIDs in their rows, as hex; filled in once their rows exist.
    uuids: frozenset[str] = frozenset()

    def rows(self) -> set[tuple[str, str]]:
        """Every row that holds one of their ids or strings."""
        with connection.cursor() as cursor:
            # Starting workers takes longer than reading these tables.
            cursor.execute("SET LOCAL max_parallel_workers_per_gather = 0")
            cursor.execute(self.sql)
            return set(cursor.fetchall())

    def position(self) -> str:
        """Where the write-ahead log ends. Any write to a table moves it."""
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_current_wal_insert_lsn()::text")
            return cursor.fetchone()[0]

    def tokens(self, text: str) -> set[str]:
        """Their ids, UUIDs, counts and strings in ``text``."""
        found = {token.lower() for token in SECRET_TOKEN.findall(text)}
        return found | {
            u for u in UUID.findall(text.replace("-", "")) if u in self.uuids
        }

    def changes(self, before, after, sent: set[str]) -> list[str]:
        """Rows of theirs that changed, and new rows that point at one.

        A row that only repeats a string the request sent isn't theirs.
        """
        found = [f"changed {table}: {row}" for table, row in before - after]
        for table, row in after - before:
            ids = set(re.findall(SECRET_ID, row))
            if ids or self.tokens(row) - sent:
                found.append(f"wrote {table}: {row}")
        return found


# How a view reads values that its signature doesn't declare.
RAW_INPUT = re.compile(r"\brequest\.(GET|POST|FILES|body)\b")
PARAMETER = re.compile(r"[{<](?:\w+:)?(\w+)[}>]")

# Arguments of the MCP tools, by name: those that say which rows, and filters.
TOOL_ROWS = {
    "organization_slug": lambda t: t.org.slug,
    "project_slug": lambda t: t.project.slug,
    "project_id": lambda t: t.project.id,
    "issue_id": lambda t: t.issue.id,
    "event_id": lambda t: t.event.id.hex,
    "group_id": lambda t: t.group.id,
    "log_id": lambda t: str(t.log_id),
}
TOOL_FILTERS = {
    "query": lambda t: t.text,
    "environment": lambda t: t.environment.name,
    "service": lambda t: t.text,
    "host": lambda t: t.text,
    "trace_id": lambda t: t.trace_id.hex,
    "in_release": lambda t: t.release.version,
    "status": lambda t: "resolved",
    "section": lambda t: "extra",
    "op": lambda t: "db",
    "threshold": lambda t: 0,
}
TOOL_HARMLESS = {"sort", "limit", "offset", "frame", "start", "end", "level"} | {
    "in_next_release"
}

# State a route needs that would get in the way of the others.
PREPARE = {
    "stripe_create_subscription": lambda: StripeSubscription.objects.update(
        status="canceled"
    ),
    "delete_user": lambda: OrganizationUser.objects.update(is_billing_contact=False),
    "setup_wizard_set_token": lambda: cache.set(
        SETUP_WIZARD_CACHE_KEY + WIZARD_HASH, SETUP_WIZARD_CACHE_EMPTY
    ),
}

# Routes that show nothing of the organization they act on, and why.
UNDETECTABLE = {
    "get_settings": "about the instance",
    "get_instance_license": "about the instance",
    "get_support_link": "about the instance",
    "get_chunk_upload_info": "about the instance",
    "list_stripe_products": "the same for everyone",
    "setup_wizard": "the same for everyone",
    "project_reprocessing": "does nothing",
    "get_notifications": "one setting of the signed-in user",
    "chunk_upload": "stores a file by its checksum, for no organization yet",
}


@contextmanager
def sequences_from(start: int):
    """Give the rows made inside ids from ``start``, different in every table."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT quote_ident(sequencename), last_value FROM pg_sequences"
            " WHERE schemaname = 'public'"
        )
        sequences = cursor.fetchall()
        for number, (name, _) in enumerate(sequences):
            cursor.execute("SELECT setval(%s, %s)", [name, start + 1000 * number])
        yield
        for name, last in sequences:
            cursor.execute("SELECT setval(%s, %s, %s)", [name, last or 1, bool(last)])


class CrossOrgTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        # Tags belong to no organization.
        TagKey.objects.create(key="environment")
        for name in (*SHARED_NAMES, SECRET):
            TagValue.objects.create(value=name)

        # The owner of ``mine`` belongs to no other organization, so a route that
        # checks membership but ignores the organization in its path passes here.
        #
        # A lookup that finds several rows may take the oldest or the newest, so
        # there are some of theirs from before and after mine.
        with sequences_from(770_000_000):
            make_tenant(f"{SECRET}-older", SECRET_NUMBER, SHARED_NAMES)
        with sequences_from(800_000_000):
            cls.mine = make_tenant("mine", 1, ("shared",))
        with sequences_from(880_000_000):
            cls.theirs = make_tenant(SECRET, SECRET_NUMBER, ("shared", SECRET))
        with sequences_from(885_000_000):
            make_tenant(f"{SECRET}-newer", SECRET_NUMBER, SHARED_NAMES)

        cls.org_ids = {t.org.slug: t.org.id for t in (cls.mine, cls.theirs)}
        cls.scanner = SecretScanner()
        cls.before = cls.scanner.rows()
        text = " ".join(row for _, row in cls.before).replace("-", "")
        cls.scanner.uuids = frozenset(UUID.findall(text)) - {
            uuid.uuid5(uuid.NAMESPACE_DNS, name).hex for name in SHARED_NAMES
        }

    def setUp(self):
        # Signing in would otherwise change a row of theirs in every request.
        login = {"receiver": update_last_login, "dispatch_uid": "update_last_login"}
        user_logged_in.disconnect(**login)
        self.addCleanup(user_logged_in.connect, **login)

        # Many of the requests are meant to fail.
        self.addCleanup(logging.disable, logging.root.manager.disable)
        logging.disable(logging.CRITICAL)

        # What a request does outside the database: tasks it queues, emails, and
        # the archived rows it reads.
        self.queued, self.read = [], []
        mail.outbox.clear()

        def enqueue(backend, task, args, kwargs):
            self.queued.append(f"{task.name} {args} {kwargs}")
            return run_task(backend, task, args, kwargs)

        async def aenqueue(backend, task, args, kwargs):
            self.queued.append(f"{task.name} {args} {kwargs}")
            return await arun_task(backend, task, args, kwargs)

        run_task, arun_task = ImmediateBackend.enqueue, ImmediateBackend.aenqueue

        async def send_test_notification(url, *args, **kwargs):
            self.read.append(url)

        def span_paths(storage, organization_id, *period):
            return [f"spans of {organization_id}"]

        def read_spans(storage, paths, sql, params):
            self.read.append(f"{paths} {params}")
            return []

        def archived_rows(organization_id, params, **kwargs):
            self.read.append(f"{organization_id} {params}")
            return []

        def archived_files(storage, table, organization_id, *period):
            self.read.append(organization_id)
            return []

        # Only the routes that call Stripe or another GlitchTip need these.
        # What Stripe is asked to act on comes back in the response.
        async def create_session(price, customer, slug):
            return {"url": f"{customer}/{slug}"}

        async def create_portal_session(customer, slug):
            return {"url": f"{customer}/{slug}"}

        async def create_subscription(customer, price):
            raise HttpError(299, f"subscribed {customer}")

        async def run_import(importer, organization_id, max_role):
            await Team.objects.acreate(organization_id=organization_id, slug="new")

        spans = "apps.performance.cold_storage"
        archive = "glitchtip.cold_storage"
        events = "apps.issue_events.cold_storage"
        for target, new in (
            (f"{archive}.is_duckdb_available", lambda: True),
            (f"{archive}.get_cold_storage_backend", object),
            (f"{archive}.query_cold_parquet_files", archived_rows),
            (f"{archive}.enumerate_org_parquet_files", archived_files),
            (f"{archive}.get_parquet_paths_for_date", archived_files),
            (f"{events}.is_duckdb_available", lambda: True),
            (f"{events}.get_cold_storage_backend", object),
            (f"{events}.get_parquet_paths_for_date", archived_files),
            (f"{spans}.is_duckdb_available", lambda: True),
            (f"{spans}.get_cold_storage_backend", object),
            (f"{spans}._get_duckdb_paths", span_paths),
            (f"{spans}._get_rollup_paths", span_paths),
            (f"{spans}._execute_resilient_query", read_spans),
            (f"{ImmediateBackend.__module__}.ImmediateBackend.enqueue", enqueue),
            (f"{ImmediateBackend.__module__}.ImmediateBackend.aenqueue", aenqueue),
            ("apps.alerts.api.send_test_notification", send_test_notification),
            ("apps.stripe.api.create_session", create_session),
            ("apps.stripe.api.create_portal_session", create_portal_session),
            ("apps.stripe.api.create_subscription", create_subscription),
            (
                "apps.stripe.client._stripe_request",
                AsyncMock(side_effect=StripeResourceNotFound),
            ),
            ("apps.importer.importer.GlitchTipImporter.check_auth", AsyncMock()),
            ("apps.importer.importer.GlitchTipImporter.run", run_import),
        ):
            patcher = patch(target, new)
            patcher.start()
            self.addCleanup(patcher.stop)

    def build(self, url: str, spec, t) -> dict:
        query, body = spec
        return {
            "path": {name: PATH[name](t) for name in PARAMETER.findall(url)},
            "query": query(t) if query else {},
            "body": body(t) if body else None,
        }

    def send(self, client, method: str, url: str, request: dict):
        path = {k: quote(str(v), safe="") for k, v in request["path"].items()}
        url = PARAMETER.sub(lambda match: path[match[1]], url)
        if request["query"]:
            url += "?" + urlencode(request["query"], doseq=True)
        body = request["body"]
        if isinstance(body, Upload):
            file = SimpleUploadedFile(body.name, body.content)
            return client.generic(
                method,
                url,
                encode_multipart(BOUNDARY, {body.field: file}),
                content_type=MULTIPART_CONTENT,
            )
        data = "" if body is None else json.dumps(body)
        return client.generic(method, url, data, content_type="application/json")

    def perform(self, act, t, request, rows):
        """Send a request: success, response, and ``rows`` of theirs afterwards."""
        position = self.scanner.position()
        with self.captureOnCommitCallbacks() as callbacks:
            ok, content = act(t, request)
        # After a failed statement there is nothing to read, or to commit.
        if connection.needs_rollback:
            return ok, content, None
        for callback in callbacks:
            callback()
        # Most requests write nothing, and reading every table is slow.
        if self.scanner.position() != position:
            rows = self.scanner.rows()
        return ok, content, rows

    def exposed(self, name, act, t, request, repeat=False):
        """Send a request, then undo it: success, response, what it got of theirs."""
        cache.clear()
        self.queued.clear()
        self.read.clear()
        mail.outbox.clear()
        sent = self.scanner.tokens(json.dumps(request, default=str))
        before = self.before
        found = []
        with transaction.atomic():
            if name in PREPARE:
                PREPARE[name]()
                before = self.scanner.rows()
            ok, content, after = self.perform(act, t, request, before)
            responses = content
            if after is not None:
                found += self.scanner.changes(before, after, sent)
            elif not content.startswith("500"):
                found.append("a failed statement hides what it wrote")
            if repeat and after is not None:
                _, again, last = self.perform(act, t, request, after)
                responses += again
                if last is not None:
                    found += self.scanner.changes(after, last, sent)
            transaction.set_rollback(True)
        found += [f"returned {t}" for t in self.scanner.tokens(responses) - sent]
        found += [f"read {t}" for t in self.scanner.tokens(str(self.read)) - sent]
        emails = [f"{m.to} {m.subject} {m.body}" for m in mail.outbox]
        for effect in self.queued + emails:
            if set(re.findall(SECRET_ID, effect)) or self.scanner.tokens(effect) - sent:
                found.append(f"queued or sent {effect}")
        if content.startswith("500"):
            found.append("server error")
        return ok, content[:300], found

    def attack(self, name: str, act, mine: dict, theirs: dict, repeat) -> list[str]:
        """Problems found with one route or tool."""
        # Unless it works for each organization's own owner, and what it does
        # to theirs is noticed, a blocked attack proves nothing.
        ok, content, found = self.exposed(name, act, self.theirs, theirs)
        if not ok:
            return [f"{name}: fails for its own organization: {content}"]
        problems = []
        if not found and name not in UNDETECTABLE:
            problems.append(f"{name}: nothing is noticed when it acts on theirs")
        for number, request in enumerate(attacks(mine, theirs, self.org_ids)):
            valid = number == 0
            # A write is repeated for what it does when the row exists.
            ok, content, found = self.exposed(
                name, act, self.mine, request, repeat=valid and repeat
            )
            if valid and not ok:
                problems.append(f"{name}: a valid request fails: {content}")
            if found:
                problems.append(f"{name}: {request}: {found[:4]}")
        return problems

    def test_routes(self):
        clients = {}
        for t in (self.mine, self.theirs):
            clients[t.text] = Client(raise_request_exception=False)
        problems = []
        views = [("GET", url, view, None) for view, url in other_urls()] + [
            (method, url, operation.view_func, operation)
            for method, url, operation in routes()
        ]
        for method, url, view, operation in views:
            name = view.__name__
            if name in SKIPPED:
                continue
            if unknown := set(PARAMETER.findall(url)) - PATH.keys():
                problems.append(f"{name}: unknown path parameters {sorted(unknown)}")
                continue
            if RAW_INPUT.search(inspect.getsource(inspect.unwrap(view))):
                problems.append(f"{name}: takes inputs this test can't see")

            def act(t, request, name=name, method=method, url=url):
                client = clients[t.text]
                client.force_login(t.user)
                response = self.send(client, method, url, request)
                content = response.content.decode(errors="replace")
                return (
                    response.status_code < 300,
                    f"{response.status_code} {content} {dict(response.headers)}",
                )

            specs = REQUESTS.get(name, (None, None))
            specs = specs if isinstance(specs, list) else [specs]
            requests = [self.build(url, spec, self.mine) for spec in specs]
            if unknown := unknown_inputs(operation, requests):
                problems.append(f"{name}: unknown inputs {sorted(unknown)}")
            for spec in specs:
                problems += self.attack(
                    name,
                    act,
                    self.build(url, spec, self.mine),
                    self.build(url, spec, self.theirs),
                    repeat=method != "GET",
                )
        if problems:
            self.fail("\n".join(problems))

    def test_credentials_open_only_their_own_row(self):
        """The routes in ``SKIPPED`` that take a credential and what it opens."""
        key = self.mine.key.public_key.hex
        invites = [
            baker.make(
                "organizations_ext.OrganizationUser",
                organization=t.org,
                email=f"{t.text}-invited@example.com",
            )
            for t in (self.mine, self.theirs)
        ]
        token = InvitationTokenGenerator().make_token(invites[0])
        monitor = baker.make(
            "uptime.Monitor",
            organization=self.mine.org,
            monitor_type=MonitorType.HEARTBEAT,
            endpoint_id=uuid.uuid4(),
        )
        for t, invite in zip((self.mine, self.theirs), invites):
            project = t.project.id
            dsn = quote(f"http://{key}@testserver/{project}")
            heartbeat = f"heartbeat_check/{monitor.endpoint_id}/"
            for method, url in (
                *(
                    ("POST", f"/api/{project}/{kind}/?sentry_key={key}")
                    for kind in ("store", "envelope", "security", "minidump")
                ),
                ("GET", f"/api/embed/error-page/?dsn={dsn}&eventId={uuid.uuid4()}"),
                ("GET", f"/api/0/accept/{invite.id}/{token}/"),
                ("POST", f"/api/0/organizations/{t.org.slug}/{heartbeat}"),
            ):
                with self.subTest(url=url):
                    cache.clear()
                    client = Client(raise_request_exception=False)
                    client.force_login(self.mine.user)
                    response = client.generic(
                        method, url, "{}", content_type="application/json"
                    )
                    # The error page answers a wrong key with a server error.
                    refused = response.status_code in (401, 403, 404, 500)
                    self.assertEqual(refused, t is self.theirs, response.content[:200])

    def test_mcp_tools(self):
        problems = []
        for tool in async_to_sync(mcp.list_tools)():
            schema = tool.input_schema
            names = set(schema["properties"])
            if unknown := names - {*TOOL_ROWS, *TOOL_FILTERS, *TOOL_HARMLESS}:
                problems.append(f"{tool.name}: unknown inputs {sorted(unknown)}")

            def act(t, request, tool=tool):
                token = AccessToken(
                    token="", client_id=str(t.user.id), scopes=list(TOKEN_SCOPES)
                )
                with patch("apps.mcp.server.get_access_token", return_value=token):
                    try:
                        result = async_to_sync(mcp.call_tool)(
                            tool.name, request["path"] | request["query"]
                        )
                    except ToolError as error:
                        return False, str(error)
                return True, str(result)

            optional = names & set(TOOL_ROWS) - set(schema.get("required", ()))
            for omitted in (set(), optional) if optional else (set(),):
                mine, theirs = (
                    {
                        "path": {
                            k: v(t)
                            for k, v in TOOL_ROWS.items()
                            if k in names - omitted
                        },
                        "query": {
                            k: v(t) for k, v in TOOL_FILTERS.items() if k in names
                        },
                        "body": None,
                    }
                    for t in (self.mine, self.theirs)
                )
                problems += self.attack(tool.name, act, mine, theirs, repeat=True)
        if problems:
            self.fail("\n".join(problems))
