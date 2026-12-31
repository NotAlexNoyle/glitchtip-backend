import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta

from allauth.socialaccount.adapter import get_adapter as get_social_adapter
from allauth.socialaccount.models import SocialAccount, SocialApp
from asgiref.sync import sync_to_async
from dateutil.relativedelta import relativedelta
from django.conf import settings
from django.core.validators import MaxValueValidator, RegexValidator
from django.db import models, transaction
from django.db.models import Q, Subquery, Sum
from django.db.models.functions import Coalesce
from django.db.models.signals import post_delete, pre_delete
from django.dispatch import receiver
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.difs.models import DebugInformationFile
from apps.observability.utils import clear_metrics_cache
from apps.projects.models import (
    IssueEventProjectHourlyStatistic,
    LogProjectHourlyStatistic,
    TransactionEventProjectHourlyStatistic,
)
from apps.sourcecode.models import DebugSymbolBundle
from apps.stripe.utils import billing_window, compute_cycle_n_ago, has_metered_window
from apps.uptime.models import UptimeCheckHourlyStatistic
from glitchtip.base_models import OrgScopedModel
from glitchtip.model_utils import (
    ALL_DIGITS_SLUG,
    random_slug_suffixes,
    set_unique_slug,
)

from .constants import OrganizationUserRole

# Billed weight per raw category (uptime/logs are weighted 0.1: 10 raw = 1 billed).
# Single source of truth for usage weighting; don't re-weight elsewhere.
USAGE_WEIGHTS = {
    "issue_event_count": 1,
    "transaction_count": 1,
    "log_count": 0.1,
    "uptime_check_event_count": 0.1,
    "file_size": 1,
}


@dataclass
class EventCounts:
    """Raw per-category usage counts plus billed values (weights: USAGE_WEIGHTS)."""

    issue_event_count: int = 0
    transaction_count: int = 0
    log_count: int = 0
    uptime_check_event_count: int = 0
    file_size: int = 0

    def billed(self, field: str) -> float:
        """Unfloored billed contribution of one raw category, e.g. 50 uptime -> 5.0."""
        return getattr(self, field) * USAGE_WEIGHTS[field]

    @property
    def total_event_count(self) -> int:
        """Weighted billed total, floored exactly once."""
        return int(sum(getattr(self, f) * w for f, w in USAGE_WEIGHTS.items()))


async def get_event_counts(
    org_id: int,
    start: datetime | None = None,
    end: datetime | None = None,
) -> EventCounts:
    """
    Get event counts for an organization using separate queries per table.

    Unlike with_event_counts() which builds one SQL statement with correlated
    subqueries across all partitioned tables (acquiring locks on every partition
    simultaneously), this runs separate aggregate queries. Each query only locks
    one table's partitions and releases them before the next query runs.
    """
    date_filter = Q()
    created_filter = Q()
    if start and end:
        date_filter = Q(date__gte=start, date__lt=end)
        created_filter = Q(created__gte=start, created__lt=end)

    issue_result = await IssueEventProjectHourlyStatistic.objects.filter(
        Q(organization_id=org_id) & date_filter
    ).aaggregate(total=Coalesce(Sum("count"), 0))

    transaction_result = await TransactionEventProjectHourlyStatistic.objects.filter(
        Q(organization_id=org_id) & date_filter
    ).aaggregate(total=Coalesce(Sum("count"), 0))

    log_result = await LogProjectHourlyStatistic.objects.filter(
        Q(organization_id=org_id) & date_filter
    ).aaggregate(total=Coalesce(Sum("count"), 0))

    uptime_result = await UptimeCheckHourlyStatistic.objects.filter(
        Q(organization_id=org_id) & date_filter
    ).aaggregate(total=Coalesce(Sum("count"), 0))

    symbol_result = await DebugSymbolBundle.objects.filter(
        Q(organization_id=org_id) & created_filter
    ).aaggregate(total=Coalesce(Sum("file__blob__size"), 0))

    info_result = await DebugInformationFile.objects.filter(
        Q(project__organization_id=org_id) & created_filter
    ).aaggregate(total=Coalesce(Sum("file__blob__size"), 0))

    file_size = int((symbol_result["total"] + info_result["total"]) / 1000000)

    return EventCounts(
        issue_event_count=issue_result["total"],
        transaction_count=transaction_result["total"],
        log_count=log_result["total"],
        uptime_check_event_count=uptime_result["total"],
        file_size=file_size,
    )


SELF_HOSTED_USAGE_WINDOW_DAYS = 30


def rolling_period(
    periods_ago: int = 0, now: datetime | None = None
) -> tuple[datetime, datetime]:
    """Rolling 30-day usage window for self-hosted installs (no billing cycle).

    Self-hosters have no Stripe cycle, but they still pay for usage in hardware,
    so we report it over a rolling month. periods_ago=0 -> (now - 30d, now);
    periods_ago=1 -> (now - 60d, now - 30d).
    """
    if now is None:
        now = timezone.now()
    window = timedelta(days=SELF_HOSTED_USAGE_WINDOW_DAYS)
    end = now - window * periods_ago
    return end - window, end


def get_free_tier_cycle(
    created: datetime, periods_ago: int = 0
) -> tuple[datetime, datetime]:
    """Monthly usage cycle anchored to an organization's creation date.

    Used for SaaS organizations without an active Stripe subscription (the free
    tier, or a lapsed subscription). Stripe is the source of truth whenever a
    subscription exists; without one we still need a stable monthly window, so
    we anchor it to the signup date exactly as throttling does. periods_ago=1 is
    the immediately preceding cycle.
    """
    now = timezone.now()
    if created > now:
        current_index = 0
    else:
        # How many whole months since signup contain `now`.
        current_index = (now.year - created.year) * 12 + now.month - created.month
        if created + relativedelta(months=current_index) > now:
            current_index -= 1
    # Re-anchor every boundary on `created` so adjacent cycles stay contiguous
    # even when the signup day (29-31) gets clamped in shorter months.
    index = current_index - periods_ago
    return (
        created + relativedelta(months=index),
        created + relativedelta(months=index + 1),
    )


async def get_current_period_dates(
    org: "Organization", periods_ago: int = 0
) -> tuple[datetime, datetime] | None:
    """Resolve the usage-reporting window for an organization, N periods back.

    Single source of truth shared by the usage API, the admin, and throttling so
    the number a user sees matches the window we actually enforce:

    - Self-hosted (BILLING_ENABLED=False): a rolling 30-day window.
    - SaaS with an active subscription: the Stripe dates — Stripe is the source
      of truth. The metered overage item's own period once one is attached,
      otherwise the base plan's (subdivided into virtual months for annual
      plans); see ``apps.stripe.utils.billing_window``.
    - SaaS without an active subscription: a monthly cycle anchored to the org's
      creation date, mirroring how the free tier is throttled.

    Returns None only when periods_ago points to a virtual month before an
    annual subscription began (matching compute_cycle_n_ago); with a metered
    item the earlier windows step back from its period without that check.
    """
    if not settings.BILLING_ENABLED:
        return rolling_period(periods_ago)

    # Deferred: apps.stripe.models imports this module.
    from apps.stripe.models import StripeSubscription

    # Through the organization's row rather than the instance's pointer, so a
    # copy loaded before the primary subscription changed still gets the
    # current one. NULL matches nothing and falls through to the free tier.
    sub = (
        await StripeSubscription.objects.filter(
            pk=Subquery(
                type(org)
                .objects.filter(pk=org.pk)
                .values("stripe_primary_subscription_id")[:1]
            )
        )
        # Must list every field billing_window reads: a deferred one would be
        # fetched synchronously here, in async code.
        .only(
            "current_period_start",
            "current_period_end",
            "subscription_cycle_start",
            "subscription_cycle_end",
            "metered_item_id",
            "metered_period_start",
            "metered_period_end",
        )
        .afirst()
    )

    if sub is None:
        # No active subscription: mimic the free tier with our own anchor.
        return get_free_tier_cycle(org.created, periods_ago)
    if periods_ago == 0:
        return billing_window(sub)
    if has_metered_window(sub):
        # The overage price bills monthly (provision_overage_billing creates
        # and verifies it so), so earlier windows step back a month at a time
        # from the item's current period.
        start = sub.metered_period_start
        return (
            start - relativedelta(months=periods_ago),
            start - relativedelta(months=periods_ago - 1),
        )
    return compute_cycle_n_ago(
        sub.current_period_start,
        sub.current_period_end,
        sub.subscription_cycle_start,
        sub.subscription_cycle_end,
        periods_ago,
    )


# Top-level routes of the web app and the server.
RESERVED_ORGANIZATION_SLUGS = (
    "login",
    "register",
    "app",
    "profile",
    "organizations",
    "settings",
    "issues",
    "performance",
    "_health",
    "rest-auth",
    "api",
    "accept",
    "stripe",
    "admin",
    "status_page",
    "__debug__",
    # /login/<org slug> is the per-organization login page; "finalize"
    # would shadow the /login/finalize social-auth callback route.
    "finalize",
)


class Organization(OrgScopedModel, models.Model):
    org_field = "id"

    id = models.AutoField(primary_key=True)  # BIGINT is unnecessary
    name = models.CharField(max_length=200, help_text=_("The name of the organization"))
    is_active = models.BooleanField(default=True)
    created = models.DateTimeField(default=timezone.now, editable=False)
    modified = models.DateTimeField(auto_now=True)
    users = models.ManyToManyField(
        "users.User",
        through="OrganizationUser",
        related_name="%(app_label)s_%(class)s",
    )
    slug = models.SlugField(
        max_length=200,
        unique=True,
        validators=[
            RegexValidator(
                ALL_DIGITS_SLUG,
                inverse_match=True,
                message=_("A slug cannot be only digits."),
            )
        ],
        help_text=_("The name in all lowercase, suitable for URL identification"),
    )
    is_accepting_events = models.BooleanField(
        default=True,
        help_text=(
            "When false, every incoming event for this organization is "
            "rejected with a 429. Set by hand only: quota enforcement uses "
            "event_throttle_rate instead, so this stays off until someone "
            "turns it back on."
        ),
    )
    event_throttle_rate = models.PositiveSmallIntegerField(
        default=0,
        validators=[MaxValueValidator(100)],
        help_text=(
            "Percentage of this organization's incoming events to drop. Set "
            "automatically by the quota check, which overwrites anything "
            "entered here; 100 rejects everything, as clearing "
            "is_accepting_events does."
        ),
    )
    open_membership = models.BooleanField(
        default=True, help_text="Allow any organization member to join any team"
    )
    scrub_ip_addresses = models.BooleanField(
        default=True,
        help_text="Default for whether projects should script IP Addresses",
    )
    metered_billing_enabled = models.BooleanField(
        default=False,
        help_text="Opt-in: charge for billable events above plan quota via "
        "Stripe metered billing, up to overage_spend_cap_cents.",
    )
    overage_spend_cap_cents = models.PositiveIntegerField(
        default=0,
        help_text="Max overage spend per billing cycle, in cents. Metered "
        "billing stops reporting (and throttling resumes) once reached.",
    )
    # The last cycle-to-date overage total sent to the Stripe meter, and when it
    # was measured. The meter aggregates by ``last`` and every report is
    # recomputed from current data, so this is never the figure's source; it
    # floors the spend cap within a cycle (a lowered cap stops growth, it
    # doesn't retract billed usage) and skips unchanged or out-of-order
    # reports. Per organization because the meter aggregates per customer,
    # which the organization owns.
    overage_last_reported_units = models.PositiveBigIntegerField(
        default=0,
        help_text="Cycle-to-date billable overage last reported to the meter.",
    )
    overage_last_reported_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Measurement time of the last overage report.",
    )
    # The quota overage is measured against for the current cycle: the largest
    # the plan has held during it, so a mid-cycle downgrade can't turn usage
    # that was within quota when it happened into billable overage.
    overage_cycle_start = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Billing cycle the overage quota high-water mark belongs to.",
    )
    overage_cycle_quota = models.PositiveBigIntegerField(
        default=0,
        help_text="Largest plan event quota held during that cycle.",
    )
    stripe_customer_id = models.CharField(max_length=28, blank=True)
    stripe_primary_subscription = models.ForeignKey(
        "stripe.StripeSubscription",
        on_delete=models.SET_NULL,
        blank=True,
        null=True,
        related_name="+",
    )
    is_deleted = models.BooleanField(default=False)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=~Q(slug__regex=ALL_DIGITS_SLUG),
                name="organization_slug_not_all_digits",
            ),
        ]

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        new = False
        if not self.pk:
            new = True
        set_unique_slug(
            self,
            self.name,
            suffixes=random_slug_suffixes(),
            reserved=RESERVED_ORGANIZATION_SLUGS,
            update_fields=kwargs.get("update_fields"),
        )
        super().save(*args, **kwargs)
        if new:
            clear_metrics_cache()

    def delete(self, *args, **kwargs):
        """Soft-delete: mark as deleted and enqueue async cleanup."""
        from apps.organizations_ext.tasks import delete_organization

        self.is_deleted = True
        self.save(update_fields=["is_deleted"])
        delete_organization.enqueue(self.pk)

    def force_delete(self, *args, **kwargs):
        """Actually delete the organization and all related data from the DB."""
        super().delete(*args, **kwargs)
        clear_metrics_cache()

    def add_user(self, user, role=OrganizationUserRole.MEMBER):
        """
        Add a user. The first one gets the owner role and, unless a pending
        invite already is, becomes the billing contact.
        """
        is_first = not self.users.exists()
        if is_first:
            role = OrganizationUserRole.OWNER
        return OrganizationUser.objects.create(
            user=user,
            organization=self,
            role=role,
            is_billing_contact=is_first
            and not self.organization_users.filter(is_billing_contact=True).exists(),
        )

    async def aadd_user(self, user, role=OrganizationUserRole.MEMBER):
        """Async version of ``add_user``."""
        return await sync_to_async(self.add_user)(user, role)

    def get_billing_email(self) -> str | None:
        """
        Where billing email goes: the billing contact, or the longest-standing
        owner when there is no contact or the contact hasn't accepted their
        invite.
        """
        return (
            self.organization_users.filter(
                Q(is_billing_contact=True) | Q(role=OrganizationUserRole.OWNER),
                user__isnull=False,
            )
            .order_by("-is_billing_contact", "id")
            .values_list("user__email", flat=True)
            .first()
        )

    def get_user_scopes(self, user):
        org_user = self.organization_users.get(user=user)
        return org_user.get_scopes()

    @sync_to_async
    def set_billing_contact(self, member: "OrganizationUser"):
        """
        Make ``member`` the only billing contact.

        Sync because select_for_update needs a transaction, and Django's async
        ORM runs on the sync connection, which async_atomic() doesn't cover.
        """
        with transaction.atomic():
            # Without the lock, a transfer that commits between the two updates
            # leaves a contact the first one never saw, and the second violates
            # the constraint. NO KEY, so inserts that reference the
            # organization, ingest included, aren't blocked.
            Organization.objects.select_for_update(no_key=True).get(pk=self.pk)
            members = OrganizationUser.objects.filter(organization=self)
            # Cleared first: a unique index is checked row by row.
            members.filter(is_billing_contact=True).exclude(pk=member.pk).update(
                is_billing_contact=False
            )
            if not members.filter(pk=member.pk).update(is_billing_contact=True):
                # Removed meanwhile; roll back so the old contact stays.
                raise OrganizationUser.DoesNotExist
        member.is_billing_contact = True


class OrganizationUser(OrgScopedModel, models.Model):
    org_field = "organization_id"

    created = models.DateTimeField(default=timezone.now, editable=False)
    modified = models.DateTimeField(auto_now=True)
    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="organization_users"
    )
    user = models.ForeignKey(
        "users.User",
        blank=True,
        null=True,
        on_delete=models.CASCADE,
        related_name="organizations_ext_organizationuser",
    )
    role = models.PositiveSmallIntegerField(choices=OrganizationUserRole.choices)
    email = models.EmailField(
        blank=True, null=True, help_text="Email for pending invite"
    )
    # db_default because the previous release inserts members without it while
    # it runs against this schema.
    is_billing_contact = models.BooleanField(
        default=False,
        db_default=False,
        help_text="Quota email goes here, and a new Stripe customer is created "
        "with this address. Grants no permissions besides handing the "
        "designation to another member.",
    )

    class Meta:
        unique_together = (("user", "organization"), ("email", "organization"))
        constraints = [
            models.UniqueConstraint(
                fields=["organization"],
                condition=Q(is_billing_contact=True),
                name="one_billing_contact_per_org",
                violation_error_message=_(
                    "This organization already has a billing contact. Clear it "
                    "and save before choosing another."
                ),
            )
        ]

    def __str__(self):
        if self.user:
            return f"{self.user} {self.organization.name}"
        return self.email

    def get_email(self):
        if self.user:
            return self.user.email
        return self.email

    def get_role(self):
        return self.get_role_display().lower()

    def get_scopes(self):
        role = OrganizationUserRole.get_role(self.role)
        return role["scopes"]

    @property
    def pending(self):
        return self.user_id is None

    @property
    def is_active(self):
        """Non pending means active"""
        return not self.pending


class OrganizationOwner(models.Model):
    """
    Superseded by ``OrganizationUser.is_billing_contact``; don't use.

    Kept so the previous release can run against this schema, during a rolling
    upgrade or after a downgrade. The triggers in migration 0019 copy each new
    designation between the two. Drop them and this model together in a later
    release.
    """

    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="owner"
    )
    organization_user = models.OneToOneField(OrganizationUser, on_delete=models.CASCADE)

    def __str__(self):
        return f"{self.organization}: {self.organization_user}"


class OrganizationSocialApp(models.Model):
    """
    Associate organization with social app, for authentication purposes.
    Example: If Foo org has social app FooGoogle, then any user logging in via FooGoogle
    OAuth must be automatically assigned to the Foo org.
    """

    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)
    social_app = models.OneToOneField(SocialApp, on_delete=models.CASCADE)
    is_public = models.BooleanField(
        default=False,
        help_text="Show this sign-in option on the instance-wide login page, "
        "alongside the instance's own providers. When false it appears only on "
        "the organization's own login page. Settable here only — the "
        "organization API never writes it.",
    )
    # db_default because the previous release inserts links without it while it
    # runs against this schema.
    is_approved = models.BooleanField(
        default=False,
        db_default=False,
        help_text="Nobody can log in through this provider until a server admin "
        "approves it. Logging in gives access to the whole account, so approve "
        "only a provider you trust to say who each user is. An organization "
        "manager changing the server URL clears this. Clearing it doesn't end "
        "existing sessions.",
    )
    # What get_issuer returned when the approval was last withdrawn. Blank if it
    # never was, or on a server that upgraded with the provider unapproved.
    previous_issuer = models.TextField(blank=True, default="", db_default="")

    def withdraw_approval(self, app: SocialApp):
        """Without saving. The app is as it was approved, before any change."""
        if self.is_approved:
            self.previous_issuer = get_issuer(app)
        self.is_approved = False

    def keeps_app_when_deleted(self) -> bool:
        """
        Whether the app stays, as a server-wide login option. A self-hosted
        server's other organizations may rely on it, and its admin approved it.
        """
        return self.is_approved and not settings.BILLING_ENABLED


@receiver(pre_delete, sender=OrganizationSocialApp)
def decide_if_app_is_kept(instance: OrganizationSocialApp, **kwargs):
    # As it is now, not when it was loaded: a change of issuer meanwhile would
    # leave one that nobody approved as a server-wide login option. A link that
    # is already gone was decided on by whoever deleted it.
    link = (
        OrganizationSocialApp.objects.select_for_update().filter(pk=instance.pk).first()
    )
    instance._keeps_app = link is None or link.keeps_app_when_deleted()


@receiver(post_delete, sender=OrganizationSocialApp)
def delete_unlinked_social_app(instance: OrganizationSocialApp, **kwargs):
    """
    A SocialApp without a link is a server-wide provider, so one that outlived
    its organization would be offered to everyone.
    """
    if instance._keeps_app:
        return
    app = SocialApp.objects.filter(pk=instance.social_app_id).first()
    if app is None:
        return
    get_app_accounts(app).delete()
    app.delete()


def get_app_accounts(app: SocialApp) -> models.QuerySet[SocialAccount]:
    """
    Accounts only this app can log in. They are useless without it, and allauth
    fails to list a user's accounts when one has no app.
    """
    # What allauth stores as the account's provider
    provider = app.provider_id or app.provider
    # Including those from settings
    apps = get_social_adapter().list_apps(None, provider=provider)
    if any(other.pk != app.pk for other in apps):
        return SocialAccount.objects.none()
    return SocialAccount.objects.filter(provider=provider)


def get_app_fingerprint(app: SocialApp) -> str:
    """Changes with anything that decides who vouches for the app's users."""
    values = [app.provider, app.provider_id, app.client_id, app.settings]
    # Settings of an app from Django settings can hold any object
    dumped = json.dumps(values, sort_keys=True, default=str)
    return hashlib.sha256(dumped.encode()).hexdigest()


# The settings of an app that decide which server says who a user is, for each
# provider type that allauth reads them for
ISSUER_SETTINGS = {
    "openid_connect": ("server_url", "openid_configuration_overrides", "uid_field"),
    "gitlab": ("gitlab_url",),
    "microsoft": ("login_url", "tenant", "graph_url"),
    "nextcloud": ("server",),
    "okta": ("uid_field",),
}
# Those that decide which accounts it can then log in, for any type
TRUST_SETTINGS = ("email_authentication", "verified_email")


def get_issuer(app: SocialApp) -> str:
    """
    What to check before approving an app: who says who a user is, and what it is
    believed about. In ASCII, so that a lookalike letter stands out.
    """
    app_settings = app.settings if isinstance(app.settings, dict) else {}
    # The usual case is only a URL
    parts = [] if app.provider == "openid_connect" else [app.provider]
    for name in (*ISSUER_SETTINGS.get(app.provider, ()), *TRUST_SETTINGS):
        if name == "server_url":
            parts.append(str(app_settings.get(name) or "").strip())
        elif name in app_settings:
            parts.append(f"{name}={json.dumps(app_settings[name], sort_keys=True)}")
    issuer = " ".join(filter(None, parts))
    return issuer.encode("ascii", "backslashreplace").decode()
