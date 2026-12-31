from allauth.socialaccount.admin import SocialAppAdmin, SocialAppForm
from allauth.socialaccount.models import SocialAccount, SocialApp
from asgiref.sync import async_to_sync
from django import forms
from django.conf import settings
from django.contrib import admin, messages
from django.core.exceptions import ValidationError
from django.forms import BaseInlineFormSet
from django.utils.html import format_html

from apps.stripe.models import StripeSubscription
from apps.stripe.utils import get_stripe_link

from .models import (
    Organization,
    OrganizationSocialApp,
    OrganizationUser,
    get_app_accounts,
    get_app_fingerprint,
    get_current_period_dates,
    get_event_counts,
    get_issuer,
)

ORGANIZATION_LIST_FILTER = (
    "is_active",
    "is_accepting_events",
)


class OrganizationUserFormSet(BaseInlineFormSet):
    def clean(self):
        super().clean()
        # Each form is validated against the database, not against the others.
        contacts = [
            form
            for form in self.forms
            if form.cleaned_data.get("is_billing_contact")
            and not form.cleaned_data.get("DELETE")
        ]
        if len(contacts) > 1:
            raise ValidationError("Choose only one billing contact.")


class OrganizationUserInline(admin.StackedInline):
    raw_id_fields = ("user",)
    model = OrganizationUser
    formset = OrganizationUserFormSet
    extra = 0


class OrganizationSubscriptionInline(admin.StackedInline):
    model = StripeSubscription
    extra = 0
    readonly_fields = [field.name for field in StripeSubscription._meta.fields]


def list_deleted_social_apps(request, links, to_delete, perms_needed):
    """Add the apps that go with their links to a delete confirmation page."""
    for link in links:
        if link.keeps_app_when_deleted():
            continue
        if not request.user.has_perm("socialaccount.delete_socialapp"):
            perms_needed.add("social application")
        count = get_app_accounts(link.social_app).count()
        to_delete.append(
            f"Social application: {link.social_app} and the {count} "
            "user connections to it"
        )


class OrganizationAdmin(admin.ModelAdmin):
    prepopulated_fields = {"slug": ("name",)}
    search_fields = ["name"]
    list_display = [
        "name",
        "is_active",
        "is_accepting_events",
    ]
    readonly_fields = (
        "created",
        "issue_events",
        "transaction_events",
        "uptime_check_events",
        "log_events",
        "file_size",
        "total_events",
    )
    list_filter = ORGANIZATION_LIST_FILTER
    inlines = [OrganizationUserInline]
    show_full_result_count = False

    def get_readonly_fields(self, request, obj=None):
        fields = list(super().get_readonly_fields(request, obj))
        fields = list(self.readonly_fields)
        if settings.BILLING_ENABLED:
            fields += ["customer_link", "subscription_link", "max_events"]
        return fields

    def get_inlines(self, request, obj=None):
        inlines = list(self.inlines)
        if settings.BILLING_ENABLED:
            inlines.append(OrganizationSubscriptionInline)
        return inlines

    def get_deleted_objects(self, objs, request):
        deleted = super().get_deleted_objects(objs, request)
        links = OrganizationSocialApp.objects.filter(organization__in=objs)
        list_deleted_social_apps(request, links, deleted[0], deleted[2])
        return deleted

    def _get_event_counts(self, obj):
        """Cached per-request event counts for the detail page."""
        if not hasattr(obj, "_event_counts_cache"):
            period = async_to_sync(get_current_period_dates)(obj)
            start, end = period if period else (None, None)
            obj._event_counts_cache = async_to_sync(get_event_counts)(
                obj.id, start, end
            )
        return obj._event_counts_cache

    def issue_events(self, obj):
        return self._get_event_counts(obj).issue_event_count

    def transaction_events(self, obj):
        return self._get_event_counts(obj).transaction_count

    def uptime_check_events(self, obj):
        return self._get_event_counts(obj).uptime_check_event_count

    def log_events(self, obj):
        return self._get_event_counts(obj).log_count

    def file_size(self, obj):
        return f"{self._get_event_counts(obj).file_size} MB"

    def total_events(self, obj):
        return self._get_event_counts(obj).total_event_count

    def max_events(self, obj):
        if obj.stripe_primary_subscription:
            return obj.stripe_primary_subscription.price.product.events

    def customer_link(self, obj):
        if customer_id := obj.stripe_customer_id:
            return format_html(
                '<a href="{}" target="_blank">{}</a>',
                get_stripe_link(customer_id),
                customer_id,
            )

    def subscription_link(self, obj):
        if subscription_id := obj.stripe_primary_subscription_id:
            return format_html(
                '<a href="{}" target="_blank">{}</a>',
                get_stripe_link(subscription_id),
                subscription_id,
            )

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if settings.BILLING_ENABLED:
            qs = qs.select_related("stripe_primary_subscription__price__product")
        return qs


class OrganizationUserAdmin(admin.ModelAdmin):
    raw_id_fields = ("user", "organization")
    list_display = ["user", "organization", "role", "email"]
    search_fields = ("email", "user__email", "organization__name")
    list_filter = ("role",)


class SecretSocialAppForm(SocialAppForm):
    """Never shows the stored secret, which may belong to a customer."""

    # Set for each request by SecretSocialAppAdmin.get_form
    user = None

    secret = forms.CharField(
        max_length=SocialApp._meta.get_field("secret").max_length,
        required=False,
        widget=forms.PasswordInput(
            attrs={"size": "100", "autocomplete": "new-password"}
        ),
    )
    # So that saving a page opened earlier can't bring back an issuer that was
    # replaced since, under the approval of the new one.
    shown = forms.CharField(required=False, widget=forms.HiddenInput)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # So that leaving it blank isn't logged as a change
        self.initial["secret"] = ""
        if self.instance.pk:
            self.fields["secret"].help_text = "Leave blank to keep the current secret."
            self.fields["shown"].initial = get_app_fingerprint(self.instance)

    def clean(self):
        cleaned_data = super().clean()
        if not self.instance.pk:
            return cleaned_data
        # The organization API and approving take the same lock.
        list(
            OrganizationSocialApp.objects.select_for_update().filter(
                social_app=self.instance
            )
        )
        current = SocialApp.objects.get(pk=self.instance.pk)
        if cleaned_data.get("shown") != get_app_fingerprint(current):
            raise ValidationError(
                "This application changed while the page was open. Reload it."
            )
        if not self.user.is_superuser:
            # These decide where the stored secret is sent and whose word is
            # taken for who a user is, superusers included.
            for name in ("provider", "provider_id", "client_id", "settings"):
                if name in cleaned_data and cleaned_data[name] != getattr(
                    current, name
                ):
                    self.add_error(name, "Only a superuser can change this.")
        if not cleaned_data.get("secret"):
            cleaned_data["secret"] = current.secret
        self.current = current
        return cleaned_data

    def clean_settings(self):
        app_settings = self.cleaned_data["settings"]
        if app_settings is None:  # Left blank
            return {}
        if not isinstance(app_settings, dict) or not isinstance(
            app_settings.get("server_url", ""), str
        ):
            raise ValidationError("Enter an object. A server_url must be text.")
        return app_settings


class SecretSocialAppAdmin(SocialAppAdmin):
    form = SecretSocialAppForm

    def has_add_permission(self, request):
        # A new app can reuse the provider ID of an existing one, and with it the
        # accounts, which only superusers may change the issuer of.
        return request.user.is_superuser and super().has_add_permission(request)

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        if not change:
            return
        old = form.current
        link = OrganizationSocialApp.objects.filter(social_app=obj).first()
        # What allauth finds accounts by
        same_accounts = (old.provider_id or old.provider) == (
            obj.provider_id or obj.provider
        )
        if link is None or (same_accounts and get_issuer(old) == get_issuer(obj)):
            return
        withdraw = link.is_approved and count_existing_logins(obj) > 0
        if withdraw:
            link.withdraw_approval(old)
        if not same_accounts:
            link.previous_issuer = ""
        link.save(update_fields=["is_approved", "previous_issuer"])
        if not withdraw:
            return
        self.message_user(
            request,
            "Nobody can log in through this provider until it is approved again "
            "under Organization social apps, which asks what to do with the "
            "accounts that already use it.",
            messages.WARNING,
        )

    def get_form(self, request, obj=None, change=False, **kwargs):
        form = super().get_form(request, obj, change, **kwargs)
        form.user = request.user  # A new class for every request
        return form

    def get_fields(self, request, obj=None):
        fields = super().get_fields(request, obj)
        if obj and not self.has_change_permission(request, obj):
            # A read-only page shows the stored value instead of the form field.
            return [field for field in fields if field not in ("secret", "shown")]
        return fields

    def lookup_allowed(self, lookup, value, request):
        # ?secret__startswith= would reveal it one letter at a time.
        if lookup.partition("__")[0] in ("secret", "key", "settings"):
            return False
        return super().lookup_allowed(lookup, value, request)


def has_unchecked_logins(link: OrganizationSocialApp) -> bool:
    """Whether approving it lets another issuer log in as accounts that exist."""
    return (
        not link.is_approved
        and link.previous_issuer != get_issuer(link.social_app)
        and count_existing_logins(link.social_app) > 0
    )


def count_existing_logins(app: SocialApp) -> int:
    """Including those of another app with the same provider ID, if there is one."""
    return SocialAccount.objects.filter(
        provider=app.provider_id or app.provider
    ).count()


class OrganizationSocialAppForm(forms.ModelForm):
    # The issuer the admin was shown, so that swapping it while the page is
    # open doesn't get the new one approved.
    shown_issuer = forms.CharField(required=False, widget=forms.HiddenInput)
    # Accounts are found by the ID the provider gives each user, which means
    # nothing coming from another server.
    existing_logins = forms.ChoiceField(
        required=False,
        label="Is this still the login server these accounts used?",
        choices=[
            ("keep", "Yes. Keep their logins."),
            ("remove", "No, or not sure. Remove their logins."),
        ],
        widget=forms.RadioSelect,
    )
    # Set for each request by OrganizationSocialAppAdmin.get_form
    user = None
    logins_to_remove = None
    removed_count = 0

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            app = self.instance.social_app
            self.fields["shown_issuer"].initial = get_issuer(app)
            recovery = (
                "can set one with the password reset email"
                if settings.EMAIL_ENABLED
                else "need a server admin to set one, as this server sends no email"
            )
            self.fields["existing_logins"].help_text = (
                f"Needed to approve it: {count_existing_logins(app)} accounts have "
                "logged in through this provider. Compare the issuer with the "
                "previous one, and don't rely only on the organization's word: "
                "whoever runs the server can log in as any of them. Removing their "
                "logins keeps the accounts, but those without a password "
                f"{recovery}. They can connect the provider again in their profile "
                'only while "is public" is checked.'
            )

    def clean(self):
        cleaned_data = super().clean()
        choice = cleaned_data.get("existing_logins")
        if choice and not cleaned_data.get("is_approved"):
            raise ValidationError(
                "Their logins are only kept or removed when you approve the provider."
            )
        if self.instance.pk and cleaned_data.get("is_approved"):
            # Held until the admin view's transaction commits. Changing the
            # issuer takes the same lock.
            link = OrganizationSocialApp.objects.select_for_update().get(
                pk=self.instance.pk
            )
            if cleaned_data.get("shown_issuer") != get_issuer(link.social_app):
                raise ValidationError(
                    "The issuer changed while this page was open. Reload and check it."
                )
            # Its word then counts for who a user is, superusers included. Adding
            # a link approves nothing new: without one the app is server-wide.
            if not link.is_approved and not self.user.is_superuser:
                self.add_error("is_approved", "Only a superuser can approve this.")
            elif has_unchecked_logins(link):
                self._check_existing_logins(link.social_app, choice)
            elif choice:
                raise ValidationError(
                    "The provider changed while this page was open. Reload it."
                )
        return cleaned_data

    def _check_existing_logins(self, app: SocialApp, choice: str | None):
        if not choice:
            raise ValidationError(
                "Accounts have logged in through this provider. Choose whether to "
                "keep their logins."
            )
        if choice == "remove":
            self.logins_to_remove = get_app_accounts(app)
            if not self.logins_to_remove.exists():
                raise ValidationError(
                    "Another social application has the same provider ID, so their "
                    "logins can't be told apart. Give this one its own ID first, "
                    "which also changes its callback URL."
                )


class OrganizationSocialAppAdmin(admin.ModelAdmin):
    form = OrganizationSocialAppForm
    fields = [
        "organization",
        "social_app",
        "issuer",
        "client_id",
        "is_approved",
        "approved_before",
        "existing_logins",
        "is_public",
        "shown_issuer",
    ]
    raw_id_fields = ["organization", "social_app"]
    # is_approved isn't editable in the list, where the issuer check can't run.
    list_display = ["organization", "social_app", "issuer", "is_approved", "is_public"]
    list_select_related = ["organization", "social_app"]
    # Django admin is the only place is_public can be set, so make promoting an
    # app to the instance-wide login page a changelist toggle.
    list_editable = ["is_public"]
    list_filter = ("is_approved", "is_public")
    search_fields = ("organization__name", "social_app__name")

    def get_form(self, request, obj=None, change=False, **kwargs):
        form = super().get_form(request, obj, change, **kwargs)
        form.user = request.user  # A new class for every request
        return form

    def get_fields(self, request, obj=None):
        fields = super().get_fields(request, obj)
        if (
            obj
            and self.has_change_permission(request, obj)
            and has_unchecked_logins(obj)
        ):
            return fields
        hidden = ("approved_before", "existing_logins")
        return [field for field in fields if field not in hidden]

    def get_readonly_fields(self, request, obj=None):
        # Pointing a link at another app would approve one whose issuer wasn't
        # shown, and leave the old one without a link: server-wide.
        fixed = ["organization", "social_app"] if obj else []
        return ["issuer", "client_id", "approved_before", *fixed]

    @admin.display(description="Issuer")
    def issuer(self, obj):
        return get_issuer(obj.social_app) if obj.pk else ""

    @admin.display(description="Previous issuer")
    def approved_before(self, obj):
        return obj.previous_issuer or "Unknown"

    @admin.display(description="Client ID")
    def client_id(self, obj):
        return obj.social_app.client_id if obj.pk else ""

    def get_changeform_initial_data(self, request):
        # A link added here is made by a server admin, who is approving it.
        return {"is_approved": True, **super().get_changeform_initial_data(request)}

    def save_model(self, request, obj, form, change):
        # Only what was edited: writing back is_approved as it was when the page
        # loaded could undo a withdrawal.
        fields = [
            f for f in form.changed_data if f not in ("shown_issuer", "existing_logins")
        ]
        if change and "is_approved" in fields and not obj.is_approved:
            # The API may have withdrawn it since this page's form was loaded
            link = OrganizationSocialApp.objects.select_for_update().get(pk=obj.pk)
            link.withdraw_approval(link.social_app)
            obj.previous_issuer = link.previous_issuer
            fields.append("previous_issuer")
        # The list has another form
        if getattr(form, "logins_to_remove", None) is not None:
            deleted = form.logins_to_remove.delete()[1]
            form.removed_count = deleted.get(SocialAccount._meta.label, 0)
        obj.save(update_fields=fields if change else None)

    def construct_change_message(self, request, form, formsets, add=False):
        message = super().construct_change_message(request, form, formsets, add)
        if count := getattr(form, "removed_count", 0):
            message.append(
                {"deleted": {"name": "logins through it", "object": str(count)}}
            )
        return message

    def get_deleted_objects(self, objs, request):
        deleted = super().get_deleted_objects(objs, request)
        list_deleted_social_apps(request, objs, deleted[0], deleted[2])
        return deleted


admin.site.register(Organization, OrganizationAdmin)
admin.site.register(OrganizationUser, OrganizationUserAdmin)
admin.site.register(OrganizationSocialApp, OrganizationSocialAppAdmin)
admin.site.unregister(SocialApp)
admin.site.register(SocialApp, SecretSocialAppAdmin)
