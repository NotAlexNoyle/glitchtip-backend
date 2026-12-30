import json
from importlib import import_module
from unittest import mock

from allauth.socialaccount.models import SocialAccount, SocialApp, SocialLogin
from asgiref.sync import async_to_sync
from django.apps import apps
from django.contrib.auth.models import Permission
from django.core.exceptions import PermissionDenied
from django.db import connection
from django.test import RequestFactory, TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from model_bakery import baker

from apps.organizations_ext.models import (
    OrganizationSocialApp,
    get_app_accounts,
    get_app_fingerprint,
)
from apps.organizations_ext.social_app_api import save_linked_social_app
from apps.users.models import User
from apps.users.tests.test_sso_totp import log_in_with_sso
from apps.users.utils import org_social_apps_for_login
from glitchtip.adapters import CustomSocialAccountAdapter


@override_settings(BILLING_ENABLED=False)
class SocialAppApprovalTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.owner = baker.make("users.user")
        cls.organization = baker.make("organizations_ext.Organization")
        cls.organization.add_user(cls.owner)
        cls.app = baker.make(
            SocialApp,
            name="Acme",
            provider="openid_connect",
            provider_id="acme",
            client_id="acme-client",
            secret="stored-secret",
            settings={"server_url": "https://idp.example.com"},
        )
        cls.link = baker.make(
            OrganizationSocialApp,
            organization=cls.organization,
            social_app=cls.app,
            is_approved=True,
        )
        cls.linked_user = baker.make("users.user")
        baker.make(SocialAccount, user=cls.linked_user, provider="acme", uid="linked")

    def update_through_api(self, **payload):
        self.client.force_login(self.owner)
        return self.client.put(
            reverse(
                "api:update_organization_social_app",
                args=[self.organization.slug, self.app.pk],
            ),
            {"name": "Acme", "clientID": "acme-client", **payload},
            content_type="application/json",
        )

    def test_unusable_provider_logs_nobody_in(self):
        def approve():
            self.link.is_approved = True
            self.link.save()

        def withdraw():
            self.link.is_approved = False
            self.link.save()

        def soft_delete():
            self.organization.is_deleted = True
            self.organization.save()

        # Approved first: it shows that these logins work when allowed.
        for state, expected in ((approve, True), (withdraw, False)):
            state()
            self._check_logins(state.__name__, expected)
        approve()
        soft_delete()
        # It stays as a server-wide login option, which others may rely on
        self._check_logins("soft_delete", True)
        with override_settings(BILLING_ENABLED=True):
            self._check_logins("soft_delete_with_billing", False)

    def test_deleting_a_provider_during_a_login_stops_it(self):
        OrganizationSocialApp.objects.update(is_approved=False)
        original = CustomSocialAccountAdapter.apre_social_login

        async def delete_first(adapter, request, sociallogin):
            await self.app.adelete()
            await original(adapter, request, sociallogin)

        with mock.patch.object(
            CustomSocialAccountAdapter, "apre_social_login", delete_first
        ):
            log_in_with_sso(self.client, "acme", sub="linked")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_approval_does_not_cover_a_login_through_the_previous_issuer(self):
        # The manager's own issuer answers slowly. Meanwhile they put the real one
        # back, and an admin approves that.
        def replace_issuer():
            self.app.settings = {"server_url": "https://real.example.com"}
            self.app.save()

        log_in_with_sso(self.client, "acme", meanwhile=replace_issuer, sub="linked")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_only_logins_through_the_provider_are_blocked(self):
        # An admin may reuse a provider's name as the ID of a linked app
        github = baker.make(
            OrganizationSocialApp,
            organization=self.organization,
            social_app__provider="github",
            social_app__provider_id="github",
            social_app__client_id="linked",
        )
        server_wide = baker.make(SocialApp, provider="github", client_id="server-wide")
        account = baker.make(SocialAccount, provider="github")
        login = SocialLogin(provider=server_wide.get_provider(None), account=account)
        check = async_to_sync(CustomSocialAccountAdapter().apre_social_login)
        check(None, login)
        # Resumed logins look the app up by name and client ID, and may find this
        SocialApp.objects.filter(pk=server_wide.pk).update(client_id="linked")
        server_wide.refresh_from_db()
        with self.assertRaises(PermissionDenied):
            check(None, login)
        github.delete()
        self.assertTrue(SocialAccount.objects.filter(pk=account.pk).exists())

    def _check_logins(self, state, expected):
        with self.subTest(state=state, login="existing account"):
            self.client.logout()
            log_in_with_sso(self.client, "acme", sub="linked")
            self.assertIs("_auth_user_id" in self.client.session, expected)
        with self.subTest(state=state, login="signup"):
            self.client.logout()
            email = f"{state}@example.com"
            log_in_with_sso(self.client, "acme", sub=state, email=email)
            self.assertIs(User.objects.filter(email=email).exists(), expected)
        with self.subTest(state=state, login="connect"):
            self.client.force_login(self.owner)
            uid = f"{state}-connect"
            log_in_with_sso(self.client, "acme", process="connect", sub=uid)
            self.assertIs(SocialAccount.objects.filter(uid=uid).exists(), expected)

    def test_withdrawn_provider_cannot_finish_a_signup(self):
        # Without an email from the provider, allauth asks for one and keeps the
        # login in the session meanwhile.
        for is_approved in (True, False):
            with self.subTest(is_approved=is_approved):
                self.client.logout()
                OrganizationSocialApp.objects.update(is_approved=True)
                log_in_with_sso(self.client, "acme", sub=f"new-{is_approved}")
                OrganizationSocialApp.objects.update(is_approved=is_approved)
                email = f"{is_approved}@example.com"
                self.client.post(
                    "/_allauth/browser/v1/auth/provider/signup",
                    {"email": email},
                    content_type="application/json",
                )
                self.assertIs(User.objects.filter(email=email).exists(), is_approved)

    def test_signup_cannot_finish_under_another_issuer(self):
        # Approved while it answered, and so is the one that replaced it. The
        # sub is someone else's there.
        log_in_with_sso(self.client, "acme", sub="new")
        self.app.settings = {"server_url": "https://real.example.com"}
        self.app.save()
        self.client.post(
            "/_allauth/browser/v1/auth/provider/signup",
            {"email": "new@example.com"},
            content_type="application/json",
        )
        self.assertFalse(User.objects.filter(email="new@example.com").exists())

    def test_sync_token_login_refuses_organization_providers(self):
        def login(app):
            sociallogin = SocialLogin(provider=app.get_provider(None))
            CustomSocialAccountAdapter().pre_social_login(None, sociallogin)

        google = baker.make(SocialApp, provider="google", client_id="google")
        login(google)
        deleted = baker.make(SocialApp, provider="google")
        SocialApp.objects.filter(pk=deleted.pk).delete()
        with self.assertRaises(PermissionDenied):
            login(deleted)
        with self.assertRaises(PermissionDenied):
            login(self.app)
        adapter = CustomSocialAccountAdapter(RequestFactory().get("/"))
        for app, is_allowed in ((google, True), (self.app, False)):
            with self.subTest(app=app):
                sociallogin = SocialLogin(provider=app.get_provider(None))
                self.assertIs(adapter.is_open_for_signup(None, sociallogin), is_allowed)
                listed = [p.app for p in adapter.list_providers(adapter.request)]
                self.assertIs(app in listed, is_allowed)

    def test_nobody_joins_through_an_unapproved_provider(self):
        # A login waiting for a second factor may outlive the approval
        for approved in (True, False):
            with self.subTest(approved=approved):
                OrganizationSocialApp.objects.update(is_approved=approved)
                login = SocialLogin(
                    provider=self.app.get_provider(None),
                    account=SocialAccount(provider="acme"),
                )
                self.assertIs(org_social_apps_for_login(login).exists(), approved)

    def test_api_keeps_approval_until_the_issuer_changes(self):
        # As an admin may have entered it. The API strips the slash of new ones.
        self.app.settings = {"server_url": "https://idp.example.com/"}
        self.app.save()
        same = "https://IDP.example.com/.well-known/openid-configuration"
        other = "https://other.example.com"
        cases = [
            # The stored secret must not be sent to a host its owner didn't pick
            ({"serverUrl": other}, 400, True),
            ({"serverUrl": same}, 200, True),
            ({"serverUrl": same, "clientSecret": "rotated"}, 200, True),
            ({"serverUrl": other, "clientSecret": "new"}, 200, False),
        ]
        for payload, status, is_approved in cases:
            with self.subTest(payload=payload):
                res = self.update_through_api(**payload)
                self.assertEqual(res.status_code, status)
                if status == 200:
                    self.assertIs(res.json()["isApproved"], is_approved)
                self.link.refresh_from_db()
                self.assertIs(self.link.is_approved, is_approved)
        self.app.refresh_from_db()
        self.assertEqual(self.app.settings["server_url"], other)

    def test_only_approved_providers_are_offered(self):
        org_url = reverse(
            "api:get_organization_login_settings", args=[self.organization.slug]
        )
        self.assertContains(self.client.get(org_url), "acme")
        OrganizationSocialApp.objects.update(is_approved=False, is_public=True)
        for url in (org_url, reverse("api:get_settings")):
            with self.subTest(url=url):
                self.assertNotContains(self.client.get(url), "acme")

    def test_allauth_lists_only_public_providers(self):
        baker.make(SocialApp, provider="github")
        config_url = "/_allauth/browser/v1/config"
        session_url = "/_allauth/browser/v1/auth/session"
        for is_public, is_approved, expected in (
            (False, True, {"github"}),
            (True, False, {"github"}),
            (True, True, {"github", "acme"}),
        ):
            OrganizationSocialApp.objects.update(
                is_public=is_public, is_approved=is_approved
            )
            with self.subTest(is_public=is_public, is_approved=is_approved):
                res = self.client.get(config_url)
                providers = res.json()["data"]["socialaccount"]["providers"]
                self.assertEqual({p["id"] for p in providers}, expected)
                flows = self.client.get(session_url).json()["data"]["flows"]
                listed = {p for flow in flows for p in flow.get("providers", [])}
                self.assertEqual(listed, expected)

    def test_provider_is_deleted_with_its_organization(self):
        # Has no provider_id, so other GitHub apps share its accounts
        github = baker.make(
            OrganizationSocialApp,
            organization=self.organization,
            social_app__provider="github",
        ).social_app
        gitlab = baker.make(
            OrganizationSocialApp,
            organization=self.organization,
            social_app__provider="gitlab",
        ).social_app
        baker.make(SocialApp, provider="github")
        shared = baker.make(SocialAccount, provider="github")
        baker.make(SocialAccount, provider="gitlab")
        with override_settings(BILLING_ENABLED=True):
            self.organization.force_delete()
        self.assertFalse(
            SocialApp.objects.filter(pk__in=[self.app.pk, github.pk, gitlab.pk])
        )
        self.assertEqual(list(SocialAccount.objects.all()), [shared])

    def test_self_hosted_provider_outlives_its_organization_if_approved(self):
        self.organization.force_delete()
        log_in_with_sso(self.client, "acme", sub="linked")
        self.assertIn("_auth_user_id", self.client.session)

    def test_unapproved_provider_is_deleted_with_its_link(self):
        OrganizationSocialApp.objects.update(is_approved=False)
        OrganizationSocialApp.objects.get().delete()
        self.assertFalse(SocialApp.objects.filter(pk=self.app.pk).exists())

    def test_deleting_a_link_goes_by_its_current_state(self):
        # Each was loaded before the change in the database
        loaded = OrganizationSocialApp.objects.get(pk=self.link.pk)
        OrganizationSocialApp.objects.filter(pk=self.link.pk).delete()
        loaded.delete()
        self.assertTrue(SocialApp.objects.filter(pk=self.app.pk).exists())
        loaded = baker.make(
            OrganizationSocialApp, social_app=self.app, is_approved=True
        )
        OrganizationSocialApp.objects.update(is_approved=False)
        with CaptureQueriesContext(connection) as queries:
            loaded.delete()
        self.assertFalse(SocialApp.objects.filter(pk=self.app.pk).exists())
        self.assertTrue(any("FOR UPDATE" in q["sql"] for q in queries))

    def test_migration_approves_providers_in_use(self):
        migration = import_module(
            "apps.organizations_ext.migrations.0020_organizationsocialapp_is_approved"
        )
        for billing_enabled in (True, False):
            OrganizationSocialApp.objects.update(is_approved=False)
            with (
                self.subTest(billing_enabled=billing_enabled),
                override_settings(BILLING_ENABLED=billing_enabled),
            ):
                migration.approve_existing(apps, None)
                self.link.refresh_from_db()
                self.assertIs(self.link.is_approved, not billing_enabled)

    @override_settings(
        SOCIALACCOUNT_PROVIDERS={"github": {"APPS": [{"client_id": "settings"}]}}
    )
    def test_accounts_of_an_app_in_settings_are_kept(self):
        github = baker.make(SocialApp, provider="github")
        baker.make(SocialAccount, provider="github")
        self.assertFalse(get_app_accounts(github).exists())

    def test_accounts_shared_with_another_app_are_kept(self):
        baker.make(SocialApp, provider="openid_connect", provider_id="acme")
        with override_settings(BILLING_ENABLED=True):
            self.link.delete()
        self.assertTrue(SocialAccount.objects.filter(provider="acme").exists())


@override_settings(BILLING_ENABLED=False)
class SocialAppAdminTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = baker.make("users.user", is_staff=True, is_superuser=True)
        cls.app = baker.make(
            SocialApp,
            name="Acme",
            provider="openid_connect",
            provider_id="acme",
            client_id="acme-client",
            secret="stored-secret",
            settings={"server_url": "https://idp.example.com"},
        )
        cls.link = baker.make(OrganizationSocialApp, social_app=cls.app)
        cls.other_app = baker.make(SocialApp, provider="github")

    def setUp(self):
        self.client.force_login(self.admin)

    def test_secret_is_never_shown_and_blank_keeps_it(self):
        url = reverse("admin:socialaccount_socialapp_change", args=[self.app.pk])
        self.assertNotContains(self.client.get(url), "stored-secret")
        viewer = baker.make("users.user", is_staff=True)
        viewer.user_permissions.add(Permission.objects.get(codename="view_socialapp"))
        self.client.force_login(viewer)
        res = self.client.get(url)
        self.assertContains(res, "acme-client")
        self.assertNotContains(res, "stored-secret")
        self.client.force_login(self.admin)
        for secret, stored in (("", "stored-secret"), ("new", "new")):
            with self.subTest(secret=secret):
                res = self.save_app(name="Renamed", secret=secret)
                self.assertEqual(res.status_code, 302)
                self.app.refresh_from_db()
                self.assertEqual(self.app.secret, stored)

    def save_app(self, **data):
        self.app.refresh_from_db()
        url = reverse("admin:socialaccount_socialapp_change", args=[self.app.pk])
        return self.client.post(
            url,
            {
                "provider": "openid_connect",
                "provider_id": "acme",
                "name": "Acme",
                "client_id": "acme-client",
                "settings": json.dumps(self.app.settings),
                "shown": get_app_fingerprint(self.app),
                **data,
            },
        )

    def test_secret_cannot_be_guessed_with_filters(self):
        url = reverse("admin:socialaccount_socialapp_changelist")
        self.assertEqual(
            self.client.get(url, {"name__startswith": "A"}).status_code, 200
        )
        for field in ("secret", "key", "settings"):
            res = self.client.get(url, {f"{field}__startswith": "s"})
            self.assertEqual(res.status_code, 400, field)

    def test_page_opened_before_an_issuer_change_cannot_undo_it(self):
        shown = get_app_fingerprint(self.app)
        old_settings = json.dumps(self.app.settings)
        self.app.settings = {"server_url": "https://new.example.com"}
        self.app.save()
        res = self.save_app(shown=shown, settings=old_settings)
        self.assertContains(res, "changed while the page was open")
        self.app.refresh_from_db()
        self.assertEqual(self.app.settings["server_url"], "https://new.example.com")

    def test_only_a_superuser_changes_who_is_trusted(self):
        staff = baker.make("users.user", is_staff=True)
        staff.user_permissions.add(
            *Permission.objects.filter(codename__endswith="_socialapp")
        )
        new = json.dumps({"server_url": "https://new.example.com"})
        self.client.force_login(staff)
        self.assertEqual(self.save_app(name="Renamed").status_code, 302)
        # Also without a link, or deleting it first would get around this
        OrganizationSocialApp.objects.update(is_approved=True)
        for linked in (True, False):
            for change in (
                {"settings": new},
                {"provider": "google"},
                {"provider_id": "other"},
                {"client_id": "other"},
            ):
                with self.subTest(linked=linked, change=change):
                    self.assertContains(self.save_app(**change), "Only a superuser")
            OrganizationSocialApp.objects.filter(pk=self.link.pk).delete()
        self.client.force_login(self.admin)
        self.assertEqual(self.save_app(settings=new).status_code, 302)

    def test_malformed_settings_are_refused_and_do_not_break_the_list(self):
        for value in ("[1]", '"x"', '{"server_url": 5}'):
            with self.subTest(value=value):
                self.assertContains(self.save_app(settings=value), "Enter an object")
        self.assertEqual(self.save_app(settings="").status_code, 302)
        SocialApp.objects.filter(pk=self.app.pk).update(settings=[1])
        url = reverse("admin:organizations_ext_organizationsocialapp_changelist")
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_changes_to_a_provider_wait_for_each_other(self):
        url = reverse(
            "admin:organizations_ext_organizationsocialapp_change", args=[self.link.pk]
        )
        approval = {"is_approved": "on", "shown_issuer": "https://idp.example.com"}
        payload = mock.Mock(server_url="https://idp.example.com", client_secret="")
        payload.configure_mock(name="Acme", client_id="acme-client")
        for name, change in (
            ("app", lambda: self.save_app(name="Renamed")),
            ("approval", lambda: self.client.post(url, approval)),
            ("api", lambda: save_linked_social_app.func(self.app.pk, payload)),
        ):
            with self.subTest(name), CaptureQueriesContext(connection):
                connection.queries_log.clear()
                change()
                sql = [q["sql"] for q in connection.queries_log]
                locks = [s for s in sql if "FOR UPDATE" in s]
                self.assertEqual(len(locks), 1, sql)
                # Nor does any of them write back the rest of the link
                writes = [s for s in sql if s.startswith('UPDATE "organizations_ext')]
                self.assertNotIn("is_public", "".join(writes))
        self.link.refresh_from_db()
        self.assertTrue(self.link.is_approved)

    def test_approving_needs_the_page_that_shows_the_issuer(self):
        url = reverse("admin:organizations_ext_organizationsocialapp_changelist")
        self.client.post(
            url,
            {
                "form-TOTAL_FORMS": 1,
                "form-INITIAL_FORMS": 1,
                "form-0-id": self.link.pk,
                "form-0-is_approved": "on",
                "form-0-is_public": "on",
                "_save": "Save",
            },
        )
        self.link.refresh_from_db()
        self.assertEqual((self.link.is_public, self.link.is_approved), (True, False))

    def test_approval_is_for_the_issuer_shown(self):
        url = reverse(
            "admin:organizations_ext_organizationsocialapp_change", args=[self.link.pk]
        )
        res = self.client.get(url)
        form = res.context["adminform"].form
        data = {
            "organization": baker.make("organizations_ext.Organization").pk,
            "social_app": self.other_app.pk,
            "is_approved": "on",
            "shown_issuer": form["shown_issuer"].value(),
        }
        self.app.settings = {"server_url": "https://other.example.com"}
        self.app.save()
        self.assertContains(self.client.post(url, data), "issuer changed")
        self.link.refresh_from_db()
        self.assertFalse(self.link.is_approved)

        data["shown_issuer"] = "https://other.example.com"
        self.assertEqual(self.client.post(url, data).status_code, 302)
        self.link.refresh_from_db()
        self.assertTrue(self.link.is_approved)
        # Its issuer wasn't shown, and the old app would become server-wide
        self.assertEqual(self.link.social_app, self.app)
        self.assertNotEqual(self.link.organization_id, data["organization"])

    def test_link_added_by_an_admin_is_approved_by_default(self):
        res = self.client.get(
            reverse("admin:organizations_ext_organizationsocialapp_add")
        )
        self.assertTrue(res.context["adminform"].form["is_approved"].value())

    def test_only_a_superuser_adds_an_app(self):
        url = reverse("admin:socialaccount_socialapp_add")
        data = {"provider": "github", "name": "New", "client_id": "new"}
        staff = baker.make("users.user", is_staff=True)
        staff.user_permissions.add(
            *Permission.objects.filter(codename__endswith="_socialapp")
        )
        for user, status in ((staff, 403), (self.admin, 302)):
            with self.subTest(status=status):
                self.client.force_login(user)
                self.assertEqual(self.client.post(url, data).status_code, status)
        self.assertTrue(SocialApp.objects.filter(name="New", settings={}).exists())

    def test_lookalike_issuer_stands_out(self):
        self.app.settings = {"server_url": "https://\u0430ccounts.google.com"}
        self.app.save()
        url = reverse(
            "admin:organizations_ext_organizationsocialapp_change", args=[self.link.pk]
        )
        self.assertContains(self.client.get(url), r"https://\u0430ccounts.google.com")

    def test_delete_pages_list_the_provider(self):
        baker.make(SocialAccount, provider="acme")
        staff = baker.make("users.user", is_staff=True)
        # Deleting the application, which goes too, needs its own permission
        staff.user_permissions.add(
            *Permission.objects.filter(codename__startswith="delete_").exclude(
                codename="delete_socialapp"
            )
        )
        for obj in (self.link, self.link.organization):
            url = reverse(
                f"admin:organizations_ext_{obj._meta.model_name}_delete", args=[obj.pk]
            )
            with self.subTest(model=obj._meta.model_name):
                self.client.force_login(self.admin)
                self.assertContains(self.client.get(url), "and the 1 user connections")
                self.client.force_login(staff)
                self.assertContains(self.client.get(url), "social application")
                self.client.post(url, {"post": "yes"})
                self.assertTrue(type(obj).objects.filter(pk=obj.pk).exists())

    def test_only_a_superuser_approves(self):
        staff = baker.make("users.user", is_staff=True)
        staff.user_permissions.add(
            *Permission.objects.filter(codename__endswith="_organizationsocialapp")
        )
        url = reverse(
            "admin:organizations_ext_organizationsocialapp_change", args=[self.link.pk]
        )
        data = {"is_approved": "on", "shown_issuer": "https://idp.example.com"}
        self.client.force_login(staff)
        self.assertContains(self.client.post(url, data), "Only a superuser")
        # Other edits of an approved one, and withdrawing it, are fine
        OrganizationSocialApp.objects.update(is_approved=True)
        self.assertEqual(
            self.client.post(url, {**data, "is_public": "on"}).status_code, 302
        )
        self.client.post(url, {})
        self.link.refresh_from_db()
        self.assertFalse(self.link.is_approved)
