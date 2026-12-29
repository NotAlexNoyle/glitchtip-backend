from allauth.socialaccount.models import SocialAccount, SocialApp, SocialLogin
from django.contrib.auth.models import Permission
from django.core.exceptions import PermissionDenied
from django.test import TestCase
from django.urls import reverse
from model_bakery import baker

from apps.organizations_ext.models import OrganizationSocialApp
from apps.users.models import User
from apps.users.tests.test_sso_totp import log_in_with_sso
from glitchtip.adapters import CustomSocialAccountAdapter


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
        self._check_logins("soft_delete", False)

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

    def test_sync_token_login_refuses_organization_providers(self):
        def login(app):
            sociallogin = SocialLogin(provider=app.get_provider(None))
            CustomSocialAccountAdapter().pre_social_login(None, sociallogin)

        login(baker.make(SocialApp, provider="google"))
        with self.assertRaises(PermissionDenied):
            login(self.app)

    def test_api_keeps_approval_until_the_issuer_changes(self):
        # As an admin may have entered it. The API strips the slash of new ones.
        self.app.settings = {"server_url": "https://idp.example.com/"}
        self.app.save()
        same = "https://idp.example.com/"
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
        other = baker.make(SocialAccount, provider="github")
        self.organization.force_delete()
        self.assertFalse(SocialApp.objects.filter(pk__in=[self.app.pk, github.pk]))
        self.assertEqual(list(SocialAccount.objects.all()), [other])

    def test_public_provider_outlives_its_organization(self):
        OrganizationSocialApp.objects.update(is_public=True)
        self.organization.force_delete()
        self.assertTrue(SocialApp.objects.filter(pk=self.app.pk).exists())
        self.assertTrue(SocialAccount.objects.filter(provider="acme").exists())

    def test_accounts_shared_with_another_app_are_kept(self):
        baker.make(SocialApp, provider="openid_connect", provider_id="acme")
        self.link.delete()
        self.assertTrue(SocialAccount.objects.filter(provider="acme").exists())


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
        data = {
            "provider": "openid_connect",
            "provider_id": "acme",
            "name": "Renamed",
            "client_id": "acme-client",
            "settings": "{}",
        }
        for secret, stored in (("", "stored-secret"), ("new", "new")):
            with self.subTest(secret=secret):
                res = self.client.post(url, {**data, "secret": secret})
                self.assertEqual(res.status_code, 302)
                self.app.refresh_from_db()
                self.assertEqual(self.app.secret, stored)

    def test_approval_is_for_the_issuer_shown(self):
        url = reverse(
            "admin:organizations_ext_organizationsocialapp_change", args=[self.link.pk]
        )
        res = self.client.get(url)
        form = res.context["adminform"].form
        data = {
            "organization": self.link.organization_id,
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

    def test_lookalike_issuer_stands_out(self):
        self.app.settings = {"server_url": "https://\u0430ccounts.google.com"}
        self.app.save()
        url = reverse(
            "admin:organizations_ext_organizationsocialapp_change", args=[self.link.pk]
        )
        self.assertContains(self.client.get(url), r"https://\u0430ccounts.google.com")

    def test_delete_page_lists_the_provider(self):
        baker.make(SocialAccount, provider="acme")
        url = reverse(
            "admin:organizations_ext_organizationsocialapp_delete", args=[self.link.pk]
        )
        self.assertContains(self.client.get(url), "and the 1 user connections")
