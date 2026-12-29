from allauth.account.signals import user_logged_in
from allauth.socialaccount.models import (
    SocialAccount,
    SocialApp,
    SocialLogin,
)
from django.db.models import Q
from django.test import RequestFactory, TestCase
from model_bakery import baker

from apps.organizations_ext.constants import OrganizationUserRole
from apps.organizations_ext.models import Organization
from apps.users.models import User


class TestAddUserToSocialAppOrganizationTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.organization_1 = baker.make("organizations_ext.Organization")
        cls.organization_2 = baker.make("organizations_ext.Organization")
        cls.organization_3 = baker.make("organizations_ext.Organization")
        cls.user = baker.make("users.user")
        # One client_id for all: it alone must not decide which org to join.
        social_app_1 = baker.make(SocialApp, provider="google", client_id="org")
        social_app_2 = baker.make(
            SocialApp, provider="github", provider_id="gh", client_id="org"
        )
        social_app_3 = baker.make(
            SocialApp,
            provider="openid_connect",
            client_id="org",
            provider_id="my-openid",
            settings={"server_url": "https://example.com"},
        )
        baker.make(
            "organizations_ext.OrganizationSocialApp",
            is_approved=True,
            organization=cls.organization_1,
            social_app=social_app_1,
        )
        baker.make(
            "organizations_ext.OrganizationSocialApp",
            is_approved=True,
            organization=cls.organization_2,
            social_app=social_app_2,
        )
        baker.make(
            "organizations_ext.OrganizationSocialApp",
            is_approved=True,
            organization=cls.organization_3,
            social_app=social_app_3,
        )
        baker.make(SocialAccount, user=cls.user, provider="google")
        baker.make(SocialAccount, user=cls.user, provider="gh")
        baker.make(SocialAccount, user=cls.user, provider="my-openid")

        cls.request = RequestFactory().get("/")

    def log_in(self, provider, app=None):
        account = SocialAccount.objects.get(user=self.user, provider=provider)
        app = app or SocialApp.objects.get(
            Q(provider_id=provider) | Q(provider=provider)
        )
        sociallogin = SocialLogin(
            user=self.user, account=account, provider=app.get_provider(self.request)
        )
        user_logged_in.send(
            sender=User, request=self.request, user=self.user, sociallogin=sociallogin
        )

    def test_login_joins_only_the_org_of_the_provider_used(self):
        orgs = {
            "google": self.organization_1,
            "gh": self.organization_2,
            "my-openid": self.organization_3,
        }
        joined = set()
        for provider, organization in orgs.items():
            with self.subTest(provider=provider):
                self.log_in(provider)
                self.log_in(provider)  # Already a member
                joined.add(organization)
                self.assertEqual(
                    set(Organization.objects.filter(users=self.user)), joined
                )

    def test_removed_member_does_not_rejoin_with_a_password(self):
        self.organization_1.add_user(baker.make("users.user"))
        self.log_in("google")
        self.organization_1.organization_users.get(user=self.user).delete()
        self.user.set_password("hunter22-xyz")
        self.user.save()
        baker.make(
            "account.EmailAddress", user=self.user, email=self.user.email, verified=True
        )

        with self.assertNumQueries(0):
            user_logged_in.send(sender=User, request=self.request, user=self.user)
        res = self.client.post(
            "/_allauth/browser/v1/auth/login",
            {"email": self.user.email, "password": "hunter22-xyz"},
            content_type="application/json",
        )

        self.assertEqual(res.status_code, 200)
        self.assertFalse(self.organization_1.users.contains(self.user))

    def test_user_is_added_to_populated_orgs_associated_to_their_social_apps(self):
        self.organization_1.add_user(baker.make("users.user"))
        self.log_in("google")
        member = self.organization_1.organization_users.get(user=self.user)
        self.assertEqual(member.role, OrganizationUserRole.MEMBER)

    def test_user_is_not_added_to_soft_deleted_orgs(self):
        self.organization_1.is_deleted = True
        self.organization_1.save(update_fields=["is_deleted"])
        self.log_in("google")
        self.assertFalse(self.organization_1.users.contains(self.user))

    def test_server_wide_app_of_the_same_provider_joins_no_org(self):
        app = baker.make(SocialApp, provider="google", client_id="server-wide")
        self.log_in("google", app=app)
        self.assertFalse(Organization.objects.filter(users=self.user).exists())
