from unittest import mock
from urllib.parse import parse_qs, urlsplit

from allauth.mfa.totp.internal import auth as totp
from allauth.socialaccount.models import SocialAccount, SocialApp
from allauth_async.socialaccount.providers.oauth2.client import AsyncOAuth2Client
from allauth_async.socialaccount.providers.openid_connect import (
    AsyncOpenIDConnectOAuth2Adapter,
)
from asgiref.sync import sync_to_async
from django.test import TestCase
from model_bakery import baker


def log_in_with_sso(
    client, provider_id, process="login", meanwhile=lambda: None, **claims
):
    """
    Run the redirect and callback for real; only the provider is faked.
    `meanwhile` runs while the provider is asked about the user.
    """

    async def fetch_user_info(*args):
        await sync_to_async(meanwhile)()
        return claims

    openid_config = {
        "authorization_endpoint": "https://idp.example.com/authorize",
        "token_endpoint": "https://idp.example.com/token",
    }
    with (
        mock.patch.object(
            AsyncOpenIDConnectOAuth2Adapter,
            "aget_openid_config",
            return_value=openid_config,
        ),
        mock.patch.object(
            AsyncOpenIDConnectOAuth2Adapter, "_afetch_user_info", fetch_user_info
        ),
        mock.patch.object(
            AsyncOAuth2Client,
            "aget_access_token",
            return_value={"access_token": "token"},
        ),
    ):
        res = client.post(
            "/_allauth/browser/v1/auth/provider/redirect",
            {
                "provider": provider_id,
                "callback_url": "http://testserver/",
                "process": process,
            },
        )
        state = parse_qs(urlsplit(res["Location"]).query)["state"][0]
        return client.get(
            f"/accounts/oidc/{provider_id}/login/callback/",
            {"code": "code", "state": state},
        )


class SSOLoginWithTOTPTestCase(TestCase):
    """The social login must survive allauth's session stash between login steps."""

    @classmethod
    def setUpTestData(cls):
        cls.organization = baker.make("organizations_ext.Organization")
        cls.organization.add_user(baker.make("users.user"))
        social_app = baker.make(
            SocialApp,
            provider="openid_connect",
            provider_id="acme",
            client_id="acme-client",
            settings={"server_url": "https://idp.example.com"},
        )
        baker.make(
            "organizations_ext.OrganizationSocialApp",
            is_approved=True,
            organization=cls.organization,
            social_app=social_app,
        )
        cls.user = baker.make("users.user", email="user@example.com")
        cls.user.set_password("hunter22-xyz")
        cls.user.save()
        baker.make(
            "account.EmailAddress", user=cls.user, email=cls.user.email, verified=True
        )
        baker.make(SocialAccount, user=cls.user, provider="acme", uid="user-1")

    def setUp(self):
        # Not shared: allauth remembers used codes in the cache.
        self.secret = totp.generate_totp_secret()
        totp.TOTP.activate(self.user, self.secret)

    def is_member(self):
        return self.organization.users.contains(self.user)

    def submit_totp(self):
        # The newest accepted code: an older one can expire before it's checked.
        *_, counter = totp.yield_hotp_counters_from_time()
        code = totp.format_hotp_value(totp.hotp_value(self.secret, counter))
        res = self.client.post(
            "/_allauth/browser/v1/auth/2fa/authenticate",
            {"code": code},
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 200)

    def test_sso_joins_only_after_totp(self):
        log_in_with_sso(self.client, "acme", sub="user-1")
        self.assertFalse(self.is_member())
        self.submit_totp()
        self.assertTrue(self.is_member())

    def test_removed_member_does_not_rejoin_with_password_and_totp(self):
        self.organization.add_user(self.user)
        self.organization.organization_users.get(user=self.user).delete()
        self.client.post(
            "/_allauth/browser/v1/auth/login",
            {"email": self.user.email, "password": "hunter22-xyz"},
            content_type="application/json",
        )
        self.submit_totp()
        self.assertFalse(self.is_member())
