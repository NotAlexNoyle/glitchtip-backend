import json
from unittest import mock

from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from model_bakery import baker

from apps.organizations_ext.constants import OrganizationUserRole
from apps.organizations_ext.models import EventCounts
from apps.stripe.client import create_customer


class EventCountsTestCase(SimpleTestCase):
    def test_weighted_total(self):
        """Errors, transactions and file-size MB weigh 1.0; logs and uptime weigh 0.1."""
        self.assertEqual(EventCounts(issue_event_count=100).total_event_count, 100)
        self.assertEqual(EventCounts(transaction_count=100).total_event_count, 100)
        self.assertEqual(EventCounts(file_size=100).total_event_count, 100)
        # 10 logs / 10 uptime checks each count as 1 event
        self.assertEqual(EventCounts(log_count=100).total_event_count, 10)
        self.assertEqual(
            EventCounts(uptime_check_event_count=100).total_event_count, 10
        )
        # Sub-10 batches floor to 0 (integer //10)
        self.assertEqual(EventCounts(uptime_check_event_count=9).total_event_count, 0)
        # Mixed: 50 errors + 30 logs + 40 uptime = 50 + 3 + 4
        self.assertEqual(
            EventCounts(
                issue_event_count=50, log_count=30, uptime_check_event_count=40
            ).total_event_count,
            57,
        )


class OrganizationModelTestCase(TestCase):
    def test_billing_email(self):
        organization = baker.make("organizations_ext.Organization")
        self.assertIsNone(organization.get_billing_email())

        first = organization.add_user(baker.make("users.user"))
        second = organization.add_user(
            baker.make("users.user"), OrganizationUserRole.OWNER
        )
        member = organization.add_user(baker.make("users.user"))
        invite = baker.make(
            "organizations_ext.OrganizationUser",
            organization=organization,
            user=None,
            email="invited@example.com",
            role=OrganizationUserRole.OWNER,
        )
        for name, contact, expected in (
            ("owner", second, second),
            ("plain member", member, member),
            ("pending invite", invite, first),
            ("none", None, first),
        ):
            with self.subTest(name):
                members = organization.organization_users
                members.update(is_billing_contact=False)
                if contact:
                    members.filter(pk=contact.pk).update(is_billing_contact=True)
                self.assertEqual(organization.get_billing_email(), expected.user.email)

    async def test_new_stripe_customer_uses_billing_contact(self):
        organization = await baker.amake("organizations_ext.Organization")
        await organization.aadd_user(await baker.amake("users.user"))
        contact = await organization.aadd_user(await baker.amake("users.user"))
        await organization.set_billing_contact(contact)
        with mock.patch(
            "apps.stripe.client.stripe_post",
            return_value=json.dumps(
                {
                    "object": "customer",
                    "id": "cus_1",
                    "email": None,
                    "metadata": None,
                    "name": None,
                }
            ),
        ) as stripe_post:
            await create_customer(organization)
        self.assertEqual(stripe_post.call_args.args[1]["email"], contact.user.email)

    async def test_first_user_joins_beside_invited_billing_contact(self):
        """Only pending invites are left, and one of them is the contact."""
        organization = await baker.amake("organizations_ext.Organization")
        await baker.amake(
            "organizations_ext.OrganizationUser",
            organization=organization,
            user=None,
            email="invited@example.com",
            is_billing_contact=True,
        )
        org_user = await organization.aadd_user(await baker.amake("users.user"))
        self.assertEqual(org_user.role, OrganizationUserRole.OWNER)
        self.assertFalse(org_user.is_billing_contact)

    async def test_slug_reserved_words(self):
        """Reserve some words for frontend routing needs"""
        word = "login"
        organization = await baker.amake("organizations_ext.Organization", name=word)
        self.assertNotEqual(organization.slug, word)
        organization = await baker.amake("organizations_ext.Organization", name=word)


class OrganizationRegistrationSettingQueryTestCase(TestCase):
    def setUp(self):
        self.user = baker.make("users.user")
        self.client.force_login(self.user)
        self.async_client.force_login(self.user)
        self.url = reverse("api:list_organizations")

    @override_settings(ENABLE_ORGANIZATION_CREATION=False)
    async def test_organizations_closed_registration_first_organization_create(self):
        data = {"name": "test"}
        res = await self.async_client.post(
            self.url, data, content_type="application/json"
        )
        self.assertEqual(res.status_code, 201)


class OrganizationsFilterTestCase(TestCase):
    def setUp(self):
        self.user = baker.make("users.user")
        self.client.force_login(self.user)
        self.async_client.force_login(self.user)
        self.url = reverse("api:list_organizations")

    async def test_default_ordering(self):
        organizationA = await baker.amake(
            "organizations_ext.Organization", name="A Organization"
        )
        organizationZ = await baker.amake(
            "organizations_ext.Organization", name="Z Organization"
        )
        organizationB = await baker.amake(
            "organizations_ext.Organization", name="B Organization"
        )
        await organizationA.aadd_user(self.user)
        await organizationB.aadd_user(self.user)
        await organizationZ.aadd_user(self.user)
        res = await self.async_client.get(self.url)
        data = res.json()
        self.assertEqual(data[0]["name"], organizationA.name)
        self.assertEqual(data[2]["name"], organizationZ.name)
