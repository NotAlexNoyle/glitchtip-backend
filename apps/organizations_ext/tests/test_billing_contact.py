import threading
import time

from asgiref.sync import async_to_sync
from django.db import connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase, TransactionTestCase
from model_bakery import baker

from ..models import OrganizationOwner, OrganizationUser


def get_contacts(organization):
    return list(
        organization.organization_users.filter(is_billing_contact=True).values_list(
            "pk", flat=True
        )
    )


class ConcurrentTransferTestCase(TransactionTestCase):
    def test_transfer_waits_for_an_uncommitted_one(self):
        organization = baker.make("organizations_ext.Organization")
        organization.add_user(baker.make("users.user"))
        first = organization.add_user(baker.make("users.user"))
        second = organization.add_user(baker.make("users.user"))
        errors = []

        def transfer():
            try:
                async_to_sync(organization.set_billing_contact)(second)
            except Exception as err:
                errors.append(err)
            finally:
                connection.close()

        thread = threading.Thread(target=transfer)
        with transaction.atomic():
            async_to_sync(organization.set_billing_contact)(first)
            thread.start()
            deadline = time.monotonic() + 10
            blocked = False
            while not blocked and time.monotonic() < deadline:
                time.sleep(0.02)
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity"
                        " WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid)))"
                    )
                    blocked = cursor.fetchone()[0]
        thread.join(10)

        self.assertTrue(blocked, "The second transfer never overlapped the first")
        self.assertEqual(errors, [])
        self.assertEqual(get_contacts(organization), [second.pk])


class BillingContactMigrationTestCase(TransactionTestCase):
    def migrate(self, targets=None):
        executor = MigrationExecutor(connection)
        executor.migrate(targets or executor.loader.graph.leaf_nodes())

    def test_copies_owner_rows(self):
        self.addCleanup(self.migrate)
        organization, ownerless, mismatched = baker.make(
            "organizations_ext.Organization", _quantity=3
        )
        organization.add_user(baker.make("users.user"))
        contact = organization.add_user(baker.make("users.user"))
        ownerless_member = ownerless.add_user(baker.make("users.user"))
        mismatched.add_user(baker.make("users.user"))
        self.migrate([("organizations_ext", "0018_delete_organizationinvitation")])
        OrganizationOwner.objects.filter(organization=ownerless).delete()
        for org, member in ((organization, contact), (mismatched, ownerless_member)):
            OrganizationOwner.objects.filter(organization=org).update(
                organization_user=member
            )

        self.migrate()

        self.assertEqual(get_contacts(organization), [contact.pk])
        self.assertEqual(get_contacts(ownerless), [])
        self.assertEqual(get_contacts(mismatched), [])


class PreviousReleaseTestCase(TestCase):
    """
    The previous release reads and writes only OrganizationOwner. The triggers
    from migration 0019 copy each new designation between it and the flag.
    """

    def setUp(self):
        self.organization = baker.make("organizations_ext.Organization")

    def get_owner_id(self, organization):
        return OrganizationOwner.objects.get(
            organization=organization
        ).organization_user_id

    def test_owner_row_sets_flag(self):
        with connection.cursor() as cursor:
            # As the previous release inserts it: without the new column.
            cursor.execute(
                "INSERT INTO organizations_ext_organizationuser"
                " (created, modified, organization_id, user_id, role)"
                " VALUES (now(), now(), %s, %s, 3) RETURNING id",
                [self.organization.pk, baker.make("users.user").pk],
            )
            member_id = cursor.fetchone()[0]
        self.assertEqual(get_contacts(self.organization), [])

        owner = OrganizationOwner.objects.create(
            organization=self.organization, organization_user_id=member_id
        )
        self.assertEqual(get_contacts(self.organization), [member_id])

        other = self.organization.add_user(baker.make("users.user"))
        owner.organization_user = other
        owner.save()
        self.assertEqual(get_contacts(self.organization), [other.pk])

    def test_transfer_to_removed_member_keeps_contact(self):
        first = self.organization.add_user(baker.make("users.user"))
        removed = self.organization.add_user(baker.make("users.user"))
        OrganizationUser.objects.filter(pk=removed.pk).delete()
        with self.assertRaises(OrganizationUser.DoesNotExist):
            async_to_sync(self.organization.set_billing_contact)(removed)
        self.assertEqual(get_contacts(self.organization), [first.pk])

    def test_flag_sets_owner_row(self):
        first = self.organization.add_user(baker.make("users.user"))
        self.assertEqual(self.get_owner_id(self.organization), first.pk)

        second = self.organization.add_user(baker.make("users.user"))
        async_to_sync(self.organization.set_billing_contact)(second)
        self.assertEqual(self.get_owner_id(self.organization), second.pk)

    def test_owner_row_naming_another_organizations_member(self):
        """Such a row must not flag the member, nor block a later transfer."""
        first = self.organization.add_user(baker.make("users.user"))
        second = self.organization.add_user(baker.make("users.user"))
        other = baker.make("organizations_ext.Organization")
        OrganizationOwner.objects.create(organization=other, organization_user=second)
        self.assertEqual(get_contacts(self.organization), [first.pk])
        self.assertFalse(
            OrganizationUser.objects.filter(
                organization=other, is_billing_contact=True
            ).exists()
        )

        async_to_sync(self.organization.set_billing_contact)(second)
        self.assertEqual(get_contacts(self.organization), [second.pk])
        self.assertEqual(self.get_owner_id(self.organization), second.pk)
