from django.db import migrations, models

from apps.shared.migration_utils import get_sql_content


class Migration(migrations.Migration):
    dependencies = [
        ("organizations_ext", "0018_delete_organizationinvitation"),
    ]

    operations = [
        # The previous release deletes from the owner table before the member
        # table. Locking them in the same order avoids a deadlock with it, and
        # makes a long delete hold up this lock rather than reads of members. It
        # also keeps owner writes out until the triggers and the copy are done.
        migrations.RunSQL(
            sql="LOCK TABLE organizations_ext_organizationowner"
            " IN SHARE ROW EXCLUSIVE MODE;",
            reverse_sql=migrations.RunSQL.noop,
        ),
        migrations.AddField(
            model_name="organizationuser",
            name="is_billing_contact",
            field=models.BooleanField(
                db_default=False,
                default=False,
                help_text="Quota email goes here, and a new Stripe customer is created "
                "with this address. Grants no permissions besides handing the "
                "designation to another member.",
            ),
        ),
        # Before the copy, so the index is built on no rows.
        migrations.AddConstraint(
            model_name="organizationuser",
            constraint=models.UniqueConstraint(
                condition=models.Q(("is_billing_contact", True)),
                fields=("organization",),
                name="one_billing_contact_per_org",
                violation_error_message=(
                    "This organization already has a billing contact. Clear it "
                    "and save before choosing another."
                ),
            ),
        ),
        migrations.RunSQL(
            sql=get_sql_content(__file__, "billing_contact_owner_sync.sql"),
            # The owner table is already up to date, so there is nothing to copy.
            reverse_sql=(
                "DROP TRIGGER owner_to_billing_contact"
                " ON organizations_ext_organizationowner;\n"
                "DROP FUNCTION organizations_ext_owner_to_billing_contact();\n"
                "DROP TRIGGER billing_contact_to_owner"
                " ON organizations_ext_organizationuser;\n"
                "DROP FUNCTION organizations_ext_billing_contact_to_owner();"
            ),
        ),
    ]
