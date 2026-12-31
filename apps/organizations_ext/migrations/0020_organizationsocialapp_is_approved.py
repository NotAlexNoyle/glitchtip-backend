from django.conf import settings
from django.db import migrations, models


def approve_existing(apps, schema_editor):
    """
    Providers already in use keep working. Not with billing enabled, where
    organizations don't know each other and nobody has checked their providers.
    """
    if not settings.BILLING_ENABLED:
        apps.get_model("organizations_ext", "OrganizationSocialApp").objects.update(
            is_approved=True
        )


class Migration(migrations.Migration):
    dependencies = [
        ("organizations_ext", "0019_organizationuser_is_billing_contact"),
    ]

    operations = [
        migrations.AddField(
            model_name="organizationsocialapp",
            name="is_approved",
            field=models.BooleanField(
                db_default=False,
                default=False,
                help_text="Nobody can log in through this provider until a server "
                "admin approves it. Logging in gives access to the whole account, "
                "so approve only a provider you trust to say who each user is. "
                "An organization manager changing the server URL clears this. "
                "Clearing it doesn't end existing sessions.",
            ),
        ),
        migrations.AddField(
            model_name="organizationsocialapp",
            name="previous_issuer",
            field=models.TextField(blank=True, db_default="", default=""),
        ),
        migrations.RunPython(approve_existing, migrations.RunPython.noop),
    ]
