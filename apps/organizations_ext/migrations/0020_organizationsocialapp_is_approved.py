from django.db import migrations, models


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
        # Providers already in use keep working.
        migrations.RunSQL(
            sql="UPDATE organizations_ext_organizationsocialapp SET is_approved = true;",
            reverse_sql=migrations.RunSQL.noop,
        ),
    ]
