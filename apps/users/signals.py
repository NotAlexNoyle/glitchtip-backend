import logging

from allauth.account.signals import user_logged_in
from django.db.models import Prefetch
from django.dispatch import receiver

from apps.organizations_ext.models import (
    OrganizationUser,
)
from apps.users.utils import org_social_apps_for_provider

logger = logging.getLogger(__name__)


@receiver(user_logged_in)
async def add_user_to_socialapp_organization(request, user, sociallogin=None, **kwargs):
    """
    Add user to the organizations whose social app they just logged in with.

    Only this login counts, not every social account the user has linked:
    otherwise a member removed from the organization rejoins with a password.
    """
    if sociallogin is None:
        return
    social_apps = (
        org_social_apps_for_provider(sociallogin.account.provider)
        # Apps without a provider_id share their provider's name, so a login
        # through a server-wide one looks the same up to here.
        .filter(client_id=sociallogin.provider.app.client_id)
        # A soft-deleted org may have no members left; joining would make
        # this user its owner while it waits for cleanup.
        .filter(organizationsocialapp__organization__is_deleted=False)
        .select_related("organizationsocialapp__organization")
        .prefetch_related(
            Prefetch(
                "organizationsocialapp__organization__organization_users",
                queryset=OrganizationUser.objects.filter(user=user),
                to_attr="matched_user",
            )
        )
        .all()
    )
    async for social_app in social_apps:
        organization = social_app.organizationsocialapp.organization  # type: ignore
        if not organization.matched_user:
            # Note the first member of a memberless organization becomes its
            # OWNER (aadd_user) -- deliberate, so a fresh org set up with only
            # a social app bootstraps on first SSO login.
            await organization.aadd_user(user)
            logger.info(f"Added {organization} to {user}")
