from allauth.socialaccount.models import SocialApp, SocialLogin
from django.conf import settings
from django.db.models import Q, QuerySet

from apps.users.models import User


def org_social_apps_for_login(sociallogin: SocialLogin) -> QuerySet[SocialApp]:
    """
    Usable organization-linked social apps matching this login.

    A SocialAccount's provider string holds the app's provider_id when set
    (multi-instance providers like OIDC) and otherwise the provider name. Apps
    without a provider_id share that name, so a login through a server-wide one
    is told apart by client_id. Not by primary key: a login resumed after a
    second factor may carry a different app with the same client_id.
    """
    provider = sociallogin.account.provider
    empty_provider_id = Q(provider_id__isnull=True) | Q(provider_id__exact="")
    return SocialApp.objects.filter(
        (~empty_provider_id & Q(provider_id=provider))
        | (empty_provider_id & Q(provider=provider)),
        client_id=sociallogin.provider.app.client_id,
        organizationsocialapp__is_approved=True,
        # A soft-deleted org may have no members left; joining would make
        # this user its owner while it waits for cleanup.
        organizationsocialapp__organization__is_deleted=False,
    )


def is_user_registration_open() -> bool:
    return settings.ENABLE_USER_REGISTRATION or not User.objects.exists()


async def ais_user_registration_open() -> bool:
    return settings.ENABLE_USER_REGISTRATION or not await User.objects.aexists()


def is_social_apps_user_registration_open() -> bool:
    return settings.ENABLE_SOCIAL_APPS_USER_REGISTRATION or not User.objects.exists()


async def ais_social_apps_user_registration_open() -> bool:
    return (
        settings.ENABLE_SOCIAL_APPS_USER_REGISTRATION
        or not await User.objects.aexists()
    )
