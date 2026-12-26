from typing import Annotated, Literal
from uuid import UUID

from django.conf import settings
from pydantic import FailFast, Field, HttpUrl, field_validator
from pydantic.dataclasses import dataclass

from apps.shared.schema.fields import SlugStr
from glitchtip.schema import CamelSchema
from glitchtip.url_validation import validate_public_url


class ImportIn(CamelSchema):
    url: HttpUrl
    auth_token: str
    organization_slug: str

    @field_validator("url")
    @classmethod
    def _validate_url(cls, v: HttpUrl) -> HttpUrl:
        # The import source is a remote GlitchTip server supplied by an org
        # admin; reject internal targets so it can't be used for SSRF. Operators
        # migrating from an internal instance opt in via GLITCHTIP_ALLOW_PRIVATE_IPS.
        try:
            validate_public_url(
                str(v), allow_private=settings.GLITCHTIP_ALLOW_PRIVATE_IPS
            )
        except ValueError as err:
            raise ValueError(str(err)) from err
        return v


# What an import reads from the remote's API responses. Every other key is
# ignored, so nothing the remote sends can set a column that isn't listed here.
# A hostile list can hold a million rows, so rows use slots, and lists fail fast:
# pydantic otherwise keeps an error for every bad item.


@dataclass(slots=True)
class RemoteOrganization:
    id: int
    slug: Annotated[str, Field(max_length=200)]
    name: Annotated[str, Field(max_length=200)]


@dataclass(slots=True)
class RemoteUser:
    id: int
    email: Annotated[str, Field(max_length=254)]
    name: Annotated[str | None, Field(max_length=255)] = None


@dataclass(slots=True)
class RemoteMember:
    id: int
    email: Annotated[str, Field(max_length=254)]
    role: Literal["member", "admin", "manager", "owner"]
    user: RemoteUser | None = None


@dataclass(slots=True)
class RemoteProject:
    id: int
    slug: str
    name: Annotated[str, Field(max_length=64)]
    platform: Annotated[str | None, Field(max_length=64)] = None


@dataclass(slots=True)
class RemoteProjectKey:
    public: UUID


@dataclass(slots=True)
class RemoteTeamProject:
    slug: str


@dataclass(slots=True)
class RemoteTeam:
    id: int
    slug: SlugStr
    projects: Annotated[list[RemoteTeamProject], FailFast()]


@dataclass(slots=True)
class RemoteTeamMember:
    email: str
