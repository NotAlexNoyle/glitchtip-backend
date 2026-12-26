import json
from typing import Annotated
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

import aiohttp
from asgiref.sync import sync_to_async
from django.conf import settings
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import connection, models, transaction
from django.db.models import Q, QuerySet
from django.db.models.functions import Lower
from django.urls import reverse
from pydantic import FailFast, TypeAdapter, ValidationError

from apps.organizations_ext.constants import OrganizationUserRole
from apps.organizations_ext.models import (
    RESERVED_ORGANIZATION_SLUGS,
    Organization,
    OrganizationUser,
)
from apps.projects.models import RESERVED_PROJECT_SLUGS, Project, ProjectKey
from apps.teams.models import Team
from apps.users.models import User
from glitchtip.ssrf_protection import (
    request_with_validated_redirects,
    safe_session,
)

from .exceptions import ImporterException
from .schema import (
    RemoteMember,
    RemoteOrganization,
    RemoteProject,
    RemoteProjectKey,
    RemoteTeam,
    RemoteTeamMember,
)

MAX_IMPORTER_PAGES = 100
# Decompressed bytes a web import may read. The list limit bounds memory: a list
# is held whole, and parsed JSON can take many times its size. The import limit
# bounds the work, since every team adds a list of its members.
MAX_WEB_LIST_BYTES = 10 * 1024 * 1024
MAX_WEB_IMPORT_BYTES = 50 * 1024 * 1024


def reset_id_sequence(model: type[models.Model]) -> None:
    """Move the id sequence past ids that were inserted explicitly.

    Unlike Django's sequence_reset_sql, never move it back: that would reuse the
    ids of deleted rows.
    """
    table = connection.ops.quote_name(model._meta.db_table)
    sequence = f"pg_get_serial_sequence('{table}', 'id')"
    with connection.cursor() as cursor:
        cursor.execute(
            f"SELECT setval({sequence}, "
            f"GREATEST(nextval({sequence}), (SELECT MAX(id) FROM {table})))"
        )


def unexpected_data(url: str, err: ValidationError) -> ImporterException:
    error = err.errors()[0]
    location = ".".join(map(str, error["loc"])) or "response"
    return ImporterException(f"Unexpected data from {url}: {location}: {error['msg']}")


def keep_slug(
    instance: Organization | Project, slug: str, siblings: QuerySet, reserved=()
) -> None:
    """Give a saved row the remote's slug, unless it is unusable or taken.

    save() ignores a slug set on a new row and builds one from the name.
    """
    try:
        instance._meta.get_field("slug").run_validators(slug)
    except DjangoValidationError:
        return
    if slug and slug not in reserved and not siblings.filter(slug=slug).exists():
        siblings.filter(pk=instance.pk).update(slug=slug)


class GlitchTipImporter:
    """
    Generic importer tool to use with cli or web

    If used by a non server admin, it's important to assume all incoming
    JSON is hostile and not from a real GT server. Foreign Key ids could be
    faked and used to elevate privileges. Always confirm new data is associated with
    appropriate organization. Imported member roles are capped at max_role, the
    importing user's own role.

    create_users should be False unless running as superuser/management command

    A web import (scoped) only adds rows to the importing organization, and never
    uses the remote's ids. A whole-instance import keeps ids, so DSN project ids
    still work, and running it again updates the rows it created.
    """

    def __init__(
        self, url: str, auth_token: str, organization_slug: str, create_users=False
    ):
        self.url = url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {auth_token}"}
        self.create_users = create_users
        self.organization_slug = organization_slug
        self.organization_id = None
        self.scoped = True
        self.max_role = OrganizationUserRole.OWNER
        # Local ids by remote slug, of the projects this import wrote.
        self.project_ids: dict[str, int] = {}
        self.import_bytes = 0
        self.list_bytes = 0
        self.organization_url = reverse(
            "api:get_organization", args=[self.organization_slug]
        )
        self.organization_users_url = reverse(
            "api:list_organization_members", args=[self.organization_slug]
        )
        self.projects_url = reverse(
            "api:list_organization_projects", args=[self.organization_slug]
        )
        self.teams_url = reverse("api:list_teams", args=[self.organization_slug])

    async def run(self, organization_id=None, max_role=OrganizationUserRole.OWNER):
        """Set organization_id to None to import (superuser only)"""
        self.max_role = max_role
        if organization_id is None:
            self.scoped = False
            await self.import_organization()
        else:
            self.organization_id = organization_id
        await self.import_organization_users()
        await self.import_projects()
        await self.import_teams()

    async def read_json(self, res: aiohttp.ClientResponse):
        """Decode a response, without holding more of it than an import may read.

        ``res.json()`` reads the whole body first, and a small compressed body
        can expand to any size.
        """
        body = bytearray()
        while chunk := await res.content.read(64 * 1024):
            self.list_bytes += len(chunk)
            self.import_bytes += len(chunk)
            if self.scoped and (
                self.list_bytes > MAX_WEB_LIST_BYTES
                or self.import_bytes > MAX_WEB_IMPORT_BYTES
            ):
                raise ImporterException(
                    "This organization is too large to import here. "
                    "Contact your server's administrator or support."
                )
            body += chunk
        try:
            return json.loads(body)
        except (ValueError, RecursionError) as err:
            raise ImporterException(
                f"The remote server answered {res.status} without valid JSON"
            ) from err

    async def get(self, url: str):
        data = []
        self.list_bytes = 0
        next_url = url
        seen_urls = {url}
        pages_fetched = 0
        allow_private = settings.GLITCHTIP_ALLOW_PRIVATE_IPS
        async with safe_session(allow_private) as session:
            while next_url:
                async with await request_with_validated_redirects(
                    session,
                    "GET",
                    next_url,
                    headers=self.headers,
                    allow_private=allow_private,
                ) as res:
                    response_data = await self.read_json(res)
                    if not isinstance(response_data, list):
                        if data:
                            raise ImporterException(
                                "Importer expected a list of results but got "
                                f"{type(response_data).__name__}"
                            )
                        return response_data
                    data.extend(response_data)
                    pages_fetched += 1
                    next_url = self.get_next_url(res, next_url)
                    if next_url:
                        if next_url in seen_urls:
                            # The remote is pointing back at a page already
                            # fetched. GlitchTip's own last page does exactly
                            # this, so treat a repeat as the end of the results
                            # rather than crawling until the page cap.
                            break
                        seen_urls.add(next_url)
                        if pages_fetched >= MAX_IMPORTER_PAGES:
                            raise ImporterException(
                                "Importer pagination exceeded "
                                f"{MAX_IMPORTER_PAGES} pages"
                            )
        return data

    async def fetch[T](self, schema: type[T], url: str) -> list[T]:
        data = await self.get(self.url + url)
        try:
            return TypeAdapter(Annotated[list[schema], FailFast()]).validate_python(
                data
            )
        except ValidationError as err:
            raise unexpected_data(url, err) from err

    @staticmethod
    def get_next_url(res: aiohttp.ClientResponse, current_url: str) -> str | None:
        link_header = res.headers.get("Link")
        if not link_header:
            return None

        for link in link_header.split(","):
            parts = [part.strip() for part in link.split(";")]
            if not parts or not parts[0].startswith("<") or not parts[0].endswith(">"):
                continue
            link_url = parts[0][1:-1]
            params = {}
            for part in parts[1:]:
                key, _, value = part.partition("=")
                params[key.lower()] = value.strip('"')
            # A remote that omits the flag entirely still gets followed; only an
            # explicit "false" means there is nothing after this page. The loop
            # guard in get() is what bounds a remote whose flag never flips.
            if params.get("rel") == "next" and params.get("results") != "false":
                return GlitchTipImporter.rebase_url(current_url, link_url)
        return None

    @staticmethod
    def rebase_url(current_url: str, link_url: str) -> str:
        """Re-anchor a pagination link onto the origin we are already reading.

        Pagination links are absolute, and a server builds them from whatever it
        believes its own public address to be rather than from the address the
        request arrived on -- a reverse proxy, a port-forward, or plain http in
        front of an https-configured install is enough to make the two differ.
        Following one verbatim would send the caller's auth token to a host the
        operator never named, so take only the path and query from it. The first
        page is fetched at the operator's own URL and every page after it is
        anchored to the page before, so the token cannot leave that origin --
        whether the difference was a misconfigured proxy or a hostile remote
        trying to collect the token.
        """
        current = urlsplit(current_url)
        link = urlsplit(link_url)
        # Not urljoin: it reads a path starting with "//" as another host.
        return urlunsplit((current.scheme, current.netloc, link.path, link.query, ""))

    async def import_organization(self):
        data = await self.get(self.url + self.organization_url)
        try:
            organization = TypeAdapter(RemoteOrganization).validate_python(data)
        except ValidationError as err:
            raise unexpected_data(self.organization_url, err) from err
        self.organization_id = organization.id
        await sync_to_async(self.save_organization)(organization)

    @transaction.atomic
    def save_organization(self, organization: RemoteOrganization):
        instance, _ = Organization.objects.update_or_create(
            id=organization.id, defaults={"name": organization.name}
        )
        keep_slug(
            instance,
            organization.slug,
            Organization.objects.all(),
            RESERVED_ORGANIZATION_SLUGS,
        )
        reset_id_sequence(Organization)

    async def import_organization_users(self):
        members = await self.fetch(RemoteMember, self.organization_users_url)
        if self.scoped:
            members = await self.new_members(members)
            await sync_to_async(self.create_invites)(members)
        else:
            await sync_to_async(self.save_members)(members)

    def capped_role(self, member: RemoteMember) -> int:
        return min(OrganizationUserRole.from_string(member.role), self.max_role)

    def create_invites(self, members: list[RemoteMember]):
        OrganizationUser.objects.bulk_create(
            [
                OrganizationUser(
                    organization_id=self.organization_id,
                    email=member.email,
                    role=self.capped_role(member),
                )
                for member in members
            ],
            batch_size=1000,
        )

    @transaction.atomic
    def save_members(self, members: list[RemoteMember]):
        for member in members:
            user_id = None
            if self.create_users and member.user:
                user_id = member.user.id
                User.objects.update_or_create(
                    id=user_id,
                    defaults={
                        "email": member.user.email,
                        "name": member.user.name or "",
                    },
                )
            self.save_member(member, user_id)
        reset_id_sequence(User)
        reset_id_sequence(OrganizationUser)

    def save_member(self, member: RemoteMember, user_id: int | None):
        rows = OrganizationUser.objects.filter(organization_id=self.organization_id)
        org_user = rows.filter(user_id=user_id).first() if user_id else None
        # An earlier import may have stored this member as a pending invite.
        org_user = org_user or rows.filter(email__iexact=member.email).first()
        if org_user is None:
            org_user = OrganizationUser(
                id=member.id, organization_id=self.organization_id
            )
            if OrganizationUser.objects.filter(id=member.id).exists():
                # Nothing outside the database refers to a member's id.
                reset_id_sequence(OrganizationUser)
                org_user.id = None
        elif org_user.user_id and not user_id:
            # A leftover invite for someone who has since joined another way.
            return
        org_user.user_id = user_id
        if not rows.filter(email=member.email).exclude(pk=org_user.pk).exists():
            org_user.email = member.email
        org_user.role = self.capped_role(member)
        org_user.save(force_insert=org_user._state.adding)

    def members_by_email(self, emails: list[str]):
        """This org's members whose invite or account email matches, ignoring case."""
        lowered = {email.lower() for email in emails if email}
        return (
            OrganizationUser.objects.filter(organization_id=self.organization_id)
            .annotate(email_lower=Lower("email"), user_email_lower=Lower("user__email"))
            .filter(Q(email_lower__in=lowered) | Q(user_email_lower__in=lowered))
        )

    async def new_members(self, members: list[RemoteMember]) -> list[RemoteMember]:
        """Drop rows for emails already in the org; an import never edits a member."""
        taken = {
            email
            async for pair in self.members_by_email(
                [member.email for member in members]
            ).values_list("email_lower", "user_email_lower")
            for email in pair
        }
        new = []
        for member in members:
            email = member.email.lower()
            if not email or email in taken:
                continue
            taken.add(email)
            new.append(member)
        return new

    async def import_projects(self):
        projects = await self.fetch(RemoteProject, self.projects_url)
        if self.scoped:
            projects = await self.new_projects(projects)
        await sync_to_async(self.save_projects)(projects)
        # Web-imported projects get new ids, so their DSNs change regardless;
        # each keeps the fresh key it was created with.
        if not self.scoped:
            await self.import_project_keys(projects)

    async def new_projects(self, projects: list[RemoteProject]) -> list[RemoteProject]:
        """Drop slugs already in the org.

        An import never edits a project, or links an imported team to one.
        """
        by_slug = {project.slug: project for project in projects}
        existing = {
            slug: is_deleted
            async for slug, is_deleted in Project.objects.filter(
                organization_id=self.organization_id, slug__in=by_slug
            ).values_list("slug", "is_deleted")
        }
        if deleted := [slug for slug, is_deleted in existing.items() if is_deleted]:
            raise ImporterException(
                "Deleted projects with these slugs are still being removed: "
                f"{', '.join(deleted)}. Retry once they are gone."
            )
        return [project for slug, project in by_slug.items() if slug not in existing]

    @transaction.atomic
    def save_projects(self, projects: list[RemoteProject]):
        for remote in projects:
            if self.scoped:
                project = Project()
            else:
                project = Project.objects.filter(id=remote.id).first() or Project(
                    id=remote.id
                )
            project.organization_id = self.organization_id
            project.name = remote.name
            project.platform = remote.platform
            project.save()
            keep_slug(
                project,
                remote.slug,
                Project.objects.filter(organization_id=self.organization_id),
                RESERVED_PROJECT_SLUGS,
            )
            self.project_ids[remote.slug] = project.pk
        if not self.scoped:
            reset_id_sequence(Project)

    async def import_project_keys(self, projects: list[RemoteProject]):
        project_keys = []
        for project in projects:
            keys = await self.fetch(
                RemoteProjectKey,
                reverse(
                    "api:list_project_keys", args=[self.organization_slug, project.slug]
                ),
            )
            project_keys += [(project.id, key.public) for key in keys]
        await sync_to_async(self.save_project_keys)(project_keys)

    @transaction.atomic
    def save_project_keys(self, project_keys: list[tuple[int, UUID]]):
        for project_id, public_key in project_keys:
            ProjectKey.objects.get_or_create(
                project_id=project_id, public_key=public_key
            )

    async def import_teams(self):
        teams = await self.fetch(RemoteTeam, self.teams_url)
        if self.scoped:
            # An import never edits a team; its members and projects would be replaced.
            by_slug = {team.slug: team for team in teams}
            existing = {
                slug
                async for slug in Team.objects.filter(
                    organization_id=self.organization_id, slug__in=by_slug
                ).values_list("slug", flat=True)
            }
            teams = [team for slug, team in by_slug.items() if slug not in existing]
        rows = []
        for team in teams:
            project_ids = {
                self.project_ids[project.slug]
                for project in team.projects
                if project.slug in self.project_ids
            }
            team_members = await self.fetch(
                RemoteTeamMember,
                reverse(
                    "api:list_team_organization_members",
                    args=[self.organization_slug, team.slug],
                ),
            )
            member_ids = [
                pk
                async for pk in self.members_by_email(
                    [member.email for member in team_members]
                ).values_list("pk", flat=True)
            ]
            rows.append((team, project_ids, member_ids))
        await sync_to_async(self.save_teams)(rows)

    @transaction.atomic
    def save_teams(self, rows: list[tuple[RemoteTeam, set[int], list[int]]]):
        for remote, project_ids, member_ids in rows:
            fields = {"organization_id": self.organization_id, "slug": remote.slug}
            if self.scoped:
                team = Team.objects.create(**fields)
            else:
                team, _ = Team.objects.update_or_create(id=remote.id, defaults=fields)
            team.projects.set(project_ids)
            team.members.set(member_ids)
        if not self.scoped:
            reset_id_sequence(Team)

    async def check_auth(self):
        allow_private = settings.GLITCHTIP_ALLOW_PRIVATE_IPS
        async with (
            safe_session(allow_private) as session,
            await request_with_validated_redirects(
                session,
                "GET",
                self.url + "/api/0/",
                headers=self.headers,
                allow_private=allow_private,
            ) as res,
        ):
            data = await self.read_json(res)
            if res.status != 200 or not isinstance(data, dict) or not data.get("user"):
                raise ImporterException("Bad auth token")
