"""Database sessions, for installs without Valkey."""

from django.contrib.sessions.backends import db
from django.utils import timezone


class SessionStore(db.SessionStore):
    """Django's database session store, with the async read on the event loop.

    Django's version reads on the sync connection and keeps it until the request
    ends, so a view using ``async_objects`` would hold two.

    The class name is part of the signing salt: renaming it logs everyone out.
    """

    async def _aget_session_from_db(self):
        try:
            return await self.model.async_objects.aget(
                session_key=self.session_key, expire_date__gt=timezone.now()
            )
        except self.model.DoesNotExist:
            self._session_key = None
