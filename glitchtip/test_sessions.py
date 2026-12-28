from datetime import timedelta
from unittest import skipUnless

from asgiref.sync import async_to_sync
from django.apps import apps
from django.contrib.sessions.backends import db
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from model_bakery import baker

from glitchtip.sessions import SessionStore


@skipUnless(
    apps.is_installed("django.contrib.sessions"), "Only installed without Valkey"
)
class SessionStoreTestCase(TestCase):
    def saved(self, days=1):
        session = db.SessionStore()
        session["key"] = "value"
        session.set_expiry(timedelta(days=days))
        session.save()
        return SessionStore(session.session_key)

    def test_reads_sessions_django_saved_without_the_sync_connection(self):
        store = self.saved()
        with CaptureQueriesContext(connection) as sync:
            self.assertEqual(async_to_sync(store.aget)("key"), "value")
        self.assertEqual(sync.captured_queries, [])

    @override_settings(SESSION_ENGINE="glitchtip.sessions")
    def test_sign_in_and_out(self):
        user = baker.make("users.User")
        user.set_password("hunter22")
        user.save()
        url = "/api/0/users/me/"
        self.assertTrue(self.client.login(email=user.email, password="hunter22"))
        self.assertEqual(self.client.get(url).json()["id"], str(user.id))
        self.client.logout()
        self.assertEqual(self.client.get(url).status_code, 401)

    def test_an_expired_session_is_empty(self):
        store = self.saved(days=-1)
        self.assertIsNone(async_to_sync(store.aget)("key"))
        self.assertIsNone(store.session_key)
