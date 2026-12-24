"""Blocks and cancelled passes in the tables of HAProxy, which forgets them on every reload."""

import re
import unittest
from datetime import timedelta
from unittest.mock import patch

from sqlalchemy.orm import Session

from app import auth, models, protection, runtime
from app.routes import access
from tests.test_access import DatabaseFixture


class TablesFixture:
    """HAProxy as seen through the monitoring socket and the helper."""

    def __init__(self):
        self.entries = {protection.BLOCKED_TABLE: set(), protection.REVOKED_TABLE: set()}

    def reload(self):
        for entries in self.entries.values():
            entries.clear()

    def socket(self, command):
        name = re.sub(r"^show table ?", "", command.strip())
        return "".join(
            f"# table: {table}, type: string, size:1048576, used:{len(entries)}\n"
            + "".join(f"0x1: key={key} use=0 exp=0 gpt0=1\n" for key in sorted(entries) if name)
            for table, entries in self.entries.items() if name in {"", table}
        )

    def helper(self, command, *_arguments, json_input=None, **_options):
        if command == "runtime-table":
            entries = self.entries[json_input["table"]]
            if json_input["reset"]:
                entries.clear()
            entries -= set(json_input["clear"])
            entries |= set(json_input["set"])
        return ""


class TableTests(DatabaseFixture):
    def setUp(self):
        super().setUp()
        self.haproxy = TablesFixture()
        for patcher in (
            patch.object(runtime, "SessionLocal", lambda: Session(self.engine)),
            patch.object(runtime.engines, "live", return_value="haproxy"),
            patch.object(runtime.engines, "read_live", return_value=""),
            patch.object(runtime.metrics, "_socket_command", self.haproxy.socket),
            patch.object(runtime, "run_helper", self.haproxy.helper),
            patch.object(runtime, "enforced", None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        now = auth.utcnow()
        self.anna = models.PortalUser(
            username="anna", display_name="Anna", password_hash="x", is_active=True, created_at=now,
        )
        self.anna.sessions = [
            models.PortalSession(id=name, created_at=now, expires_at=now + timedelta(days=30))
            for name in ("phone", "laptop")
        ]
        self.db.add(self.anna)
        self.db.commit()

    def test_a_reload_does_not_let_anybody_back_in(self):
        now = auth.utcnow()
        for address, until in (("192.0.2.1", None), ("2001:db8::", now + timedelta(hours=1)), ("192.0.2.2", now - timedelta(hours=1))):
            self.db.add(models.BlockedClient(address=address, reason="manual", created_at=now, until=until))
        for name, days in (("phone", 1), ("long ago", -1)):
            self.db.add(models.RevokedPortalSession(id=name, expires_at=now + timedelta(days=days)))
        self.db.commit()
        wanted = {
            protection.BLOCKED_TABLE: {"::ffff:192.0.2.1", "2001:db8::"}, protection.REVOKED_TABLE: {"phone"},
        }
        for _ in range(2):
            self.assertTrue(runtime.sync())
            self.assertEqual(self.haproxy.entries, wanted)
            self.haproxy.reload()

    def test_an_ended_block_leaves_the_table(self):
        self.haproxy.entries[protection.BLOCKED_TABLE] = {"::ffff:192.0.2.1"}
        runtime.sync()
        self.assertEqual(self.haproxy.entries[protection.BLOCKED_TABLE], set())

    def test_passes_end_with_the_person(self):
        for end in (access.sign_out_portal_user, access.delete_portal_user):
            with self.subTest(end=end.__name__):
                self.haproxy.reload()
                names = {session.id for session in self.anna.sessions}
                self.assertTrue(names)
                end(self.anna.id, self.db)
                self.assertEqual(self.haproxy.entries[protection.REVOKED_TABLE], names)
                if end is access.sign_out_portal_user:
                    now = auth.utcnow()
                    self.anna.sessions = [models.PortalSession(id="tablet", created_at=now, expires_at=now + timedelta(days=30))]
                    self.db.commit()


if __name__ == "__main__":
    unittest.main()
