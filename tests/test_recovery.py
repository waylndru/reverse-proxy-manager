"""Crashes, power failures, full disks and damaged files."""

import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from app import changes, database, journal, restore, watch
from app.routes import certificates
from tests.test_privileged_certificates import helper
from tests.test_seams import SeamFixture


class InterruptedChangeTests(SeamFixture):
    def setUp(self):
        super().setUp()
        self.names = {"haproxy_20260101_000000_000001.cfg"}
        for patcher in (
            patch.object(restore, "_backup_names", side_effect=lambda: set(self.names)),
            patch.object(changes, "run_helper", return_value=""),
            patch.object(changes.runtime, "sync"),
            patch.object(changes.dns, "follow", return_value=[]),
            patch("builtins.print"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def interrupted(self):
        with contextlib.suppress(KeyboardInterrupt), restore.in_progress():
            raise KeyboardInterrupt  # nothing gets the chance to clean up, like in a crash
        self.assertTrue(restore.APPLYING_PATH.exists())

    def test_the_first_copy_since_the_start_comes_back(self):
        self.interrupted()
        # The second one was made by a rollback that was cut off as well.
        self.names |= {"nginx_20260102_000000_000001.conf", "haproxy_20260102_000001_000001.cfg"}
        with patch.object(changes, "_roll_back", return_value=(True, "")) as roll_back:
            changes.recover()
        self.assertEqual(roll_back.call_args.args[0], "nginx_20260102_000000_000001.conf")
        self.assertFalse(restore.APPLYING_PATH.exists())

    def test_nothing_was_installed_yet(self):
        self.interrupted()
        with patch.object(changes, "_roll_back") as roll_back:
            changes.recover()
        roll_back.assert_not_called()
        self.assertFalse(restore.APPLYING_PATH.exists())

    def test_a_failed_recovery_is_tried_again_and_blocks_the_next_change(self):
        self.interrupted()
        self.names.add("haproxy_20260102_000000_000001.cfg")
        with patch.object(changes, "_roll_back", return_value=(False, "no space")):
            with self.assertRaises(ValueError):
                changes.apply(self.db)
        self.assertEqual(changes.pending()["backup"], "haproxy_20260102_000000_000001.cfg")
        self.assertFalse(restore.APPLYING_PATH.exists())

    def test_an_interrupted_recovery_remembers_the_same_beginning(self):
        self.interrupted()
        before = restore.interrupted()["newest"]
        self.names.add("haproxy_20260102_000000_000001.cfg")
        with patch.object(changes, "_roll_back", side_effect=OSError("no space")), self.assertRaises(OSError):
            changes.recover()
        self.assertEqual(restore.interrupted()["newest"], before)

    def test_work_of_another_process_is_left_alone(self):
        self.interrupted()
        self.names.add("haproxy_20260102_000000_000001.cfg")
        mark = json.loads(restore.APPLYING_PATH.read_text())
        restore.APPLYING_PATH.write_text(json.dumps(mark | {"process": restore._process(1)}))
        with patch.object(changes, "_roll_back") as roll_back:
            changes.recover()
            with self.assertRaisesRegex(ValueError, "right now"):
                changes.apply(self.db)
        roll_back.assert_not_called()
        self.assertTrue(restore.APPLYING_PATH.exists())

    def test_a_trial_ends_only_with_a_successful_rollback(self):
        changes._wait_for_confirmation("haproxy_1.cfg", 0)
        copy = self.folder / "haproxy_1.cfg"
        copy.write_text("global")
        with patch.object(changes.storage, "BACKUP_DIR", self.folder), patch.object(changes, "_roll_back", return_value=(False, "no space")):
            self.assertFalse(changes.roll_back_pending("time is over")[0])
        self.assertIsNotNone(changes.pending())
        with patch.object(changes, "_roll_back", return_value=(True, "")):
            self.assertTrue(changes.roll_back_pending("time is over")[0])
        self.assertIsNone(changes.pending())

    def test_without_the_copy_nobody_waits_for_ever(self):
        changes._wait_for_confirmation("haproxy_1.cfg", 0)
        with patch.object(changes.storage, "BACKUP_DIR", self.folder):
            self.assertIn("not available", changes.roll_back_pending("time is over")[1])
        self.assertIsNone(changes.pending())

    def test_a_surprise_after_the_installation_brings_the_previous_one_back(self):
        def install(*_arguments, **_options):
            self.names.add("haproxy_20260102_000000_000001.cfg")
            return True, "ok"

        with (
            patch.object(restore, "generate_consistent", return_value=("", {})),
            patch.object(restore, "apply_generated", side_effect=install),
            patch.object(changes.journal, "add_event", side_effect=RuntimeError("surprise")),
            patch.object(changes, "_roll_back", return_value=(True, "")) as roll_back,
            self.assertRaises(RuntimeError),
        ):
            changes.apply(self.db, check_sites=False, confirm_seconds=60)
        roll_back.assert_called_once()
        self.assertFalse(restore.APPLYING_PATH.exists())

    def test_a_certificate_stays_while_the_previous_configuration_may_return(self):
        certificate = self.certificate()
        changes._wait_for_confirmation("haproxy_1.cfg", 60)
        self.assertIn("previous configuration", self.refused(409, certificates.delete_certificate, certificate.id, self.db))

    def test_only_applied_sites_can_be_down(self):
        items = [{"host": host, "port": port} for host, port in (("old.example.com", 80), ("new.example.com", 80), ("old.example.com", 81))]
        tables = {
            "routing_rules": [{"match_value": "Old.example.com", "match_host": ""}], "frontends": [{"bind_port": 80, "enabled": True}],
        }
        with patch.object(watch.applied, "tables", return_value=tables):
            self.assertEqual(watch._only_applied(items), items[:1])


class DamagedFileTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "metrics.db"
        for patcher in (patch.object(journal, "DB_PATH", self.path), patch("builtins.print")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_damaged_journal_starts_anew(self):
        journal.add_event("first", "info", "x")
        self.path.write_bytes(b"not a database at all" * 500)
        journal.add_event("second", "info", "x")
        self.assertEqual([item["kind"] for item in journal.list_events()], ["second"])
        self.assertTrue(self.path.with_name("metrics.db.damaged").exists())

    def test_a_full_disk_does_not_stop_what_is_reported(self):
        with patch.object(journal, "_connect", side_effect=sqlite3.OperationalError("database or disk is full")):
            self.assertGreater(journal.add_event("applied", "good", "x")["id"], 0)

    def test_an_emptied_database_is_not_taken_for_a_new_installation(self):
        path = self.path.with_name("main.db")
        database._refuse_damaged(path)  # a new installation
        (path.parent / "applied").mkdir()
        (path.parent / "applied" / "state.json").write_text("{}")
        for content in (None, b"", b"garbage" * 1000):
            if content is not None:
                path.write_bytes(content)
            with self.assertRaises(SystemExit):
                database._refuse_damaged(path)
        path.unlink()
        with contextlib.closing(sqlite3.connect(path)) as connection:
            connection.execute("CREATE TABLE a (b)")
        database._refuse_damaged(path)


class InterruptedSwitchTests(unittest.TestCase):
    """The root helper finishes or undoes a change of servers."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.mark = Path(folder.name) / "switching.json"
        self.config = Path(folder.name) / "haproxy.cfg"
        self.config.write_text("global\n")
        self.active, self.enabled, self.log = set(), {"reverse-proxy-nginx.service"}, []

        def run(command, **_options):
            action, units = command[1], command[2:]
            self.log.append((action, *units))
            self.active = self.active | set(units) if action == "start" else self.active - set(units)
            return Mock(returncode=0, stdout="", stderr="")

        for name, value in {
            "SWITCH_MARK": self.mark, "HAPROXY_CONFIG": self.config, "ENGINE_DIR": Path(folder.name),
            "exclusive_lock": contextlib.nullcontext, "run": run, "run_companion": Mock(),
            "is_active": lambda unit: unit in self.active, "is_enabled": lambda unit: unit in self.enabled,
            "TAKEN_OVER": Path(folder.name) / "taken-over.json", "MASK_MARK": Path(folder.name) / "masked",
            "start_with_machine": lambda action, units: self.log.append((action, *units)),
        }.items():
            patcher = patch.object(helper, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def recover(self, active):
        self.mark.write_text(json.dumps({"old": "haproxy", "new": "nginx", "strangers": [], "was_running": True}))
        self.active = set(active)
        with contextlib.redirect_stdout(io.StringIO()):
            helper.recover()
        self.assertFalse(self.mark.exists())
        return self.active

    def test_both_were_stopped(self):
        self.assertEqual(self.recover(()), {"haproxy.service"})
        self.assertIn(("enable", "haproxy.service"), self.log)

    def test_the_new_one_works_already(self):
        self.enabled = {"haproxy.service"}
        self.assertEqual(self.recover({"reverse-proxy-nginx.service"}), {"reverse-proxy-nginx.service"})
        # Never a moment in which nothing would start with the machine.
        self.assertLess(self.log.index(("enable", "reverse-proxy-nginx.service")), self.log.index(("disable", "haproxy.service")))

    def test_without_a_mark_nothing_is_touched(self):
        with contextlib.redirect_stdout(io.StringIO()):
            helper.recover()
        self.assertEqual(self.log, [])


if __name__ == "__main__":
    unittest.main()
