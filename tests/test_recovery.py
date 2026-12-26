"""Crashes, power failures, full disks and damaged files."""

import asyncio
import contextlib
import io
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from app import changes, database, dns, engines, journal, main, restore, runtime, storage, watch
from app.engines import applied, haproxy
from app.privileged import PrivilegedOperationError
from app.routes import certificates
from tests.test_privileged_certificates import helper
from tests.test_seams import SeamFixture


class InterruptedChangeTests(SeamFixture):
    def setUp(self):
        super().setUp()
        self.names = {"haproxy_20260101_000000_000001.cfg"}
        for patcher in (
            patch.object(restore, "_backup_names", side_effect=lambda: set(self.names)),
            patch.object(changes, "run_helper", return_value='{"returned": []}'),
            patch.object(changes.runtime, "sync"),
            patch.object(changes.dns, "follow", return_value=[]),
            patch.object(changes.dns, "forget", return_value=[]),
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
        self.assertNotIn("haproxy_20260102_000000_000001.cfg", restore.interrupted()["known"])

    def test_the_copy_is_found_when_the_clock_was_set_back(self):
        self.names = {"haproxy_20270101_000000_000001.cfg"}
        self.interrupted()
        self.names.add("haproxy_20260102_000000_000001.cfg")
        with patch.object(changes, "_roll_back", return_value=(True, "")) as roll_back:
            changes.recover()
        self.assertEqual(roll_back.call_args.args[0], "haproxy_20260102_000000_000001.cfg")

    def test_a_mark_of_the_previous_release_is_understood(self):
        restore.APPLYING_PATH.write_text(json.dumps({"newest": "20260101_000000_000001.cfg", "process": "1 1"}))
        self.names.add("haproxy_20260102_000000_000001.cfg")
        with patch.object(changes, "_roll_back", return_value=(True, "")) as roll_back:
            changes.recover()
        self.assertEqual(roll_back.call_args.args[0], "haproxy_20260102_000000_000001.cfg")

    def test_two_processes_do_not_install_at_the_same_time(self):
        self.interrupted()
        mark = json.dumps(json.loads(restore.APPLYING_PATH.read_text()) | {"process": restore._process(1)})
        restore.APPLYING_PATH.write_text(mark)
        with self.assertRaisesRegex(ValueError, "right now"), restore.in_progress():
            self.fail("entered")
        self.assertEqual(restore.APPLYING_PATH.read_text(), mark)
        self.assertEqual(restore._installing, 0)
        self.assertEqual(changes.put_back(), "")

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


class InstallationFixture(SeamFixture):
    """A real apply with a stand-in for the root helper."""

    def setUp(self):
        super().setUp()
        self.live, self.backups = self.folder / "haproxy.cfg", self.folder / "backups"
        self.backups.mkdir()
        self.answers, self.count, self.locked = [], 0, []
        for patcher in (
            patch.object(haproxy, "CONFIG", str(self.live)),
            patch.object(haproxy, "apply_and_reload_config", side_effect=self.install),
            patch.object(engines, "WANTED", self.folder),
            patch.object(engines, "CONFIGS", {name: self.folder / name for name in ("nginx", "caddy")}),
            patch.object(engines, "conflicts", return_value=[]),
            patch.object(engines, "is_running", return_value=True),
            patch.object(storage, "BACKUP_DIR", self.backups),
            patch.object(applied, "STATE_PATH", self.folder / "applied" / "state.json"),
            patch.object(runtime, "CHOSEN_PATH", self.folder / "servers.json"),
            patch.object(runtime, "sync"),
            patch.object(changes, "run_helper", return_value='{"returned": []}'),
            patch.object(changes, "SessionLocal", lambda: contextlib.nullcontext(self.db)),
            patch.object(dns, "follow", side_effect=self.follow),
            patch.object(dns, "forget", return_value=[]),
            patch("builtins.print"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(runtime._chosen.clear)
        self.rule(self.shop, "shop.example.com")
        self.apply()
        self.old = self.live.read_text()
        self.rule(self.api, "api.example.com")
        dns.follow.reset_mock(), dns.forget.reset_mock(), changes.run_helper.reset_mock()

    def install(self, config):
        """Answers (accepted, whether the file is replaced all the same)."""
        ok, replaced = self.answers.pop(0) if self.answers else (True, True)
        if replaced:
            self.count += 1
            if self.live.exists():
                (self.backups / f"haproxy_20260101_000000_{self.count:06}.cfg").write_bytes(self.live.read_bytes())
            self.live.write_text(config)
        return ok, "done" if ok else "no answer"

    def follow(self, *_arguments):
        def look():
            free = changes.FRONTEND_WRITE_LOCK.acquire(blocking=False)
            if free:
                changes.FRONTEND_WRITE_LOCK.release()
            self.locked.append(not free)

        other = threading.Thread(target=look)
        other.start()
        other.join()
        return [{"name": "api.example.com", "result": "created"}]


class InstallationTests(InstallationFixture):
    def apply(self, **options):
        return changes.apply(self.db, check_sites=False, **options)

    def names(self):
        return {row["match_value"] for row in applied.tables()["routing_rules"]}

    def test_a_failure_that_left_the_new_configuration_is_undone(self):
        self.answers = [(False, True)]
        with self.assertRaisesRegex(ValueError, "no answer The previous configuration is in place"):
            self.apply()
        self.assertEqual(self.live.read_text(), self.old)
        self.assertEqual(self.names(), {"shop.example.com"})
        self.assertFalse(restore.APPLYING_PATH.exists())
        self.assertIsNone(changes.pending())

    def test_the_mark_stays_while_the_helper_is_still_at_work(self):
        self.answers = [(False, False)]
        changes.run_helper.side_effect = PrivilegedOperationError("Another operation is running")
        with patch.object(restore, "SLOW_SECONDS", -1), self.assertRaisesRegex(ValueError, "returns as soon as"):
            self.apply()
        self.assertTrue(restore.APPLYING_PATH.exists())
        self.install("late")  # it was not dead
        changes.run_helper.side_effect = None
        changes._Guard().look()
        self.assertEqual(self.live.read_text(), self.old)
        self.assertFalse(restore.APPLYING_PATH.exists())

    def test_a_refusal_changes_nothing(self):
        runtime._chosen["shop/one"] = "maint"
        self.answers = [(False, False)]
        with self.assertRaisesRegex(ValueError, "^no answer$"):
            self.apply()
        changes.run_helper.assert_not_called()
        self.assertEqual(runtime.server_state("shop", "one"), "maint")
        self.assertFalse(restore.APPLYING_PATH.exists())
        self.apply()
        self.assertEqual(runtime.server_state("shop", "one"), "ready")

    def test_a_rollback_without_an_answer_is_repeated(self):
        self.apply(confirm_seconds=60)
        self.answers = [(False, True)]
        self.assertFalse(changes.roll_back_pending("time is over")[0])
        self.assertIsNotNone(changes.pending())
        self.assertTrue(changes.roll_back_pending("time is over")[0])
        self.assertIn("shop.example.com", self.live.read_text())

    def test_servers_of_others_return_with_the_previous_configuration(self):
        self.apply(confirm_seconds=60)
        backup = changes.pending()["backup"]
        changes.run_helper.assert_not_called()
        self.assertTrue(changes.roll_back_pending("time is over")[0])
        self.assertEqual([call.kwargs["json_input"] for call in changes.run_helper.call_args_list], [{"backup": backup, "idle": True}, {"backup": backup}])

    def test_when_only_a_server_of_others_worked_nothing_is_installed(self):
        self.apply(confirm_seconds=60)
        changes.run_helper.return_value = '{"returned": ["nginx.service"]}'
        with patch.object(restore, "apply_generated") as install:
            self.assertEqual(changes.roll_back_pending("time is over"), (True, "nginx.service is serving again"))
        install.assert_not_called()
        self.assertIsNone(changes.pending())

    def test_the_start_after_a_crash_keeps_the_old_state(self):
        config, _state = restore.generate_consistent(self.db)
        with contextlib.suppress(KeyboardInterrupt), restore.in_progress():
            self.install(config)
            raise KeyboardInterrupt
        restore.record_live_state_if_unchanged(self.db)
        changes.recover()
        self.assertEqual((self.live.read_text(), self.names()), (self.old, {"shop.example.com"}))
        self.assertIsNotNone(changes.applied_state(self.old))

    def test_a_name_leaves_the_dns_only_when_nothing_can_bring_it_back(self):
        self.apply(confirm_seconds=60)
        self.assertEqual(self.locked[-1], False)
        dns.follow.assert_called_once()
        dns.forget.assert_not_called()
        self.assertTrue(changes.confirm())
        [(_db, before, after)] = [call.args for call in dns.forget.call_args_list]
        self.assertEqual([len(tables["routing_rules"]) for tables in (before, after)], [1, 2])

    def test_an_undone_name_leaves_the_dns(self):
        self.apply(confirm_seconds=60)
        changes.roll_back_pending("changed my mind")
        [(_db, before, after)] = [call.args for call in dns.forget.call_args_list]
        self.assertEqual([len(tables["routing_rules"]) for tables in (before, after)], [2, 1])

    def test_a_slow_dns_takes_nothing_from_the_time_to_decide(self):
        def slow(*_arguments):
            changes._wait_for_confirmation(changes.pending()["backup"], 1)
            return [{"name": "api.example.com", "result": "created"}]

        dns.follow.side_effect = slow
        self.assertGreater(self.apply(confirm_seconds=60)["pending"]["deadline"], time.time() + 50)

    def test_a_trial_begun_by_the_command_line_meanwhile_is_respected(self):
        started = iter([None, {"backup": "x", "deadline": 0, "seconds": 0}])
        with patch.object(changes, "pending", side_effect=lambda: next(started)), self.assertRaisesRegex(ValueError, "waiting"):
            self.apply()
        self.assertEqual(self.live.read_text(), self.old)
        self.assertFalse(restore.APPLYING_PATH.exists())

    def test_a_failed_recovery_does_not_keep_a_trial_from_ending(self):
        self.apply(confirm_seconds=60)
        changes._wait_for_confirmation(changes.pending()["backup"], 0)
        changes.run_helper.side_effect = PrivilegedOperationError("cannot be recovered")
        guard = changes._Guard()
        guard.look()
        self.assertIsNone(changes.pending())
        self.assertEqual(self.names(), {"shop.example.com"})
        self.assertFalse(guard.recovered)

    def test_a_file_in_another_encoding_can_be_reviewed(self):
        self.live.write_bytes(b"global\n# gr\xfc\xdfe\n")
        found = changes.review(self.db)
        json.dumps(found, ensure_ascii=False).encode("utf-8")
        self.assertTrue(found["dirty"])
        self.assertFalse(found["known"])

    def test_names_of_passthrough_routes_can_be_read(self):
        state = {"tables": {
            "frontends": [{"id": 1, "enabled": 1}],
            "passthrough_routes": [{"enabled": 1, "frontend_id": 1, "domains": '["mail.example.com"]'}],
        }}
        applied.STATE_PATH.write_text(json.dumps(state))
        self.assertEqual(applied.tables()["passthrough_routes"][0]["domains"], ["mail.example.com"])
        self.assertEqual(dns.published(applied.tables()), {"mail.example.com"})


class EventLoopTests(unittest.TestCase):
    def test_the_session_is_not_looked_up_on_the_event_loop(self):
        threads = []
        request = Mock(scope={"path": "/api/services"}, headers={}, cookies={}, method="GET")

        async def ask():
            with patch.object(main.auth, "get_valid_session", side_effect=lambda *_: threads.append(threading.get_ident())):
                return await main._authenticated(request, None)

        self.assertEqual(asyncio.run(ask()).status_code, 401)
        self.assertNotEqual(threads, [threading.get_ident()])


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
