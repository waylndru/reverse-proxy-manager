import contextlib
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.routes import settings as settings_routes
from app import changes, models, offsite, restore, schemas, storage
from app.engines import haproxy


class StorageLifecycleTests(unittest.TestCase):
    def test_backups_are_sorted_and_pruned_by_filename_not_mtime(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            backup_dir = Path(temp_dir)
            names = [
                f"haproxy_20260730_12000{index}_000000.cfg"
                for index in range(6)
            ]
            for index, name in enumerate(names):
                path = backup_dir / name
                path.write_text(f"config {index}", encoding="utf-8")
                os.utime(path, (100 - index, 100 - index))

            with patch.object(storage, "BACKUP_DIR", backup_dir):
                backups = storage.get_backups()
                deleted = storage.prune_backups(5)

            self.assertEqual(
                [item["filename"] for item in backups],
                list(reversed(names)),
            )
            self.assertEqual(deleted, 1)
            self.assertFalse((backup_dir / names[0]).exists())
            self.assertTrue((backup_dir / names[-1]).exists())
            self.assertEqual(
                backups[0]["created"],
                "2026-07-30T12:00:05+00:00",
            )

    def test_the_copy_a_trial_or_a_recovery_needs_is_not_pruned(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            # The clock was ahead when the other five were made.
            names = ["haproxy_20260101_000000_000000.cfg", *(f"haproxy_2027010{day}_000000_000000.cfg" for day in range(1, 7))]
            for name in names:
                (root / name).write_text("global")
            with (
                patch.object(storage, "BACKUP_DIR", root), patch.object(changes, "PENDING_PATH", root / "pending.json"),
                patch.object(restore, "APPLYING_PATH", root / "applying.json"),
            ):
                restore.APPLYING_PATH.write_text("{}")
                self.assertEqual(changes.prune_backups(5), 0)
                restore.APPLYING_PATH.unlink()
                changes._wait_for_confirmation(names[0], 60)
                self.assertEqual(changes.prune_backups(5), 1)
                self.assertTrue((root / names[0]).exists())
                changes.PENDING_PATH.unlink()
                self.assertEqual(changes.prune_backups(5), 1)
                self.assertFalse((root / names[0]).exists())

    def test_what_a_killed_copy_leaves_is_removed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root, folders = Path(temp_dir), []
            with contextlib.closing(sqlite3.connect(root / "reverse_proxy_manager.db")) as connection:
                connection.executescript("CREATE TABLE user_sessions (id); CREATE TABLE portal_sessions (id);")
            real = tempfile.TemporaryDirectory

            def folder(**options):
                folders.append(options["dir"])
                return real(**options)

            with (
                patch.object(storage, "DATA_DIR", root), patch.object(storage, "TMP_DIR", root / "tmp"),
                patch.object(offsite.engines, "config_path", return_value=root / "missing"),
                patch.object(offsite.tempfile, "TemporaryDirectory", side_effect=folder),
            ):
                offsite._archive()
                self.assertEqual(folders, [root / "tmp"])
                for name, age in (("tmpabc", 7200), ("tmpnow", 0)):
                    (root / name).mkdir()
                    database = root / name / "reverse_proxy_manager.db"
                    database.write_text("x")
                    os.utime(database, (database.stat().st_mtime - age,) * 2)
                offsite._remove_leftovers()
            self.assertFalse((root / "tmpabc").exists())
            self.assertTrue((root / "tmpnow").exists())
            self.assertTrue((root / "reverse_proxy_manager.db").exists())

    def test_settings_wait_for_a_change_that_is_being_applied(self):
        saved = threading.Event()
        with patch.object(settings_routes, "_update", side_effect=lambda *_values: saved.set()):
            with settings_routes.FRONTEND_WRITE_LOCK:
                worker = threading.Thread(target=settings_routes.update_settings, args=(None, None))
                worker.start()
                self.assertFalse(saved.wait(0.2))
            worker.join(5)
        self.assertTrue(saved.is_set())

    def test_crt_list_cleanup_keeps_live_and_backup_references(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            crt_list_dir = root / "crt-lists"
            backup_dir = root / "backups"
            crt_list_dir.mkdir()
            backup_dir.mkdir()
            current = crt_list_dir / "set-1-1111111111111111.txt"
            retained = crt_list_dir / "set-1-2222222222222222.txt"
            orphan = crt_list_dir / "set-1-3333333333333333.txt"
            for path in (current, retained, orphan):
                path.write_text("/tmp/example.pem\n", encoding="utf-8")
            live_config = root / "haproxy.cfg"
            live_config.write_text(
                f"bind :443 ssl crt-list {current}\n",
                encoding="utf-8",
            )
            (backup_dir / "haproxy_20260730_120000_000000.cfg").write_text(
                f"bind :443 ssl crt-list {retained}\n",
                encoding="utf-8",
            )

            with (
                patch.object(storage, "CRT_LIST_DIR", crt_list_dir),
                patch.object(storage, "BACKUP_DIR", backup_dir),
                patch.object(haproxy, "CONFIG", str(live_config)),
            ):
                deleted = haproxy.cleanup_crt_lists()

            self.assertEqual(deleted, 1)
            self.assertTrue(current.exists())
            self.assertTrue(retained.exists())
            self.assertFalse(orphan.exists())

    def test_settings_save_persists_limit_and_prunes_immediately(self):
        engine = create_engine("sqlite:///:memory:")
        models.Base.metadata.create_all(engine)
        db = Session(engine)
        try:
            with (
                patch.object(storage, "prune_backups", return_value=7) as prune,
                patch.object(haproxy, "cleanup_crt_lists", return_value=3),
                patch.object(
                    storage,
                    "storage_summary",
                    return_value={
                        "config_backup_count": 5,
                        "config_backup_bytes": 100,
                        "crt_list_count": 2,
                        "crt_list_bytes": 50,
                    },
                ),
            ):
                result = settings_routes.update_settings(
                    schemas.SettingsUpdate(
                        global_maxconn=50000,
                        timeout_connect="5s",
                        timeout_client="50s",
                        timeout_server="50s",
                        timeout_tunnel="1h",
                        stats_enabled=True,
                        stats_port=8404,
                        stats_user="admin",
                        config_backup_limit=12,
                    ),
                    db,
                )
            prune.assert_called_once_with(12, set())
            stored = db.query(models.GlobalConfig).filter(
                models.GlobalConfig.key == "config_backup_limit"
            ).one()
            self.assertEqual(stored.value, "12")
            self.assertEqual(result["removed_backups"], 7)
            self.assertEqual(result["removed_crt_lists"], 3)
            self.assertEqual(result["storage"]["config_backup_count"], 5)
        finally:
            db.close()
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
