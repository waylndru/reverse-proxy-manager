import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.routes import settings as settings_routes
from app import models, schemas, storage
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
            prune.assert_called_once_with(12)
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
