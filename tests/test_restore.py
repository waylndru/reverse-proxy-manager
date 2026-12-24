import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.routes import config as config_routes
from app import changes, engines, journal, models, restore, ssl_manager, storage
from app.engines import applied, haproxy


CERT_BODY = "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n"
KEY_BODY = "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n"
BACKUP_NAME = "haproxy_20260101_000000_000000.cfg"


class RestorePointTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        models.Base.metadata.create_all(self.engine)
        self.db = Session(self.engine)
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.backup_dir = self.root / "backups"
        self.backup_dir.mkdir()
        self.cert_dir = self.root / "certs"
        self.cert_dir.mkdir()

        self.patchers = [
            patch.object(storage, "BACKUP_DIR", self.backup_dir),
            patch.object(restore, "APPLIED_DIR", self.root / "applied"),
            patch.object(ssl_manager, "CERT_DIR", self.cert_dir),
            patch.object(haproxy, "cleanup_crt_lists", return_value=0),
            patch.object(haproxy, "validate_config", return_value=(True, "ok")),
            patch.object(haproxy, "CONFIG", str(self.root / "live.cfg")),
            patch.object(engines, "WANTED", self.root),
            patch.object(engines, "CONFIGS", {name: self.root / f"live.{name}" for name in ("nginx", "caddy")}),
            patch.object(engines, "conflicts", return_value=[]),
            patch.object(applied, "STATE_PATH", self.root / "applied" / "state.json"),
            patch.object(restore, "APPLYING_PATH", self.root / "applying.json"),
            patch.object(changes, "PENDING_PATH", self.root / "pending.json"),
            patch.object(journal, "DB_PATH", self.root / "metrics.db"),
            patch.object(changes, "run_helper", return_value=""),
            patch.object(changes.dns, "follow", return_value=[]),
            patch.object(changes.dns, "forget", return_value=[]),
            patch.object(changes.runtime, "sync"),
            patch.object(changes.runtime, "forget_chosen"),
            patch("builtins.print"),
        ]
        for patcher in self.patchers:
            patcher.start()

    def tearDown(self):
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.db.close()
        self.engine.dispose()
        self.temp_dir.cleanup()

    def _write_cert(self, name):
        directory = self.cert_dir / name
        directory.mkdir(parents=True)
        cert_path = directory / "fullchain.pem"
        key_path = directory / "privkey.pem"
        combined_path = directory / "combined.pem"
        cert_path.write_text(CERT_BODY, encoding="utf-8")
        key_path.write_text(KEY_BODY, encoding="utf-8")
        combined_path.write_text(CERT_BODY + KEY_BODY, encoding="utf-8")
        return {"cert_path": str(cert_path), "key_path": str(key_path), "combined_path": str(combined_path)}

    def _seed_old_state(self):
        cert_paths = self._write_cert("old-cert-1111111111111111")
        backend = models.Backend(name="old-backend", mode="http", enabled=True)
        self.db.add(backend)
        self.db.flush()
        certificate = models.Certificate(
            domain="old.example.com",
            cert_type="upload",
            auto_renew=False,
            **cert_paths,
        )
        self.db.add(certificate)
        self.db.flush()
        frontend = models.Frontend(
            name="old-frontend",
            bind_address="*",
            bind_port=8443,
            mode="http",
            ssl_enabled=True,
            ssl_cert_id=certificate.id,
            enabled=True,
        )
        self.db.add(frontend)
        self.db.flush()
        self.db.add(models.RoutingRule(
            frontend_id=frontend.id,
            backend_id=backend.id,
            rule_type="host",
            match_value="old.example.com",
            priority=0,
        ))
        user = models.User(
            username="admin",
            display_name="Admin",
            password_hash="hash",
            role="owner",
            is_active=True,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            password_changed_at=datetime.now(timezone.utc),
        )
        self.db.add(user)
        self.db.add(models.GlobalConfig(key="global_maxconn", value="4000"))
        self.db.commit()
        return certificate, cert_paths

    def _build_restore_point(self, certificate):
        state = restore.export_state(self.db)
        combined = Path(certificate.combined_path).read_bytes()
        entry = {
            "certificate_id": certificate.id,
            "file": f"{certificate.id}.pem",
            "combined_path": certificate.combined_path,
            "cert_path": certificate.cert_path,
            "key_path": certificate.key_path,
            "sha256": hashlib.sha256(combined).hexdigest(),
        }
        state["certificate_files"] = [entry]
        backup = self.backup_dir / BACKUP_NAME
        backup.write_text("global\n", encoding="utf-8")
        restore.state_path_for(backup).write_text(json.dumps(state), encoding="utf-8")
        certs_dir = restore.certs_dir_for(backup)
        certs_dir.mkdir()
        (certs_dir / entry["file"]).write_bytes(combined)
        return backup, state

    def _mutate_to_new_state_and_delete_cert_files(self, certificate):
        self.db.add(models.Backend(name="new-backend", mode="http", enabled=True))
        frontend = self.db.query(models.Frontend).filter_by(name="old-frontend").one()
        frontend.name = "new-frontend"
        self.db.query(models.GlobalConfig).filter_by(key="global_maxconn").one().value = "9000"
        self.db.commit()
        for path in (certificate.cert_path, certificate.key_path, certificate.combined_path):
            Path(path).unlink()

    def test_restore_point_restores_state_cert_files_and_keeps_accounts(self):
        certificate, cert_paths = self._seed_old_state()
        backup, _state = self._build_restore_point(certificate)
        self._mutate_to_new_state_and_delete_cert_files(certificate)

        with patch.object(
            haproxy, "apply_and_reload_config", return_value=(True, "reloaded")
        ) as apply:
            result = config_routes.restore_backup(BACKUP_NAME, db=self.db)

        self.assertEqual(result["mode"], "full")
        self.assertEqual(self.db.query(models.Frontend).one().name, "old-frontend")
        self.assertEqual([b.name for b in self.db.query(models.Backend).all()], ["old-backend"])
        self.assertEqual(
            self.db.query(models.GlobalConfig).filter_by(key="global_maxconn").one().value,
            "4000",
        )
        self.assertEqual(self.db.query(models.User).count(), 1)
        self.assertEqual(Path(cert_paths["combined_path"]).read_text(), CERT_BODY + KEY_BODY)
        self.assertEqual(Path(cert_paths["key_path"]).read_text(), KEY_BODY)
        self.assertEqual(Path(cert_paths["cert_path"]).read_text(), CERT_BODY)
        self.assertEqual(Path(cert_paths["key_path"]).stat().st_mode & 0o777, 0o600)
        self.assertEqual(Path(cert_paths["cert_path"]).stat().st_mode & 0o777, 0o644)
        applied_config = apply.call_args.args[0]
        self.assertIn("old-frontend", applied_config)
        self.assertNotIn("new-frontend", applied_config)

    def test_restore_fails_before_changes_when_certificate_snapshot_missing(self):
        certificate, _paths = self._seed_old_state()
        backup, _state = self._build_restore_point(certificate)
        self._mutate_to_new_state_and_delete_cert_files(certificate)
        (restore.certs_dir_for(backup) / f"{certificate.id}.pem").unlink()

        with patch.object(haproxy, "apply_and_reload_config") as apply:
            with self.assertRaises(HTTPException) as raised:
                config_routes.restore_backup(BACKUP_NAME, db=self.db)

        self.assertEqual(raised.exception.status_code, 400)
        apply.assert_not_called()
        self.assertEqual(self.db.query(models.Frontend).one().name, "new-frontend")
        self.assertFalse(Path(certificate.combined_path).exists())

    def test_restore_rolls_back_database_and_files_when_apply_fails(self):
        certificate, cert_paths = self._seed_old_state()
        backup, _state = self._build_restore_point(certificate)
        self._mutate_to_new_state_and_delete_cert_files(certificate)

        with patch.object(
            haproxy, "apply_and_reload_config", return_value=(False, "reload failed")
        ):
            with self.assertRaises(HTTPException) as raised:
                config_routes.restore_backup(BACKUP_NAME, db=self.db)

        self.assertEqual(raised.exception.status_code, 400)
        self.assertEqual(self.db.query(models.Frontend).one().name, "new-frontend")
        self.assertEqual(
            sorted(b.name for b in self.db.query(models.Backend).all()),
            ["new-backend", "old-backend"],
        )
        self.assertEqual(
            self.db.query(models.GlobalConfig).filter_by(key="global_maxconn").one().value,
            "9000",
        )
        self.assertFalse(Path(cert_paths["combined_path"]).exists())

    def test_legacy_backup_requires_explicit_config_only_confirmation(self):
        backup = self.backup_dir / BACKUP_NAME
        backup.write_text("global\n", encoding="utf-8")
        self.db.add(models.Backend(name="keep-me", mode="http", enabled=True))
        self.db.commit()

        with patch.object(haproxy, "apply_and_reload_config") as apply:
            with self.assertRaises(HTTPException) as raised:
                config_routes.restore_backup(BACKUP_NAME, db=self.db)

        detail = raised.exception.detail
        self.assertEqual(raised.exception.status_code, 409)
        self.assertEqual(detail["code"], "config_only_restore")
        apply.assert_not_called()
        self.assertEqual([b.name for b in self.db.query(models.Backend).all()], ["keep-me"])

        with patch.object(
            haproxy, "apply_and_reload_config", return_value=(True, "reloaded")
        ) as apply:
            result = config_routes.restore_backup(BACKUP_NAME, allow_config_only=True, db=self.db)

        self.assertEqual(result["mode"], "config_only")
        self.assertIn("was NOT restored", result["message"])
        apply.assert_called_once_with("global\n")
        self.assertEqual([b.name for b in self.db.query(models.Backend).all()], ["keep-me"])

    def _fake_apply(self, live):
        """Stand-in for the privileged helper: back up, then replace."""
        counter = iter(range(100))

        def apply(config):
            if live.exists():
                name = f"haproxy_20260201_000000_{next(counter):06d}.cfg"
                (self.backup_dir / name).write_bytes(live.read_bytes())
            live.write_text(config, encoding="utf-8")
            return True, "reloaded"
        return apply

    def test_backup_carries_the_state_of_the_replaced_config(self):
        live = self.root / "haproxy.cfg"
        backend = models.Backend(name="good-old", mode="http", enabled=True)
        self.db.add(backend)
        self.db.commit()
        with patch.object(
            haproxy, "apply_and_reload_config", side_effect=self._fake_apply(live)
        ):
            config_routes.apply_and_reload(self.db)
            # The user edits (already committed) and then presses Apply.
            backend.name = "broken-new"
            self.db.commit()
            config_routes.apply_and_reload(self.db)
            [backup] = storage.get_backups()
            self.assertTrue(backup["has_state"])
            self.assertIn("backend good-old", Path(backup["path"]).read_text())

            config_routes.restore_backup(backup["filename"], db=self.db)
            self.assertEqual(self.db.query(models.Backend).one().name, "good-old")
            self.assertIn("backend good-old", live.read_text())

            # The restore itself can be undone the same way.
            newest = storage.get_backups()[0]
            self.assertTrue(newest["has_state"])
            config_routes.restore_backup(newest["filename"], db=self.db)
            self.assertEqual(self.db.query(models.Backend).one().name, "broken-new")

    def test_backup_of_foreign_config_is_not_a_restore_point(self):
        live = self.root / "haproxy.cfg"
        with patch.object(
            haproxy, "apply_and_reload_config", side_effect=self._fake_apply(live)
        ):
            config_routes.apply_and_reload(self.db)
            live.write_text("global\n# edited by hand\n", encoding="utf-8")
            config_routes.apply_and_reload(self.db)
        self.assertFalse(storage.get_backups()[0]["has_state"])

    def test_version_1_snapshots_are_not_trusted(self):
        backup = self.backup_dir / BACKUP_NAME
        backup.write_text("global\n", encoding="utf-8")
        restore.state_path_for(backup).write_text(
            json.dumps({"version": 1, "tables": {}}), encoding="utf-8"
        )
        with self.assertRaises(HTTPException) as raised:
            config_routes.restore_backup(BACKUP_NAME, db=self.db)
        self.assertEqual(raised.exception.detail["code"], "config_only_restore")

    def test_restore_keeps_a_certificate_renewed_since_the_snapshot(self):
        with patch.object(ssl_manager, "TMP_DIR", self.root / "tmp"):
            old = ssl_manager.generate_self_signed("old.example.com")
            new = ssl_manager.generate_self_signed("old.example.com")
        certificate, _paths = self._seed_old_state()
        for key in ("cert_path", "key_path", "combined_path"):
            setattr(certificate, key, old[key])
        self.db.commit()
        self._build_restore_point(certificate)
        renewed = Path(new["combined_path"]).read_text()
        Path(old["combined_path"]).write_text(renewed)
        with patch.object(haproxy, "apply_and_reload_config", return_value=(True, "")):
            config_routes.restore_backup(BACKUP_NAME, db=self.db)
        self.assertEqual(Path(old["combined_path"]).read_text(), renewed)

    def test_a_restore_ends_like_every_change(self):
        self._build_restore_point(self._seed_old_state()[0])
        with patch.object(haproxy, "apply_and_reload_config", return_value=(True, "")):
            config_routes.restore_backup(BACKUP_NAME, db=self.db)
        changes.runtime.sync.assert_called_once_with(force=True)
        changes.dns.forget.assert_called_once()
        self.assertEqual([item["kind"] for item in journal.list_events()], ["applied"])

    def test_how_many_copies_to_keep_does_not_return(self):
        certificate, _paths = self._seed_old_state()
        limit = models.GlobalConfig(key="config_backup_limit", value="5")
        self.db.add(limit)
        self.db.commit()
        self._build_restore_point(certificate)
        limit.value = "200"
        self.db.commit()
        for day in range(1, 9):
            (self.backup_dir / f"haproxy_2026020{day}_000000_000000.cfg").write_text("global")
        with patch.object(haproxy, "apply_and_reload_config", return_value=(True, "")):
            config_routes.restore_backup(BACKUP_NAME, db=self.db)
        self.assertEqual(self.db.query(models.GlobalConfig).filter_by(key="config_backup_limit").one().value, "200")
        self.assertEqual(len(storage.backup_files()), 9)

    def _account(self, reference, zones):
        return models.DNSProvider(name="Cloudflare", credential_ref=reference, zones_json=json.dumps(zones))

    def test_an_account_and_a_certificate_stay_as_they_are_now(self):
        certificate, _paths = self._seed_old_state()
        old = self._account("a" * 32, ["example.com"])
        self.db.add(old)
        self.db.flush()
        certificate.dns_provider_id, number = old.id, old.id
        self.db.commit()
        self._build_restore_point(certificate)
        certificate.dns_provider_id = None
        self.db.delete(old)
        self.db.flush()
        new = self._account("b" * 32, ["example.com", "example.org"])
        new.id = number + 7
        self.db.add(new)
        self.db.flush()
        expires = datetime(2027, 1, 1)
        certificate.dns_provider_id, certificate.expires_at = new.id, expires
        self.db.commit()
        with (
            patch.object(haproxy, "apply_and_reload_config", return_value=(True, "")),
            patch.object(restore, "_installed_certificate_is_current", return_value=True),
        ):
            config_routes.restore_backup(BACKUP_NAME, db=self.db)
        account, certificate = self.db.query(models.DNSProvider).one(), self.db.query(models.Certificate).one()
        self.assertEqual((account.id, account.credential_ref, account.zones), (number, "b" * 32, ["example.com", "example.org"]))
        self.assertEqual((certificate.dns_provider_id, certificate.expires_at), (number, expires))

    def test_accounts_that_took_over_a_name(self):
        def account(number, name, reference):
            return {"id": number, "name": name, "credential_ref": reference}

        merged = restore.keep_newer(
            {"dns_providers": [account(1, "home", "a"), account(2, "work", "b")], "certificates": [{"id": 1, "dns_provider_id": 1}]},
            {"dns_providers": [account(2, "home", "b")]},
        )
        self.assertEqual(merged["dns_providers"], [account(2, "home", "b")])
        self.assertEqual(merged["certificates"], [{"id": 1, "dns_provider_id": 2}])

    def test_a_surprise_during_the_installation_undoes_the_database(self):
        certificate, paths = self._seed_old_state()
        self._build_restore_point(certificate)
        self._mutate_to_new_state_and_delete_cert_files(certificate)
        with patch.object(restore, "apply_generated", side_effect=OSError(28, "No space left")), self.assertRaises(OSError):
            config_routes.restore_backup(BACKUP_NAME, db=self.db)
        self.assertEqual(self.db.query(models.Frontend).one().name, "new-frontend")
        self.assertFalse(Path(paths["combined_path"]).exists())

    def test_what_was_issued_meanwhile_survives_a_failed_restore(self):
        certificate, _paths = self._seed_old_state()
        self._build_restore_point(certificate)
        fresh = dict(domain="new.example.com", cert_type="upload", cert_path="n", key_path="n", combined_path="n")
        expires = datetime(2027, 1, 1)

        def refuse(_config):
            self.db.add(models.Certificate(**fresh))
            self.db.query(models.Certificate).filter_by(domain="old.example.com").one().expires_at = expires
            self.db.commit()
            return False, "reload failed"

        with patch.object(haproxy, "apply_and_reload_config", side_effect=refuse), self.assertRaises(HTTPException):
            config_routes.restore_backup(BACKUP_NAME, db=self.db)
        rows = {row.domain: row.expires_at for row in self.db.query(models.Certificate)}
        self.assertEqual(rows, {"old.example.com": expires, "new.example.com": None})

    def test_nobody_waits_for_the_database_while_the_configuration_is_checked(self):
        self._build_restore_point(self._seed_old_state()[0])

        def check(_config):
            self.assertFalse(self.db.in_transaction())
            return True, ""

        with patch.object(haproxy, "validate_config", side_effect=check), patch.object(
            haproxy, "apply_and_reload_config", return_value=(True, "")
        ):
            config_routes.restore_backup(BACKUP_NAME, db=self.db)

    def test_a_file_in_another_encoding_can_be_put_back(self):
        (self.backup_dir / BACKUP_NAME).write_bytes(b"global\n# gr\xfc\xdfe\n")
        with patch.object(haproxy, "apply_and_reload_config", return_value=(True, "")) as apply:
            config_routes.restore_backup(BACKUP_NAME, allow_config_only=True, db=self.db)
        apply.call_args.args[0].encode("utf-8")

    def test_applying_by_a_script_checks_the_sites_too(self):
        with patch.object(changes, "apply", return_value={"ok": False, "broken": ["shop.example.com"], "message": ""}) as apply:
            with self.assertRaises(HTTPException) as raised:
                config_routes.apply_and_reload(self.db)
        self.assertIn("shop.example.com", raised.exception.detail)
        self.assertNotIn("check_sites", apply.call_args.kwargs)

    def test_prune_backups_removes_restore_point_sidecars(self):
        for index in range(6):
            backup = self.backup_dir / f"haproxy_2026010{index + 1}_000000_000000.cfg"
            backup.write_text("global\n", encoding="utf-8")
            restore.state_path_for(backup).write_text('{"version": 2}', encoding="utf-8")
            certs_dir = restore.certs_dir_for(backup)
            certs_dir.mkdir()
            (certs_dir / "1.pem").write_text("x", encoding="utf-8")

        deleted = storage.prune_backups(5)
        self.assertEqual(deleted, 1)
        oldest = self.backup_dir / "haproxy_20260101_000000_000000.cfg"
        self.assertFalse(oldest.exists())
        self.assertFalse(restore.state_path_for(oldest).exists())
        self.assertFalse(restore.certs_dir_for(oldest).exists())
        remaining = storage.get_backups()
        self.assertEqual(len(remaining), 5)
        self.assertTrue(all(item["has_state"] for item in remaining))


if __name__ == "__main__":
    unittest.main()
