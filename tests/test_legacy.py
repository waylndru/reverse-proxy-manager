"""Taking over installations and copies made under the former name."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import legacy

OLD, NEW = legacy.NAME, legacy.NEW_NAME


class LegacyNameTests(unittest.TestCase):
    def test_only_generated_names_change(self):
        for old, new in (
            ("use_backend hpm_pt_tls_1 if hpm_pt_1_0", "use_backend rpm_pt_tls_1 if rpm_pt_1_0"),
            ("set-var(txn.hpm_ok) bool(true) if !hpm_odd", "set-var(txn.rpm_ok) bool(true) if !rpm_odd"),
            (f"stats socket /run/haproxy/{OLD}.sock mode 660 group {OLD} level user",
             f"stats socket /run/haproxy/{NEW}.sock mode 660 group {NEW} level user"),
            ("access_log syslog:server=127.0.0.1:8403,nohostname,tag=hpm hpm;",
             "access_log syslog:server=127.0.0.1:8403,nohostname,tag=rpm rpm;"),
            ("access_log syslog:server=127.0.0.1:8403,nohostname,tag=hpm hpm_3;",
             "access_log syslog:server=127.0.0.1:8403,nohostname,tag=rpm rpm_3;"),
            ("auth_request_set $hpm_sign_in $upstream_http_x_hpm_location;",
             "auth_request_set $rpm_sign_in $upstream_http_x_rpm_location;"),
            ('   "hpm": {\n', '   "rpm": {\n'),
            (f"crt /opt/{OLD}/data/certs/a/combined.pem", f"crt /opt/{NEW}/data/certs/a/combined.pem"),
        ):
            self.assertEqual(legacy.renamed(old), new)
        for kept in (
            "acl host hdr(host) -i hpm.example.com hpm-check.example.com", f"server a {OLD}.example.com:443",
            "server hpm hpm:80", "path_beg /phpmyadmin", "http-request set-var(txn.hpm_mine) str(1)",
            f"server_name {OLD};", "backend hpm_shop",
        ):
            self.assertEqual(legacy.renamed(kept), kept)

    def test_data_restore_points_and_running_configuration_stay_together(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory) / "data"
            for folder in ("certs/crt-lists", "backups", "applied"):
                (data / folder).mkdir(parents=True)
            pem = f"/opt/{OLD}/data/certs/a/combined.pem"
            listed = data / "certs" / "crt-lists" / f"set-1-{hashlib.sha256(pem.encode()).hexdigest()[:16]}.txt"
            listed.write_text(pem)
            config = f"bind *:443 ssl crt-list /opt/{OLD}/data/certs/crt-lists/{listed.name}\nbackend hpm_blocked\n"
            state = json.dumps({
                "version": 2, "config_sha256": hashlib.sha256(config.encode()).hexdigest(),
                "tables": {"certificates": [{"combined_path": pem}]},
            })
            backup = data / "backups" / "haproxy_20260101_000000_000000.cfg"
            backup.write_text(config)
            backup.with_suffix(".state.json").write_text(state)
            (data / "applied" / "state.json").write_text(state)
            live = Path(directory) / "haproxy.cfg"
            live.write_bytes(config.encode() + b"# caf\xe9\n")
            applied = json.loads(state) | {
                "config_sha256": hashlib.sha256(live.read_bytes()).hexdigest()}
            (data / "applied" / "state.json").write_text(json.dumps(applied))
            connection = sqlite3.connect(data / legacy.DATABASE)
            connection.executescript(
                "CREATE TABLE certificates (id INTEGER PRIMARY KEY, combined_path TEXT, token_hash TEXT);"
                "CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT);"
                f"INSERT INTO certificates VALUES (1, '{pem}', 'a hpm_ok');"
                "CREATE TABLE users (username TEXT); INSERT INTO users VALUES ('hpm_user');"
                "INSERT INTO app_settings VALUES ('offsite_password', 'x hpm_ok'), ('events', '[\"haproxy_down\"]');"
            )
            connection.close()

            legacy.convert_data(data)
            legacy.convert_servers(data, [live])

            self.assertTrue(live.read_bytes().endswith(b"# caf\xe9\n"))
            for config_file, state_file in (
                (backup, backup.with_suffix(".state.json")), (live, data / "applied" / "state.json"),
            ):
                text = config_file.read_text(errors="surrogateescape")
                self.assertNotIn(OLD, text)
                self.assertIn("backend rpm_blocked", text)
                saved = json.loads(state_file.read_text())
                self.assertEqual(saved["config_sha256"], hashlib.sha256(config_file.read_bytes()).hexdigest())
                self.assertEqual(
                    saved["tables"]["certificates"][0]["combined_path"], f"/opt/{NEW}/data/certs/a/combined.pem"
                )
            (listed,) = (data / "certs" / "crt-lists").iterdir()
            self.assertIn(listed.name, live.read_text(errors="surrogateescape"))
            self.assertEqual(listed.stem.split("-")[2], hashlib.sha256(listed.read_bytes()).hexdigest()[:16])
            self.assertFalse((data / legacy.DATABASE).exists() or (data / "crt-lists.json").exists())
            connection = sqlite3.connect(data / legacy.NEW_DATABASE)
            self.assertEqual(
                connection.execute("SELECT combined_path, token_hash FROM certificates").fetchone(),
                (f"/opt/{NEW}/data/certs/a/combined.pem", "a hpm_ok"),
            )
            self.assertEqual(connection.execute("SELECT username FROM users").fetchone(), ("hpm_user",))
            self.assertEqual(
                connection.execute("SELECT value FROM app_settings ORDER BY key").fetchall(),
                [('["proxy_down"]',), ("x hpm_ok",)],
            )
            connection.close()

    def test_an_old_copy_is_converted_and_a_new_one_is_not_touched(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x.db"
            sqlite3.connect(path).executescript("CREATE TABLE a (b TEXT); INSERT INTO a VALUES ('hpm_portal');")
            files = legacy.convert_copy({f"data/{legacy.DATABASE}": path.read_bytes(), "haproxy.cfg": b"x hpm_ok\n"})
            self.assertEqual(set(files), {f"data/{legacy.NEW_DATABASE}", "haproxy.cfg"})
            self.assertEqual(files["haproxy.cfg"], b"x rpm_ok\n")
            new = {f"data/{legacy.NEW_DATABASE}": b"anything"}
            self.assertIs(legacy.convert_copy(new), new)

    def test_a_planted_link_is_replaced_and_not_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            foreign, path = Path(directory) / "foreign", Path(directory) / "haproxy.cfg"
            foreign.write_text("kept")
            path.write_text("old")
            (Path(directory) / ".haproxy.cfg.renamed").symlink_to(foreign)
            legacy._write(path, "new")
            self.assertEqual((foreign.read_text(), path.read_text(), path.is_symlink()), ("kept", "new", False))

    def test_settings_of_the_service(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "environment"
            path.write_text(f"PORT=1\nHPM_TLS=true\nHPM_TLS_CERT=/opt/{OLD}/data/a.pem\n")
            unit = Path(directory) / "own.conf"
            unit.write_text(f'[Service]\nUser={OLD}\nEnvironment="A=1" HPM_HOST=::1\nEnvironmentFile=/etc/default/{OLD}\n')
            legacy.convert_settings([unit])
            self.assertEqual(
                unit.read_text(),
                f'[Service]\nUser={NEW}\nEnvironment="A=1" RPM_HOST=::1\nEnvironmentFile=/etc/default/{NEW}\n',
            )
            legacy.convert_settings([path])
            self.assertEqual(path.read_text(), f"PORT=1\nRPM_TLS=true\nRPM_TLS_CERT=/opt/{NEW}/data/a.pem\n")


if __name__ == "__main__":
    unittest.main()
