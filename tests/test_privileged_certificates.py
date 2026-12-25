import importlib.util
import json
from importlib.machinery import SourceFileLoader
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch


HELPER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "reverse-proxy-manager-privileged"
SPEC = importlib.util.spec_from_loader(
    "reverse_proxy_manager_privileged",
    SourceFileLoader("reverse_proxy_manager_privileged", str(HELPER_PATH)),
)
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)
if os.geteuid() != 0:
    # Only root may give files away; everything else can be tested without.
    helper.os = SimpleNamespace(**{**vars(os), "chown": lambda *_values, **_options: None})


class PrivilegedCertificateTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        lineages = Path(folder.name) / "lineages"
        lineages.mkdir()
        for name, value in {
            "LINEAGES": lineages, "RELOAD_MARK": lineages / ".reload", "CERT_DIR": Path(folder.name) / "certs",
            "ACME_WEBROOT": Path(folder.name) / "acme", "LE_RENEWAL_DIR": Path(folder.name) / "renewal",
            "app_ids": lambda: (os.getuid(), os.getgid()),
        }.items():
            patcher = patch.object(helper, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _success(self):
        result = MagicMock()
        result.returncode = 0
        result.stdout = ""
        result.stderr = ""
        return result

    def test_config_backup_gets_a_fresh_timestamp(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config = root / "haproxy.cfg"
            backup_dir = root / "backups"
            config.write_text("global\n", encoding="utf-8")
            os.utime(config, (100, 100))
            with (
                patch.object(helper, "HAPROXY_CONFIG", config),
                patch.object(helper, "BACKUP_DIR", backup_dir),
                patch.object(helper, "app_ids", return_value=(os.getuid(), os.getgid())),
                patch.object(helper, "check_policy"),
            ):
                backup = helper.make_backup()
            self.assertEqual(backup.read_text(encoding="utf-8"), "global\n")
            self.assertGreater(backup.stat().st_mtime, config.stat().st_mtime)

    def test_http01_command_is_preserved(self):
        payload = {
            "domain": "example.com",
            "domains": ["example.com", "www.example.com"],
            "email": "admin@example.com",
            "challenge_type": "http-01",
            "storage_key": "a" * 32,
        }
        with (
            patch.object(helper, "read_json", return_value=payload),
            patch.object(helper, "install_deploy_hook"),
            patch.object(helper, "run", return_value=self._success()) as run,
            patch.object(helper, "copy_letsencrypt_certificate", return_value={}),
            patch("builtins.print"),
        ):
            helper.issue_certificate()
        self.assertEqual(run.call_args.args[0], [
            helper.CERTBOT, "certonly", "--webroot", "-w", str(helper.ACME_WEBROOT),
            "--non-interactive", "--agree-tos", "--email", "admin@example.com",
            "--cert-name", "example.com-aaaaaaaa",
            "-d", "example.com", "-d", "www.example.com",
        ])

    def test_dns01_command_supports_wildcard(self):
        payload = {
            "domain": "example.com",
            "domains": ["example.com", "*.example.com"],
            "email": "admin@example.com",
            "challenge_type": "dns-01",
            "credential_ref": "a" * 32,
            "propagation_seconds": 30,
            "storage_key": "a" * 32,
        }
        with (
            patch.object(helper, "read_json", return_value=payload),
            patch.object(helper, "install_deploy_hook"),
            patch.object(helper, "credential_path", return_value=MagicMock(is_file=lambda: True)),
            patch.object(helper, "run", return_value=self._success()) as run,
            patch.object(helper, "copy_letsencrypt_certificate", return_value={}),
            patch("builtins.print"),
        ):
            helper.issue_certificate()
        command = run.call_args.args[0]
        self.assertIn("--dns-cloudflare", command)
        self.assertIn("*.example.com", command)
        self.assertNotIn("--webroot", command)

    def test_mixed_renewal_does_not_force_authenticator(self):
        with (
            patch.object(helper, "install_deploy_hook"),
            patch.object(helper, "run", return_value=self._success()) as run,
            patch("builtins.print"),
        ):
            helper.renew_certificates()
        self.assertEqual(
            run.call_args.args[0],
            [helper.CERTBOT, "renew", "--non-interactive", "--no-random-sleep-on-renew"],
        )

    def test_sync_uses_lineage_name_once_even_for_wildcard_sans(self):
        lineage = helper.LE_LIVE_DIR / "example.com"
        helper.register_lineage("example.com", "")
        with (
            patch.dict(os.environ, {
                "RENEWED_LINEAGE": str(lineage),
                "RENEWED_DOMAINS": "example.com *.example.com",
            }, clear=False),
            patch.object(Path, "is_dir", return_value=True),
            patch.object(helper, "copy_letsencrypt_certificate") as copy,
            patch.object(helper, "run", return_value=self._success()),
        ):
            helper.sync_renewed()
        copy.assert_called_once_with("example.com")

    def test_credential_reference_cannot_escape_secret_directory(self):
        with self.assertRaises(helper.HelperError):
            helper.credential_path("../../root")

    def test_storage_key_is_validated(self):
        for value in ("../outside", "A" * 32, "a" * 31, "", None):
            with self.assertRaises(helper.HelperError):
                helper.validate_storage_key(value)

    def _issue(self, root, key):
        """Issue with a fake Certbot that writes a certificate for its lineage."""
        def fake_run(command, **_kwargs):
            if command[0] == helper.CERTBOT:
                name = command[command.index("--cert-name") + 1]
                self._write_lineage(root, name, "first")
            result = self._success()
            result.stdout = "notAfter=Feb 26 01:04:06 2027 GMT\n"
            return result

        payload = {"domain": "example.com", "domains": ["example.com"], "storage_key": key}
        with (
            patch.object(helper, "read_json", return_value=payload),
            patch.object(helper, "install_deploy_hook"),
            patch.object(helper, "ACME_WEBROOT", root / "acme"),
            patch.object(helper, "run", side_effect=fake_run),
            patch("builtins.print") as output,
        ):
            helper.issue_certificate()
        return json.loads(output.call_args.args[0])

    def _write_lineage(self, root, name, content):
        lineage = root / "live" / name
        lineage.mkdir(parents=True, exist_ok=True)
        (lineage / "fullchain.pem").write_text(f"CERT {content}\n", encoding="utf-8")
        (lineage / "privkey.pem").write_text(f"KEY {content}\n", encoding="utf-8")

    def test_reissued_domain_keeps_renewing_every_record(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "certs").mkdir()
            with (
                patch.object(helper, "CERT_DIR", root / "certs"),
                patch.object(helper, "LE_LIVE_DIR", root / "live"),
                patch.object(helper, "app_ids", return_value=(os.getuid(), os.getgid())),
            ):
                records = [self._issue(root, key * 32) for key in "ab"]
                self.assertNotEqual(records[0]["lineage_name"], records[1]["lineage_name"])
                self.assertNotEqual(records[0]["cert_path"], records[1]["cert_path"])
                for record in records:
                    self._write_lineage(root, record["lineage_name"], "renewed")
                    with (
                        patch.dict(os.environ, {
                            "RENEWED_LINEAGE": str(root / "live" / record["lineage_name"]),
                        }),
                        patch.object(helper, "run", return_value=MagicMock(
                            returncode=0, stdout="notAfter=Feb 26 01:04:06 2027 GMT\n", stderr="",
                        )),
                    ):
                        helper.sync_renewed()
                for record in records:
                    self.assertEqual(
                        Path(record["combined_path"]).read_text(encoding="utf-8"),
                        "CERT renewed\nKEY renewed\n",
                    )

    def test_deleting_a_missing_lineage_succeeds(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with (
                patch.object(helper, "CERT_DIR", Path(temp_dir)),
                patch.object(helper, "LE_RENEWAL_DIR", Path(temp_dir)),
                patch.object(helper, "app_ids", return_value=(os.getuid(), os.getgid())),
                patch.object(helper, "read_json", return_value={"lineage_name": "example.com"}),
                patch.object(helper, "run") as run,
                patch("builtins.print"),
            ):
                helper.delete_lineage()
            run.assert_not_called()


class ConfigPolicyTests(unittest.TestCase):
    def assert_refused(self, text):
        with self.subTest(text=text), self.assertRaises(helper.HelperError):
            helper.check_policy(text)

    def setUp(self):
        patcher = patch.object(helper, "app_ids", return_value=(64001, 64001))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_refuses_privilege_escalation_in_global(self):
        for line in (
            "lua-load /x", '"lua-load" /x', r"l\x75a-load /x", "no lua-load /x",
            "lua-load-per-thread /x", "lua-prepend-path /x", "insecure-fork-wanted",
            "user root", "uid 0", "chroot /", "pidfile /etc/x", "ssl-engine x",
            "setenv A b", "stats socket ipv4@0.0.0.0:9 level admin",
            "module-load x", "\x0blua-load /x",
        ):
            self.assert_refused(f"global\n    {line}\n")

    def test_refuses_dangerous_sections_and_proxy_directives(self):
        for text in (
            "program x\n command id", "ring r\n backing-file /x", ".if 1\n.endif",
            "frontend f\n bind /run/x", "frontend f\n bind 127.0.0.1:1,unix@/run/x",
            "backend b\n external-check command /x", "backend b\n option external-check",
            'frontend f\n bind "$ADDRESS"',
            f"frontend f\n http-request return file {helper.DATA_DIR}/x",
            f"frontend f\n http-request set-header a %[src,map({helper.DATA_DIR}/x)]",
        ):
            self.assert_refused(text)

    def test_accepts_ordinary_configuration(self):
        helper.check_policy("""global
    stats socket /run/haproxy/admin.sock mode 660 level admin
    stats timeout 30s
    user haproxy
    group haproxy
    chroot /var/lib/haproxy
    tune.ssl.default-dh-param 2048
frontend f  # comment
    bind [::]:80
    acl a path_reg "^/foo$"
    http-request return status 200 file /etc/haproxy/page.html if a
    http-request set-header X "%[src] \\"q\\""
""")

    def test_apply_checks_policy_before_touching_anything(self):
        with (
            patch.object(helper, "bounded_stdin", return_value="global\n lua-load /x\n"),
            patch.object(helper, "secure_temp_config") as candidate,
            self.assertRaises(helper.HelperError),
        ):
            helper.apply_config(True)
        candidate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
