"""The root helper when something goes wrong, and what it refuses."""

import contextlib
import io
import json
import os
import signal
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tests.test_privileged_certificates import helper

VALID = "global\n    user haproxy\n    group haproxy\n    chroot /var/lib/haproxy\n"
NGINX, CADDY, APACHE = "reverse-proxy-nginx.service", "reverse-proxy-caddy.service", "apache2.service"
HAPROXY = "haproxy.service"


class _System(unittest.TestCase):
    """A machine whose services exist only here."""

    installed = {HAPROXY, NGINX, APACHE}

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.config = self.root / "haproxy.cfg"
        self.active, self.enabled, self.log = set(), set(), []
        self.slow: set[tuple[str, str]] = set()  # commands that take too long
        engines = {
            name: {**engine, **{key: self.root / name / f"{key}.conf" for key in ("config", "active") if key in engine}}
            for name, engine in helper.ENGINES.items()
        }
        self.replace(
            HAPROXY_CONFIG=self.config, ENGINE_DIR=self.root, ENGINES=engines, BACKUP_DIR=self.root / "backups",
            SWITCH_MARK=self.root / "switching.json", TAKEN_OVER=self.root / "taken-over.json",
            MASK_MARK=self.root / "masked", COMPANION=self.root / "udp.conf", COMPANION_ACTIVE=self.root / "udp-active.conf",
            LOCK_PATH=self.root / "lock", app_ids=lambda: (os.getuid(), os.getgid()), file_access=lambda _name: (0o640, os.getgid()),
            start_problem=lambda _unit: "", validate_config=Mock(), port_holders=lambda *_: self.holders,
            live_engine=lambda: "nginx" if NGINX in self.enabled else "haproxy",
            test_engine=lambda _name, text: text, needed_sockets=lambda *_: set(),
        )
        self.holders = {}
        patcher = patch.object(helper.subprocess, "run", self.run_command)
        patcher.start()
        self.addCleanup(patcher.stop)

    def replace(self, **values):
        for name, value in values.items():
            patcher = patch.object(helper, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_command(self, command, timeout=None, **_options):
        words = [word for word in command if not word.startswith("-")]
        if words[0] == helper.SYSTEMD_RUN:
            words = words[1:]
        if words[0] != helper.SYSTEMCTL:
            return Mock(returncode=0, stdout="", stderr="")
        action, units = words[1], [unit if "." in unit else f"{unit}.service" for unit in words[2:]]
        code = 0
        if action in {"is-active", "is-enabled"}:
            return Mock(returncode=0 if units[0] in (self.active if action == "is-active" else self.enabled) else 3)
        self.log.append((action, *units))
        if any((action, unit) in self.slow for unit in units):
            raise subprocess.TimeoutExpired(command, timeout)
        for unit in units:
            if unit not in self.installed:
                code = 1
            elif action in {"start", "restart"}:
                self.active.add(unit)
            elif action == "stop":
                self.active.discard(unit)
            elif action in {"enable", "disable"}:
                (self.enabled.add if action == "enable" else self.enabled.discard)(unit)
        return Mock(returncode=code, stdout="", stderr="refused" if code else "")

    def call(self, function, *arguments, request=None, text=""):
        output = io.StringIO()
        with (
            patch.object(helper, "bounded_stdin", return_value=json.dumps(request) if request is not None else text),
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()),
        ):
            function(*arguments)
        return output.getvalue()

    def switch(self, **request):
        return self.call(helper.engine_apply, request={"engine": "nginx", "config": "new", **request})


class SlowServerTests(_System):
    def test_a_slow_reload_is_undone(self):
        self.config.write_text("old")
        self.active, self.enabled = {HAPROXY}, {HAPROXY}
        self.slow = {("reload", HAPROXY)}
        with self.assertRaisesRegex(helper.HelperError, "did not finish within 20 seconds"):
            self.call(helper.apply_config, True, text=VALID)
        self.assertEqual(self.config.read_text(), "old")
        self.assertEqual(self.log, [("reload", HAPROXY)] * 2)

    def test_a_server_that_was_stopped_is_not_left_starting(self):
        self.config.write_text("old")
        self.slow = {("start", HAPROXY)}
        with self.assertRaises(helper.HelperError):
            self.call(helper.apply_config, True, text=VALID)
        self.assertEqual(self.log[-1], ("stop", HAPROXY))

    def test_a_success_is_not_reported_as_refused(self):
        self.active, self.slow = {HAPROXY}, {("enable", HAPROXY)}
        self.assertIn("Warning", self.call(helper.apply_config, True, text=VALID))
        self.assertEqual(self.config.read_text(), VALID)

    def test_a_config_in_another_encoding_can_be_replaced_and_returns(self):
        old = b"# caf\xe9\nglobal\n"
        self.config.write_bytes(old)
        self.active, self.enabled, self.slow = {HAPROXY}, {HAPROXY}, {("reload", HAPROXY)}
        with self.assertRaises(helper.HelperError):
            self.call(helper.apply_config, True, text=VALID)
        self.assertEqual(self.config.read_bytes(), old)
        self.slow = set()
        text = VALID + "# caf\udce9\n"
        self.call(helper.apply_config, True, text=text)
        self.assertEqual(self.config.read_bytes(), VALID.encode() + b"# caf\xe9\n")

    def test_a_slow_start_brings_the_old_server_back(self):
        for slow in (("restart", NGINX), ("enable", NGINX)):
            with self.subTest(slow=slow):
                self.log, self.active, self.enabled, self.slow = [], {HAPROXY}, {HAPROXY}, {slow}
                with self.assertRaisesRegex(helper.HelperError, "the previous server is back"):
                    self.switch()
                self.assertEqual((self.active, self.enabled), ({HAPROXY}, {HAPROXY}))
                self.assertFalse(helper.SWITCH_MARK.exists())
                self.assertFalse(helper.ENGINES["nginx"]["config"].exists())

    def test_the_old_server_that_stays_down_is_named(self):
        self.active, self.enabled, self.slow = {HAPROXY}, {HAPROXY}, {("restart", NGINX), ("start", HAPROXY)}
        with self.assertRaisesRegex(helper.HelperError, "haproxy.service could not be started again"):
            self.switch()
        self.assertTrue(helper.SWITCH_MARK.exists())

    def test_the_first_server_on_a_machine_without_haproxy(self):
        self.installed = {NGINX}
        self.assertIn("is serving now", self.switch())
        self.assertFalse(helper.SWITCH_MARK.exists())

    def test_the_end_of_the_manager_does_not_cut_a_change_in_half(self):
        with helper.exclusive_lock():
            os.kill(os.getpid(), signal.SIGTERM)
            self.assertNotIn(signal.getsignal(signal.SIGTERM), (signal.SIG_IGN, signal.SIG_DFL))
        self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)


class TakenPortTests(_System):
    def setUp(self):
        super().setUp()
        self.config.write_text("old")
        self.active, self.enabled = {APACHE}, {APACHE}
        self.holders = {("tcp", 80): ("apache2", APACHE)}

    def take(self):
        self.switch(engine="haproxy", config=VALID, take_over=True)
        self.holders = {}
        return json.loads(helper.TAKEN_OVER.read_text())["backup"]

    def test_an_undo_starts_the_other_server_again(self):
        backup = self.take()
        self.assertEqual((self.active, self.enabled), ({HAPROXY}, {HAPROXY}))
        self.assertTrue((helper.BACKUP_DIR / backup).is_file())
        # Another change that is undone later has nothing to do with it.
        self.assertEqual(json.loads(self.call(helper.give_ports_back, request={"backup": "haproxy_x.cfg"})), {"returned": []})
        self.assertEqual(self.active, {HAPROXY})
        self.assertEqual(json.loads(self.call(helper.give_ports_back, request={"backup": backup})), {"returned": [APACHE]})
        self.assertEqual((self.active, self.enabled), ({APACHE}, {APACHE}))
        self.assertEqual(json.loads(self.call(helper.give_ports_back, request={"backup": backup})), {"returned": []})

    def test_our_own_server_goes_on_when_it_ran_beside_the_other(self):
        self.active, self.enabled = {APACHE, HAPROXY}, {APACHE, HAPROXY}
        self.call(helper.give_ports_back, request={"backup": self.take()})
        self.assertEqual((self.active, self.enabled), ({APACHE, HAPROXY}, {APACHE, HAPROXY}))

    def test_a_file_that_was_not_in_use_only_returns_to_its_place(self):
        """The one of the package listens nowhere: HAProxy would refuse to start with it."""
        backup = self.take()
        idle = {"backup": backup, "idle": True}
        self.slow = {("start", APACHE)}
        with self.assertRaises(helper.HelperError):
            self.call(helper.give_ports_back, request=idle)
        self.assertEqual((self.config.read_text(), self.active), (VALID, {HAPROXY}))
        self.slow = set()
        self.assertEqual(json.loads(self.call(helper.give_ports_back, request=idle)), {"returned": [APACHE]})
        self.assertEqual((self.config.read_text(), self.active, self.enabled), ("old", {APACHE}, {APACHE}))

    def test_a_server_that_worked_needs_more_than_that(self):
        self.active, self.enabled = {APACHE, HAPROXY}, {APACHE, HAPROXY}
        idle = {"backup": self.take(), "idle": True}
        self.assertEqual(json.loads(self.call(helper.give_ports_back, request=idle)), {"returned": []})
        self.assertEqual((self.config.read_text(), self.active), (VALID, {HAPROXY}))

    def test_a_failure_gives_the_ports_back_at_once(self):
        self.slow = {("restart", HAPROXY)}
        with self.assertRaises(helper.HelperError):
            self.take()
        self.assertEqual((self.active, self.enabled), ({APACHE}, {APACHE}))
        self.assertFalse(helper.TAKEN_OVER.exists())


class PortTests(unittest.TestCase):
    CONFIG = VALID + "frontend web\n    bind *:9200\n"

    def holders(self, sockets, *lines, own=frozenset()):
        """Lines of `ss`: protocol, address, unit."""
        units = {str(number): unit for number, (_protocol, _address, unit) in enumerate(lines, 1)}

        def run(command, **_options):
            wanted = "tcp" if "t" in command[1] else "udp"
            return Mock(returncode=0, stderr="", stdout="".join(
                f'LISTEN 0 0 {address} *:* users:(("program",pid={number},fd=3))\n'
                for number, (protocol, address, _unit) in enumerate(lines, 1) if protocol == wanted
            ))

        def read(path, **_options):
            return f"0::/system.slice/{units[path.parent.name]}\n"

        with patch.object(helper, "run", run), patch.object(Path, "read_text", read):
            return helper.port_holders(sockets, own)

    def test_a_reload_does_not_hide_a_port_that_is_taken(self):
        with patch.object(helper, "live_engine", return_value="haproxy"), \
                patch.object(helper, "port_holders", side_effect=lambda sockets, _own: {("tcp", 9200): ("x", "x.service")} if sockets else {}):
            with self.assertRaisesRegex(helper.HelperError, "Port 9200 is used by x.service"):
                helper.refuse_foreign_ports(self.CONFIG, True)
            helper.refuse_foreign_ports(self.CONFIG, False)

    def test_our_own_service_does_not_hide_another_one(self):
        ours, foreign = ("udp", "10.0.0.1:53", helper.COMPANION_UNIT), ("udp", "127.0.0.53%lo:53", "resolved.service")
        for lines in ((ours, foreign), (foreign, ours)):
            self.assertEqual(
                self.holders({("udp", "", 53)}, *lines, own={helper.COMPANION_UNIT}), {("udp", 53): ("program", "resolved.service")},
            )

    def test_what_works_side_by_side_is_left_alone(self):
        lines = ("tcp", "0.0.0.0:80", HAPROXY), ("tcp", "[::]:80", "x.service")
        self.assertEqual(self.holders({("tcp", "", 80)}, *lines, own={HAPROXY}), {})
        self.assertTrue(self.holders({("tcp", "", 80)}, lines[1], own={HAPROXY}))


class PolicyTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(helper, "app_ids", return_value=(64001, 64001))
        patcher.start()
        self.addCleanup(patcher.stop)

    def refused(self, text, check=None):
        with self.subTest(text=text), self.assertRaises(helper.HelperError):
            (check or helper.check_policy)(text)

    def test_the_file_of_the_owner_may_return(self):
        """Whatever was here before the manager comes back with an undo, and nothing else like it."""
        with tempfile.TemporaryDirectory() as folder:
            config, own = Path(folder) / "haproxy.cfg", VALID.replace("    chroot /var/lib/haproxy\n", "")

            def keep(content):
                (Path(folder) / "new").write_bytes(content)
                return Path(folder) / "new"

            with patch.multiple(
                helper, HAPROXY_CONFIG=config, BACKUP_DIR=Path(folder) / "backups", secure_temp_config=keep,
                live_engine=lambda: "haproxy", app_ids=lambda: (os.getuid(), os.getgid()),
            ):
                config.write_text(VALID)
                helper.make_backup()
                self.assertFalse(helper.file_of_the_owner().exists())
                self.refused(own)
                config.write_text(own)
                helper.make_backup()
                helper.check_policy(own)
                self.refused(own + "# changed\n")

    def test_haproxy_may_not_stay_root(self):
        helper.check_policy(VALID)
        for line in VALID.splitlines()[1:]:
            self.refused(VALID.replace(f"{line}\n", ""))
            self.refused(VALID.replace(line, f"    no {line.strip()}"))
        self.refused("defaults\n    mode tcp\n")
        self.refused(VALID.replace("global", "defaults"))

    def test_every_way_to_name_a_file(self):
        own = f"{helper.DATA_DIR}/x"
        for line in (
            "acl a src -f {}", "acl a src -f opt@{}", "acl a src -f file@{}", "acl a src -f opt@file@{}",
            "http-request set-header a %[src,map({})]", "http-request set-header a %[src,map(opt@{})]",
            "http-request set-header a \"%[src,map_ip('{}')]\"", "http-request set-header a \"%[src,map(file@'{}',x)]\"",
            "http-request return status 200 errorfile {}", "errorfile 503 {}", "http-request deny deny_status 403 errorfile {}",
            "http-request set-header a \"%[src,map(\\\\{})]\"",
        ):
            self.refused(f"{VALID}frontend f\n    {line.format(own)}\n")
            if "\\" not in line:
                helper.check_policy(f"{VALID}frontend f\n    {line.format('/etc/haproxy/x.map')}\n")
        # Words that only look like it.
        helper.check_policy(f"{VALID}frontend f\n    acl file path_beg /map\n    use_backend file if file\n    use_backend config if TRUE\n")

    def test_nginx_words_are_split_like_nginx_does(self):
        for text in (
            """events {}
            http {
             geo $a { default x${{allow; }
             root /var/spool/cron/crontabs; dav_methods PUT;
             geo $b { default x${{allow; }
             }
             user root;
             stream { geo $c { default x${{}}}allow; } }""",
            "http { map $a $b { default x; server { root /; } } }", "http { geo $a { default 1 2; } }",
        ):
            self.refused(text, helper.check_nginx_policy)
        helper.check_nginx_policy('http { map $a $b { default "${x}{"; } types { text/html html htm; } server { return 200 a${host}b; } }')


class PackageTests(_System):
    def setUp(self):
        super().setUp()
        self.versions = {}
        self.apt_calls = []
        self.replace(
            SOURCES=self.root, release=lambda: {"ID": "ubuntu", "VERSION_CODENAME": "noble"},
            package_source=lambda name, _branch: f"deb https://{name}.org\n", installed_version=lambda name: self.versions.get(name, ""),
            NGINX_STREAM=self.root / "module.so", apt=self.apt, check_companion=lambda _text: None,
        )
        self.after = lambda _arguments: None

    def apt(self, *arguments, timeout=0):
        self.apt_calls.append(arguments)
        return self.after(arguments) or Mock(returncode=0, stdout="", stderr="")

    def test_a_download_that_takes_too_long_changes_nothing(self):
        source = self.root / "reverse-proxy-manager-nginx.list"
        source.write_text("before")
        self.after = lambda arguments: Mock(returncode=124, stdout="", stderr="too long") if "--download-only" in arguments else None
        with self.assertRaisesRegex(helper.HelperError, "too long"):
            self.call(helper.install_packages, "nginx", "project", "")
        self.assertEqual(source.read_text(), "before")
        self.assertEqual(len(self.apt_calls), 2)

    def test_nginx_goes_back_together_with_its_module(self):
        module, active = self.root / "module.so", helper.ENGINES["nginx"]["active"]
        active.parent.mkdir()
        old_text = f"load_module {module};\nstream {{}}\n"
        active.write_text(old_text)
        helper.ENGINES["nginx"]["config"].write_text("stream {}\n")
        module.touch()
        self.active, self.enabled = {NGINX}, {NGINX}
        self.versions = {"nginx": "1.24.0-2", "libnginx-mod-stream": "1.24.0-2"}

        def after(arguments):
            if "--download-only" in arguments or arguments[0] != "install":
                return
            if "nginx=1.24.0-2" in arguments:
                self.slow = set()
                self.versions["nginx"] = "1.24.0-2"
            else:
                module.unlink()
                self.slow = {("restart", NGINX)}
                self.versions = {"nginx": "1.30.9-1"}

        self.after = after
        with self.assertRaisesRegex(helper.HelperError, "version 1.24.0-2 is back: "):
            self.call(helper.install_packages, "nginx", "project", "")
        self.assertIn("libnginx-mod-stream=1.24.0-2", self.apt_calls[-1])
        self.assertEqual(active.read_text(), old_text)

    def test_the_module_is_forgotten_also_while_nginx_is_stopped(self):
        helper.COMPANION_ACTIVE.write_text("load_module /old.so;\nstream {}\n")
        self.versions = {"nginx": "1.24.0-2"}
        self.after = lambda arguments: self.versions.update(nginx="1.30.9-1") if arguments[0] == "install" else None
        self.call(helper.install_packages, "nginx", "project", "")
        self.assertEqual(helper.COMPANION_ACTIVE.read_text(), "stream {}\n")

    def test_an_installation_that_was_cut_off_does_not_mask_for_good(self):
        def killed(_arguments):
            raise SystemExit

        self.after = killed
        with patch.object(helper, "unmask_leftover"), contextlib.suppress(SystemExit):
            self.call(helper.install_packages, "haproxy", "distribution", "")
        self.assertEqual(self.log, [("mask", HAPROXY)])
        self.call(helper.recover)
        self.assertIn(("unmask", HAPROXY), self.log)
        self.assertFalse(helper.MASK_MARK.exists())


class LineageTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in ("certs/.lineage-keys", "live", "renewal", "lineages"):
            (self.root / name).mkdir(parents=True)
        self.commands = []
        values = {
            "CERT_DIR": self.root / "certs", "LE_LIVE_DIR": self.root / "live", "LE_RENEWAL_DIR": self.root / "renewal",
            "LINEAGES": self.root / "lineages", "RELOAD_MARK": self.root / "lineages" / ".reload",
            "DATABASE": self.root / "manager.db", "ACME_WEBROOT": self.root / "acme",
            "app_ids": lambda: (os.getuid(), os.getgid()), "install_deploy_hook": Mock(), "run": self.run_command,
            "live_engine": lambda: "haproxy",
        }
        for name, value in values.items():
            patcher = patch.object(helper, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.reload = 0

    def run_command(self, command, **_options):
        if command[0] == "/usr/bin/python3":
            return subprocess.run(command, capture_output=True, text=True)
        self.commands.append(command)
        code = self.reload if command[1:2] == ["reload"] else 0
        return Mock(returncode=code, stdout="notAfter=Feb 26 01:04:06 2027 GMT\n", stderr="")

    def lineage(self, name, content="first", renewal="authenticator = standalone\n"):
        folder = self.root / "live" / name
        folder.mkdir(exist_ok=True)
        (folder / "fullchain.pem").write_text(f"CERT {content}\n")
        (folder / "privkey.pem").write_text(f"KEY {content}\n")
        (self.root / "renewal" / f"{name}.conf").write_text(renewal)

    def call(self, function, **request):
        output = io.StringIO()
        with patch.object(helper, "read_json", return_value=request), contextlib.redirect_stdout(output):
            function()
        return output.getvalue()

    def renewed(self, name):
        with patch.dict(os.environ, {"RENEWED_LINEAGE": str(self.root / "live" / name)}):
            helper.sync_renewed()

    def copy(self, folder):
        return (self.root / "certs" / folder / "combined.pem").read_text()

    def test_certificates_of_others_stay_with_them(self):
        self.lineage("mail.example.org")
        self.renewed("mail.example.org")
        self.assertIn("stays with Certbot", self.call(helper.delete_lineage, lineage_name="mail.example.org"))
        self.assertFalse((self.root / "certs" / "mail.example.org").exists())
        with self.assertRaises(helper.HelperError):
            self.call(helper.issue_certificate, domain="mail.example.org", domains=["mail.example.org"])
        name = "mail.example.org-aaaaaaaa"
        self.lineage(name)
        with self.assertRaisesRegex(helper.HelperError, "already has a certificate"):
            self.call(helper.issue_certificate, domain="mail.example.org", domains=["mail.example.org"], storage_key="a" * 32)
        self.assertEqual(self.commands, [])
        self.assertFalse((helper.LINEAGES / name).exists())

    def test_a_failed_request_leaves_no_entry(self):
        with patch.object(helper, "copy_letsencrypt_certificate", side_effect=helper.HelperError("x")), \
                self.assertRaises(helper.HelperError):
            self.call(helper.issue_certificate, domain="example.com", domains=["example.com"], storage_key="a" * 32)
        self.assertEqual(list(helper.LINEAGES.iterdir()), [])

    def test_a_renewal_that_could_not_be_used_is_made_up_for(self):
        helper.register_lineage("example.com", "b" * 32)
        self.lineage("example.com")
        self.reload = 1
        with self.assertRaises(helper.HelperError):
            self.renewed("example.com")
        self.lineage("example.com", "second")
        self.reload, self.commands = 0, []
        self.assertIn("Brought up to date: example.com", self.call(helper.renew_certificates))
        self.assertEqual(self.copy("b" * 32), "CERT second\nKEY second\n")
        self.assertIn([helper.SYSTEMCTL, "reload", HAPROXY], self.commands)
        self.assertFalse(helper.RELOAD_MARK.exists())
        self.commands = []
        self.call(helper.renew_certificates)
        self.assertEqual([command[0] for command in self.commands], [helper.CERTBOT])

    def database(self, *rows):
        with contextlib.closing(sqlite3.connect(helper.DATABASE)) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("CREATE TABLE certificates (domain, cert_type, lineage_name, combined_path)")
            connection.executemany("INSERT INTO certificates VALUES (?, 'letsencrypt', ?, ?)", rows)
            connection.commit()

    def test_existing_certificates_are_entered_once(self):
        webroot = f"webroot_path = {self.root}/acme,\n[[webroot_map]]\n"
        token = f"dns_cloudflare_credentials = {helper.CF_CREDENTIAL_DIR}/{'c' * 32}.ini\n"
        self.database(
            ("old.example.com", "old.example.com", str(self.root / "certs" / "old.example.com" / "combined.pem")),
            ("dns.example.com", None, str(self.root / "certs" / ("d" * 32) / "combined.pem")),
            ("mail.example.org", "mail.example.org", ""), ("../x", "../x", ""), ("gone.example.com", "gone.example.com", ""),
        )
        self.lineage("old.example.com", renewal=webroot)
        self.lineage("dns.example.com", renewal=token)
        self.lineage("mail.example.org")
        self.lineage("other.example.org", renewal=webroot)  # nobody claims it
        name = "new.example.com-eeeeeeee"
        self.lineage(name)
        (self.root / "certs" / ".lineage-keys" / f"{name}.key").write_text("e" * 32)
        output = self.call(helper.enrol_lineages)
        self.assertIn("3 entered", output)
        self.assertIn("Certificate mail.example.org: not made by the manager", output)
        self.assertEqual({path.name: path.read_text().strip() for path in helper.LINEAGES.iterdir()}, {
            "old.example.com": "", "dns.example.com": "d" * 32, name: "e" * 32,
        })
        self.assertEqual(self.copy("old.example.com"), "CERT first\nKEY first\n")
        for lineage, folder in (("old.example.com", "old.example.com"), ("dns.example.com", "d" * 32), (name, "e" * 32)):
            self.lineage(lineage, "renewed")
            self.renewed(lineage)
            self.assertEqual(self.copy(folder), "CERT renewed\nKEY renewed\n")
        self.assertIn("0 entered", self.call(helper.enrol_lineages))

    def test_a_new_installation_has_nothing_to_enter(self):
        self.assertIn("0 entered", self.call(helper.enrol_lineages))

    def test_the_account_of_the_manager_enters_nothing(self):
        with patch.dict(os.environ, {"SUDO_UID": str(os.getuid())}), self.assertRaisesRegex(helper.HelperError, "Only the owner"):
            self.call(helper.enrol_lineages)


if __name__ == "__main__":
    unittest.main()
