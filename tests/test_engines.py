import gzip
import json
import re
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

from app import changes, engines, models, protection, restore, runtime
from app.engines import extras, health, logs, packages, stats
from app.privileged import PrivilegedOperationError
from tests.test_privileged_certificates import helper
from tests.test_services import ServiceFixture

TABLES = {
    "backends": [{
        "id": 1, "name": "shop", "enabled": 1, "mode": "http", "health_check": 1, "health_check_uri": "/up",
        "health_check_interval": "5s", "ssl_to_backend": 0,
    }],
    "servers": [
        {"id": 1, "backend_id": 1, "name": "one", "address": "10.0.0.5", "port": 80, "enabled": 1, "check": 1, "ssl": 0},
        {"id": 2, "backend_id": 1, "name": "two", "address": "10.0.0.6", "port": 80, "enabled": 1, "check": 1, "ssl": 0},
    ],
    "frontends": [{"id": 1, "name": "web", "enabled": 1, "bind_port": 80, "mode": "http", "default_backend_id": None}],
    "routing_rules": [], "passthrough_routes": [],
}


class GeneratedConfigTests(ServiceFixture):
    def setUp(self):
        super().setUp()
        self.rule(self.shop, "shop.example.com")

    def choose(self, name):
        self.db.add(models.GlobalConfig(key="engine", value=name))
        self.db.commit()

    def test_the_chosen_server_decides_what_is_written(self):
        self.assertIn("backend shop", engines.generate(self.db))
        self.choose("nginx")
        self.assertIn("upstream", engines.generate(self.db))
        self.assertIn("apps", json.loads(engines.generate(self.db, "caddy")))
        self.assertIn("backend shop", engines.generate(self.db, "haproxy"))

    def test_generated_text_passes_the_policy_of_the_helper(self):
        nginx, caddy = engines.generate(self.db, "nginx"), engines.generate(self.db, "caddy")
        helper.check_nginx_policy(nginx)
        helper.check_caddy_policy(caddy)
        self.assertEqual(helper.needed_sockets("nginx", nginx), {("tcp", "", 80)})
        self.assertEqual(helper.needed_sockets("caddy", caddy), {("tcp", "", 80)})
        self.assertIn(("tcp", "", 80), helper.needed_sockets("haproxy", engines.generate(self.db, "haproxy")))

    def test_a_visitor_cannot_claim_a_name_or_an_address(self):
        self.assertEqual(protection.lookalikes("X-Real-IP"), ["X-Real_IP", "X_Real-IP", "X_Real_IP"])
        line = protection._del_lookalikes("Remote-User").strip()
        self.assertEqual(line, "http-request del-header ^(remote_user)$ -m reg")
        # The same line in an imported configuration keeps its meaning on the other servers.
        result = extras.translate(line, tls=False)
        self.assertEqual([(item.side, item.action, item.name) for item in result.headers], [("request", "del", "remote_user")])

    def test_an_empty_manager_is_valid_too(self):
        self.db.query(models.RoutingRule).delete()
        self.db.query(models.Frontend).delete()
        self.db.commit()
        text = engines.generate(self.db, "nginx")
        helper.check_nginx_policy(text)
        self.assertNotIn("rpm_fe", text)
        helper.check_caddy_policy(engines.generate(self.db, "caddy"))

    def test_blocked_clients_and_failed_servers_reach_the_active_text(self):
        for name in ("nginx", "caddy"):
            text = engines.generate(self.db, name)
            active = engines.activate(name, text, ["192.0.2.7", "2001:db8::/64"], {"shop/one"})
            self.assertIn("192.0.2.7", active)
            self.assertIn("2001:db8::/64", active)
            self.assertNotEqual(active, engines.activate(name, text, [], set()))
        helper.check_nginx_policy(engines.activate("nginx", engines.generate(self.db, "nginx"), ["192.0.2.7"], {"shop/one"}))

    def test_what_cannot_be_translated_stops_the_change(self):
        self.shop.extra_config = "http-request lua.anything if { path /x }"
        self.db.commit()
        self.assertIn("blocking", {note["kind"] for note in engines.notes(self.db, "nginx")})
        with self.assertRaises(ValueError):
            engines.generate(self.db, "nginx")

    def test_switching_is_shown_as_a_change(self):
        state = restore.export_state(self.db)
        self.choose("caddy")
        items = changes.compare_states(state, restore.export_state(self.db))
        self.assertEqual([(item["kind"], item["name"]) for item in items], [("setting", "engine")])
        self.assertEqual(engines.of_state(state), "haproxy")
        self.assertEqual(engines.of_state(restore.export_state(self.db)), "caddy")


class PolicyTests(unittest.TestCase):
    def refused(self, text):
        with self.assertRaises(helper.HelperError, msg=text):
            helper.check_nginx_policy(text)

    def test_nginx_may_not_reach_outside(self):
        for line in (
            "load_module /tmp/x.so;", "include /etc/shadow;", "user root;", "error_log /etc/cron.d/x;",
            "http { access_log /etc/cron.d/x; }", "http { server { root /; } }",
            "http { server { location / { alias /etc/; } } }", 'http { server { "root" /; } }',
            "http { server { ssl_certificate /etc/ssl/private/x.pem; } }",
            "http { server { ssl_certificate_key /opt/reverse-proxy-manager/data/certs/../portal/key; } }",
            "http { server { proxy_ssl_key_log /etc/cron.d/x; } }", "http { proxy_cache_path /etc/x; }",
            "http { server { location / { proxy_store /x; } } }", "http { map $a $b { include /etc/shadow; } }",
            "http { server { location / { proxy_pass http://unix:/run/docker.sock:/; } } }",
            "http { server { listen unix:/run/x.sock; } }", "http { perl_modules /tmp; }", "env X;",
            "http {", "http { } }", "http { return 200 'x }",
        ):
            self.refused(line)

    def test_text_that_looks_like_a_directive_is_only_text(self):
        helper.check_nginx_policy("http { server { return 200 'load_module x; } include y;'; } } # include z;")
        words = [words for _context, words in helper.nginx_directives('return 200 "a \\"b\\" ${c} {";')]
        self.assertEqual(words, [["return", "200", 'a "b" ${c} {']])

    def test_caddy_keeps_its_control_channel_and_files(self):
        valid = {"admin": helper.CADDY_ADMIN, "logging": {"logs": {}}, "apps": {"http": {"servers": {}}}}
        helper.check_caddy_policy(json.dumps(valid))
        key = "/etc/reverse-proxy-manager/caddy/certs/x.pem"
        for change in (
            {"admin": {"listen": ":2019"}}, {"storage": {}}, {"apps": {"exec": {}}},
            {"logging": {"logs": {"x": {"writer": {"output": "file", "filename": "/x"}}}}},
            {"apps": {"tls": {"automation": {}}}},
            {"apps": {"tls": {"certificates": {"load_files": [{"certificate": "/etc/shadow", "key": "/etc/shadow"}]}}}},
            {"apps": {"tls": {"certificates": {"load_files": [{"certificate": key, "key": key.replace("x", "../x")}]}}}},
        ):
            with self.assertRaises(helper.HelperError, msg=str(change)):
                helper.check_caddy_policy(json.dumps({**valid, **change}))


class LogTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(logs.applied, "tables", return_value=TABLES)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_nginx_request(self):
        entry = logs.parse('<190>Dec 23 15:09:50 rpm: ' + json.dumps({
            "type": "http", "ip": "::ffff:192.0.2.1", "fe": "web", "be": "shop", "to": "10.0.0.5:80, 10.0.0.6:80",
            "tls": "on", "status": "200", "bytes": "12", "time": "0.020", "wait": "0.001, 0.005",
            "host": "Shop.example.com", "ua": "x", "method": "GET", "path": "/a?token=1",
        }))
        self.assertEqual((entry["ip"], entry["srv"], entry["ms"], entry["wait"]), ("192.0.2.1", "two", 20, 5))
        self.assertEqual((entry["host"], entry["path"], entry["tls"]), ("shop.example.com", "/a", True))

    def test_caddy_request_and_noise(self):
        entry = logs.parse(json.dumps({
            "logger": "http.log.access.web", "msg": "handled request", "status": 502, "size": 5, "duration": 0.01,
            "be": "shop", "to": None, "request": {
                "remote_ip": "192.0.2.1", "host": "shop.example.com", "method": "GET", "uri": "/x?y", "headers": {},
            },
        }))
        self.assertEqual((entry["status"], entry["srv"], entry["path"], entry["tls"]), (502, "<NOSRV>", "/x", False))
        self.assertIsNone(logs.parse('{"logger":"layer4","msg":"matching"}'))
        self.assertIsNone(logs.parse("not json {"))

    def test_statistics_have_the_shape_of_haproxy(self):
        traffic = stats.Traffic()
        traffic.observe({"term": "", "type": "http", "fe": "web", "be": "shop", "srv": "one", "bytes": 5, "status": 503, "ms": 9})
        states = {"shop/one": {"up": False, "since": 0, "code": "L4CON", "text": ""}}
        with (
            patch.object(stats, "connections", return_value=({80}, stats.Counter(), stats.Counter())),
            patch.object(stats.prober, "states", states),
        ):
            rows = {(row["proxy"], row["server"]): row for row in traffic.rows()}
        self.assertEqual(rows["shop", "one"]["status"], "DOWN")
        self.assertEqual(rows["shop", "two"]["status"], "no check")
        self.assertEqual((rows["shop", "BACKEND"]["status"], rows["shop", "BACKEND"]["s5"]), ("UP", 1))
        self.assertEqual(rows["web", "FRONTEND"]["req"], 1)


class HealthTests(unittest.TestCase):
    def test_a_server_goes_after_three_failures_and_returns_after_two_answers(self):
        prober, answers = health.Prober(), iter([True, False, False, False, True, True])
        seen = []
        with (
            patch.object(health.applied, "tables", return_value={**TABLES, "servers": TABLES["servers"][:1]}),
            patch.object(health, "live", return_value="nginx"),
            patch.object(health, "look", side_effect=lambda item: (next(answers), "L7OK", "200")),
            health.ThreadPoolExecutor(1) as pool,
        ):
            for _ in range(6):
                prober.round(pool)
                seen.append(prober.states["shop/one"]["up"])
                prober.states["shop/one"]["next"] = 0
        self.assertEqual(seen, [True, True, True, False, False, True])

    def test_the_last_server_is_never_taken_out(self):
        with (
            patch.object(runtime.applied, "tables", return_value=TABLES),
            patch.object(runtime.prober, "failed", return_value={"shop/one", "shop/two"}),
        ):
            self.assertEqual(runtime._out_of_use(), set())
        with (
            patch.object(runtime.applied, "tables", return_value=TABLES),
            patch.object(runtime.prober, "failed", return_value={"shop/one"}),
        ):
            self.assertEqual(runtime._out_of_use(), {"shop/one"})


class LifecycleTests(unittest.TestCase):
    def test_the_enabled_unit_is_the_live_server(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(engines, "WANTED", Path(directory)):
            self.assertEqual(engines.live(), "haproxy")
            (Path(directory) / engines.UNITS["caddy"]).symlink_to("/dev/null")
            self.assertEqual(engines.live(), "caddy")

    def test_versions_are_compared_as_numbers(self):
        self.assertEqual(packages._short("1:2.8.30-0ubuntu0.24.04.2"), "2.8.30")
        self.assertTrue(packages._newer("3.2.10", "3.2.9"))
        self.assertFalse(packages._newer("", "3.2.9"))

    def test_only_lasting_support_is_offered(self):
        kinds = {
            ("haproxy", "3.2.29"): "lts", ("haproxy", "3.3.21"): "short", ("nginx", "1.30.9"): "stable",
            ("nginx", "1.31.2"): "short", ("caddy", "2.11.9"): "stable", ("haproxy", ""): "",
        }
        for (name, value), expected in kinds.items():
            self.assertEqual(packages.support(name, value), expected, (name, value))
        with patch.object(packages, "_from_distribution", return_value="3.3.1"):
            offered = packages._channels("haproxy", "distribution", {"project": {"haproxy": "3.4.11"}})
        self.assertEqual(offered, [{"id": "project", "version": "3.4.11"}])

    def releases(self, packaged):
        """Answers of the project and of the archives, 3.6 is still in development."""
        def download(url):
            branch = re.search(r"(?:download/|haproxy-|backports-)(\d\.\d)", url)[1]
            if url.endswith("releases.json"):
                latest = {"3.2": "3.2.31", "3.4": "3.4.11", "3.6": "3.6-dev2"}[branch]
                return json.dumps({"latest_release": latest}).encode()
            if branch not in packaged:
                raise urllib.error.HTTPError(url, 404, "Not Found", None, None)
            return gzip.compress(f"Package: haproxy\nVersion: {branch}.9-1ppa1~noble\n".encode())
        with (
            patch.object(packages, "_download", side_effect=download),
            patch.object(packages, "_release", return_value=("ubuntu", "noble", "amd64")),
        ):
            return packages._haproxy_from_project()

    def test_the_newest_long_term_branch_for_the_system(self):
        self.assertEqual(self.releases({"3.2"}), {"version": "3.2.9", "branch": "3.2", "waiting": "3.4"})
        self.assertEqual(self.releases({"3.2", "3.4"}), {"version": "3.4.9", "branch": "3.4", "waiting": ""})
        self.assertEqual(self.releases(set()), {"version": "", "branch": "", "waiting": ""})

    def test_a_failed_look_keeps_what_was_known(self):
        busy = urllib.error.HTTPError("https://example.com", 503, "Busy", None, None)
        known = {"checked": 1, "project": {"haproxy": "3.2.30"}, "branch": "3.2", "waiting": "3.4"}
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory) / "versions.json"
            cache.write_text(json.dumps(known))
            with (
                patch.object(packages, "CACHE", cache), patch.object(packages, "run_helper"),
                patch.object(packages, "_haproxy_from_project", side_effect=busy),
                patch.object(packages, "_from_project", return_value="1.30.9"),
            ):
                packages._refresh()
                after = packages._cached()
        self.assertEqual((after["project"]["haproxy"], after["project"]["nginx"]), ("3.2.30", "1.30.9"))
        self.assertEqual((after["branch"], after["waiting"], after["failed"]), ("3.2", "3.4", True))

    def test_a_list_that_was_cut_off_blocks_nothing(self):
        cut_off = gzip.compress(b"Package: nginx\nVersion: 1.30.9-1\n" * 50)[:-20]
        with (
            tempfile.TemporaryDirectory() as directory, patch.object(packages, "CACHE", Path(directory) / "versions.json"),
            patch.object(packages, "run_helper", side_effect=PrivilegedOperationError("a source of somebody else is gone")),
            patch.object(packages, "_release", return_value=("ubuntu", "noble", "amd64")),
            patch.object(packages, "_haproxy_from_project", return_value={"version": "3.4.9", "branch": "3.4", "waiting": ""}),
            patch.object(packages, "_download", return_value=cut_off), patch("builtins.print"),
            patch.object(packages.urllib.request, "urlopen", side_effect=OSError),
            patch.object(packages.threading, "Thread", side_effect=lambda target, **_options: Mock(start=target)),
            patch.object(packages, "_job", {}),
        ):
            self.assertTrue(packages.refresh())
            self.assertEqual((packages._job["running"], packages._job["ok"]), (False, False))
            self.assertIn("somebody else", packages._job["message"])
            self.assertEqual(packages._cached()["project"], {"haproxy": "3.4.9", "nginx": "", "caddy": ""})
            with patch.object(packages, "_refresh", side_effect=EOFError):
                self.assertTrue(packages.refresh())
            self.assertFalse(packages._job["running"])

    def test_packages_are_asked_once_until_they_change(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "status"
            state.write_text("a")
            with (
                patch.object(packages, "PACKAGE_STATE", (state,)), patch.object(packages, "_candidates", {}),
                patch.object(packages, "_ask_distribution", side_effect=["1.24.0", "1.26.0"]) as ask,
            ):
                self.assertEqual([packages._from_distribution("nginx") for _ in range(3)], ["1.24.0"] * 3)
                state.unlink()
                self.assertEqual(packages._from_distribution("nginx"), "1.26.0")
                self.assertEqual(ask.call_count, 2)

    def test_a_busy_server_is_asked_again(self):
        busy = urllib.error.HTTPError("https://example.com", 503, "Busy", None, None)
        answer = Mock(__enter__=lambda self: self, __exit__=lambda *_a: None, read=lambda _limit: b"ok")
        with patch.object(packages.urllib.request, "urlopen", side_effect=[busy, answer]), patch.object(packages.time, "sleep"):
            self.assertEqual(packages._download("https://example.com"), b"ok")

    def test_other_versions_are_not_installed(self):
        cache = {"checked": 1, "project": {"haproxy": ""}, "branch": "", "waiting": ""}
        with (
            patch.object(packages, "_cached", return_value=cache), patch.object(packages, "run_helper") as helper,
            patch.object(packages, "version", return_value=""), patch.object(packages, "_from_distribution", return_value="3.3.1"),
        ):
            for channel in ("project", "distribution"):
                with self.assertRaises(PrivilegedOperationError):
                    packages._install("haproxy", channel)
        helper.assert_not_called()

    def test_the_helper_takes_only_long_term_branches(self):
        for branch in ("3.3", "3.2 main evil", "", None):
            request = {"engine": "haproxy", "channel": "project", "branch": branch}
            with (
                patch.object(helper, "read_json", return_value=request),
                patch.object(helper, "install_packages") as install, self.assertRaises(helper.HelperError),
            ):
                helper.engine_install(now=True)
            install.assert_not_called()
        with (
            patch.object(helper, "KEYS", Path("deploy/keys")),
            patch.object(helper, "release", return_value={"ID": "debian", "VERSION_CODENAME": "trixie"}),
        ):
            self.assertIn(" trixie-backports-3.4 main", helper.package_source("haproxy", "3.4"))

    def test_a_failed_change_of_branch_goes_back(self):
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "reverse-proxy-manager-haproxy.list"
            source.write_text("deb https://haproxy.debian.net trixie-backports-3.2 main\n")

            def apt(*arguments, **_options):
                calls.append((source.read_text().split()[-2], *arguments))
                return Mock(returncode=0, stdout="", stderr="")

            with (
                patch.object(helper, "SOURCES", Path(directory)), patch.object(helper, "KEYS", Path("deploy/keys")),
                patch.object(helper, "release", return_value={"ID": "debian", "VERSION_CODENAME": "trixie"}),
                patch.object(helper, "write_root_file", side_effect=lambda path, data, *_a: path.write_bytes(data)),
                patch.object(helper, "installed_version", side_effect=["3.2.30-1", "3.4.11-1"]),
                patch.object(helper, "live_engine", return_value="haproxy"),
                patch.object(helper, "is_enabled", return_value=True),
                patch.object(helper, "is_active", side_effect=[True, True, False, True]),
                patch.object(helper, "MASK_MARK", Path(directory) / "masked"),
                patch.object(helper, "start_problem", return_value="unknown keyword"),
                patch.object(helper, "run", return_value=Mock(returncode=0)), patch.object(helper, "apt", side_effect=apt),
                self.assertRaisesRegex(helper.HelperError, "version 3.2.30-1 is back: unknown keyword"),
            ):
                helper.install_packages("haproxy", "project", "3.4")
        old, new = "trixie-backports-3.2", "trixie-backports-3.4"
        self.assertEqual([call[:2] for call in calls], [
            (new, "update"), (new, "install"), (new, "install"), (old, "update"), (old, "install"), (old, "install"),
        ])
        self.assertIn(new, calls[2])
        self.assertIn("haproxy=3.2.30-1", calls[5])
        # Only the download may be cut off by a time limit.
        self.assertEqual(["--download-only" in call for call in calls], [False, True, False, False, True, False])

    def test_a_backup_belongs_to_its_server(self):
        self.assertEqual(engines.of_backup("caddy_20260101_000000_000000.json"), "caddy")


if __name__ == "__main__":
    unittest.main()
