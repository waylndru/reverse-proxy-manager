import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app import changes, insights, models, protection, restore, schemas, trace
from app.engines import haproxy


class ServiceFixture(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        self.addCleanup(self.engine.dispose)
        models.Base.metadata.create_all(self.engine)
        self.db = Session(self.engine)
        self.addCleanup(self.db.close)
        self.shop = self.backend("shop")
        self.api = self.backend("api")
        self.web = models.Frontend(name="web", bind_address="*", bind_port=80, mode="http", enabled=True)
        self.db.add(self.web)
        self.db.commit()

    def backend(self, name, **values):
        backend = models.Backend(name=name, mode="http", balance="roundrobin", enabled=True, **values)
        backend.servers.append(models.Server(name="one", address="10.0.0.5", port=80, enabled=True))
        self.db.add(backend)
        self.db.commit()
        return backend

    def rule(self, backend, value, kind="host", host="", priority=0):
        self.db.add(models.RoutingRule(
            frontend_id=self.web.id, backend_id=backend.id, rule_type=kind,
            match_value=value, match_host=host, priority=priority,
        ))
        self.db.commit()
        self.db.refresh(self.web)


class TraceTests(ServiceFixture):
    def outcome(self, url, source=""):
        result = trace.trace(self.db, url, source, live=False)
        return result["outcome"], (result["backend"] or {}).get("name")

    def test_first_matching_rule_wins(self):
        self.rule(self.api, "/api", "path_prefix", "shop.example.com", 0)
        self.rule(self.shop, "shop.example.com", priority=10)
        self.assertEqual(self.outcome("http://shop.example.com/api/cart"), ("backend", "api"))
        self.assertEqual(self.outcome("http://shop.example.com/"), ("backend", "shop"))
        self.assertEqual(self.outcome("http://other.example.com/api"), ("503", None))
        self.assertEqual(self.outcome("https://shop.example.com/"), ("refused", None))

    def test_extra_directives_are_weighed(self):
        self.rule(self.shop, "shop.example.com")

        def steps(extra, url="http://shop.example.com/a"):
            self.web.extra_config = extra
            self.db.commit()
            result = trace.trace(self.db, url, live=False)
            return result["outcome"], [s["code"] for s in result["steps"] if s["code"].startswith("extra")]

        misdirected = 'http-request return status 421 string "x if y" if { hdr(host) -i mail.example.com }'
        self.assertEqual(steps(misdirected), ("backend", []))
        self.assertEqual(steps(misdirected, "http://mail.example.com/"), ("421", ["extra_answer"]))
        redirect = "http-request redirect scheme https code 301 unless { ssl_fc } || is_acme"
        self.assertEqual(steps(redirect), ("301", ["extra_answer"]))
        self.assertEqual(steps("http-request deny if { src 10.0.0.0/8 }"), ("backend", ["extra_config"]))
        self.assertEqual(steps("http-request set-header X-A 1"), ("backend", ["extra_applies"]))
        self.assertEqual(steps("acl a path_beg /a\nhttp-request deny if a !{ path_end .js }"), ("403", ["extra_answer"]))

    def test_network_and_maintenance_gates(self):
        self.rule(self.shop, "shop.example.com")
        self.shop.allow_networks = "10.0.0.0/8"
        self.db.commit()
        self.assertEqual(self.outcome("http://shop.example.com/", "203.0.113.1")[0], "403")
        self.assertEqual(self.outcome("http://shop.example.com/", "10.1.1.1")[0], "backend")
        self.shop.maintenance = True
        self.db.commit()
        self.assertEqual(self.outcome("http://shop.example.com/", "10.1.1.1")[0], "503")
        item = {"host": "shop.example.com", "port": 80, "tls": False}
        self.assertEqual(changes._closed_on_purpose(self.db, [item]), {"shop.example.com:80"})


class InsightTests(ServiceFixture):
    def test_a_new_installation_is_no_outage(self):
        silent = {"ts": 1, "ok": False, "proxies": {}}
        self.db.add_all(models.GlobalConfig(key=key, value=value) for key, value in (
            ("stats_enabled", "true"), ("stats_user", "admin"), ("stats_pass", "admin"),
        ))
        self.db.commit()
        package = "global\n  daemon\n"
        for text, applied, expected, unexpected in (
            (package, False, "not_applied", "proxy_unreachable"),
            (package, True, "proxy_unreachable", "not_applied"),
            (f"stats socket {haproxy.MONITOR_SOCKET}\n", False, "proxy_unreachable", "not_applied"),
            ("", False, "proxy_unreachable", "not_applied"),  # it could not be read
        ):
            with (
                tempfile.TemporaryDirectory() as folder, patch.object(insights.restore, "APPLIED_DIR", Path(folder)),
                patch.object(insights.collector, "snapshot", silent), patch.object(insights.engines, "read_live", return_value=text),
                patch.object(insights.engines, "live", return_value="haproxy"),
            ):
                if applied:
                    (Path(folder) / "state.json").write_text("{}")
                codes = {code for code, _target in self.codes()}
            self.assertIn(expected, codes)
            self.assertNotIn(unexpected, codes)
            self.assertEqual("default_stats_password" in codes, expected == "proxy_unreachable")

    def codes(self):
        return {(item["code"], item["target"]) for item in insights.collect(self.db)}

    def test_a_name_that_gets_passes_undecrypted_is_told(self):
        self.shop.sso = True
        self.db.add_all([models.GlobalConfig(key="portal_host", value="login.example.com"), models.GlobalConfig(key="portal_domain", value="example.com")])
        self.db.add(models.PassthroughRoute(
            name="mail", frontend_id=self.web.id, domains_json='["mail.example.com"]', target_address="192.0.2.9", target_port=443, enabled=True,
        ))
        self.db.commit()
        found = [item["data"] for item in insights.collect(self.db) if item["code"] == "pass_goes_through"]
        self.assertEqual(found, [{"domain": "mail.example.com", "service": "mail", "portal": "example.com"}])

    def test_hidden_rule_and_unused_service(self):
        self.rule(self.shop, "shop.example.com", priority=0)
        self.rule(self.shop, "/api", "path_prefix", "shop.example.com", 10)
        self.assertIn(("rule_unreachable", self.web.id), self.codes())
        self.assertIn(("service_unused", self.api.id), self.codes())

    def test_default_statistics_password(self):
        rows = [models.GlobalConfig(key=key, value=value) for key, value in models.DEFAULT_SETTINGS.items()]
        self.db.add_all(rows)
        self.db.commit()
        self.assertIn("default_stats_password", {code for code, _ in self.codes()})
        next(row for row in rows if row.key == "stats_pass").value = "something else"
        self.db.commit()
        self.assertNotIn("default_stats_password", {code for code, _ in self.codes()})


class ProtectionTests(ServiceFixture):
    def test_rules_are_rendered_in_order(self):
        self.shop.allow_networks = "10.0.0.0/8"
        self.shop.rate_limit = 60
        self.shop.auth_users_json = '[{"username": "anna", "hash": "$6$salt$hash"}]'
        self.shop.maintenance = True
        self.shop.maintenance_message = '<b>"$HOME"</b>'
        self.db.commit()
        text = "\n".join(protection.rule_lines(self.shop))
        positions = [text.index(part) for part in ("deny_status 403", "deny_status 429", "auth realm", "status 503")]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("&lt;b&gt;&quot;\\$HOME&quot;", text)
        config = haproxy.generate_config(self.db)
        self.assertIn(f"userlist rpm_users_{self.shop.id}", config)

    def test_input_is_validated(self):
        base = {"name": "x", "servers": []}
        for field, value in [
            ("allow_networks", "10.0.0.0/8 }"), ("allow_networks", "example.com"),
            ("rate_limit", -1), ("maintenance_message", "a\x00b"),
        ]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                schemas.BackendCreate(**base, **{field: value})


class ChangeReviewTests(ServiceFixture):
    def test_changes_are_named_and_secrets_hidden(self):
        before = restore.export_state(self.db)
        self.assertEqual(changes.compare_states(before, before), [])
        older = restore.export_state(self.db)
        for row in older["tables"]["backends"]:
            for column in ("auth_users", "rate_limit", "allow_networks", "forward_headers"):
                del row[column]
        self.assertEqual(changes.compare_states(older, before), [])
        self.shop.name = "store"
        self.api.rate_limit = 10
        self.api.auth_users_json = '[{"username": "anna", "hash": "$6$secret"}]'
        self.db.add(models.GlobalConfig(key="global_extra", value=""))
        self.db.commit()
        items = changes.compare_states(before, restore.export_state(self.db))
        self.assertEqual(
            [(item["name"], item["action"]) for item in items],
            [("api", "changed"), ("shop", "removed"), ("store", "added")],
        )
        self.assertNotIn("$6$secret", str(items))

    def apply(self, after_status):
        answers = iter([{"s:80": {"status": 200}}] + [{"s:80": {"status": after_status}}] * 2)
        names = iter([set(), set(), {"haproxy_1.cfg"}])
        with (
            tempfile.TemporaryDirectory() as folder, patch.object(changes.restore, "APPLYING_PATH", Path(folder) / "applying.json"),
            patch.object(changes.time, "sleep"),
            patch.object(changes, "pending", return_value=None),
            patch.object(changes, "_closed_on_purpose", return_value=set()),
            patch.object(changes.sitecheck, "targets", return_value=[{}]),
            patch.object(changes.sitecheck, "check_all", side_effect=lambda _items: next(answers)),
            patch.object(changes.restore, "_backup_names", side_effect=lambda: next(names)),
            patch.object(changes.restore, "generate_consistent", return_value=("", {})),
            patch.object(changes.restore, "apply_generated", return_value=(True, "ok")),
            patch.object(changes.journal, "add_event"),
            patch.object(changes.runtime, "sync"),
            patch.object(changes, "run_helper"),
            patch.object(changes, "_roll_back", return_value=(True, "")) as roll_back,
        ):
            return changes.apply(self.db), roll_back

    def test_broken_site_brings_the_previous_configuration_back(self):
        result, roll_back = self.apply(503)
        self.assertTrue(result["rolled_back"])
        roll_back.assert_called_once()
        self.assertEqual(roll_back.call_args.args[0], "haproxy_1.cfg")

    def test_working_site_keeps_the_new_configuration(self):
        result, roll_back = self.apply(404)
        self.assertFalse(result["rolled_back"])
        roll_back.assert_not_called()


if __name__ == "__main__":
    unittest.main()
