"""What one side of the program sends must be what the other side takes."""

import json
import os
import subprocess
import tempfile
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from pydantic import ValidationError

from app import auth, bot, changes, engines, journal, models, notify, privileged, rdp, restore, schemas, ssl_manager, trace, watch
from app.config_parser import parse_haproxy_config
from app.engines import extras, health
from app.routes import backends, certificates, config, engines as engine_routes, frontends, imports, passthrough, services
from tests.test_privileged_certificates import helper
from tests.test_services import ServiceFixture


class SeamFixture(ServiceFixture):
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        for target, value in (
            (("app.changes.PENDING_PATH"), self.folder / "pending.json"),
            (("app.restore.APPLIED_DIR"), self.folder / "applied"),
            (("app.restore.APPLYING_PATH"), self.folder / "applying.json"),
            (("app.journal.DB_PATH"), self.folder / "metrics.db"),
        ):
            patcher = patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def certificate(self, domain="example.com", names=""):
        path = self.folder / f"{domain}.pem"
        path.write_text("x")
        item = models.Certificate(
            domain=domain, san_domains=names, cert_type="upload", cert_path=str(path), key_path=str(path),
            combined_path=str(path), expires_at=auth.utcnow() + timedelta(days=300),
        )
        self.db.add(item)
        self.db.commit()
        return item

    def entry_as_the_page_sends_it(self, frontend):
        value = schemas.FrontendOut.model_validate(frontend).model_dump(exclude={"id", "created_at"})
        for rule in value["routing_rules"]:
            rule.pop("id"), rule.pop("frontend_id")
        return value

    def service_as_the_page_sends_it(self, backend, **changed):
        value = schemas.BackendOut.model_validate(backend).model_dump(exclude={"id", "created_at"})
        for server in value["servers"]:
            server.pop("id"), server.pop("backend_id")
        return schemas.BackendCreate(**value | changed)

    def refused(self, status, action, *values):
        with self.assertRaises(HTTPException) as problem:
            action(*values)
        self.assertEqual(problem.exception.status_code, status, problem.exception.detail)
        return str(problem.exception.detail)

    def publish(self, hostname, path="/", **values):
        body = schemas.ServicePublish(
            hostname=hostname, path=path, target="http://10.0.0.9:80", frontend_id=self.web.id, **values
        )
        return services.publish_service(body, self.db)


class RoundTripTests(SeamFixture):
    def test_saving_what_was_read_changes_nothing(self):
        certificate = self.certificate(names="*.example.com")
        group = models.CertificateSet(name="all", default_certificate_id=certificate.id)
        group.certificate_links.append(models.CertificateSetCertificate(certificate_id=certificate.id, sort_order=0))
        self.db.add(group)
        self.db.flush()
        tls = models.Frontend(
            name="tls", bind_address="*", bind_port=443, mode="http", ssl_enabled=True, ssl_crt_list=True,
            certificate_set_id=group.id, http3=True, enabled=True,
        )
        desktops = models.Frontend(name="desktops", bind_address="*", bind_port=3389, mode="tcp", rdp=True, enabled=True)
        self.db.add_all([tls, desktops])
        computer = self.backend("computer")
        computer.mode = "tcp"
        self.db.flush()
        self.rule(self.shop, "shop.example.com")
        self.db.add(models.RoutingRule(frontend_id=tls.id, backend_id=self.shop.id, rule_type="host", match_value="shop.example.com"))
        self.db.add(models.RoutingRule(frontend_id=desktops.id, backend_id=computer.id, rule_type="sni", match_value="pc.example.com"))
        self.db.commit()
        before, text = restore.export_state(self.db), engines.generate(self.db)
        for frontend in self.db.query(models.Frontend).all():
            frontends.update_frontend(
                frontend.id, schemas.FrontendCreate(**self.entry_as_the_page_sends_it(frontend)), self.db
            )
        for backend in self.db.query(models.Backend).all():
            backends.update_backend(backend.id, self.service_as_the_page_sends_it(backend), self.db)
        self.assertEqual(changes.compare_states(before, restore.export_state(self.db)), [])
        self.assertEqual(engines.generate(self.db), text)

    def test_an_entry_without_tls_lets_its_certificate_go(self):
        data = schemas.FrontendCreate(name="web", bind_port=80, ssl_enabled=False, ssl_cert_id=4)
        self.assertIsNone(data.ssl_cert_id)

    def test_passed_through_sites_keep_the_entry_encrypted(self):
        certificate = self.certificate()
        self.web.ssl_enabled, self.web.ssl_cert_id, self.web.bind_port = True, certificate.id, 443
        self.db.commit()
        passthrough.create_passthrough_route(schemas.PassthroughRouteCreate(
            name="mail", frontend_id=self.web.id, domains=["mail.example.com"], target_address="10.0.0.7"
        ), self.db)
        value = self.entry_as_the_page_sends_it(self.web) | {"ssl_enabled": False}
        self.assertIn("mail", self.refused(409, frontends.update_frontend, self.web.id, schemas.FrontendCreate(**value), self.db))

    def test_a_service_in_use_cannot_be_switched_off(self):
        self.rule(self.shop, "shop.example.com")
        off = self.service_as_the_page_sends_it(self.shop, enabled=False)
        self.assertIn("web", self.refused(409, backends.update_backend, self.shop.id, off, self.db))
        self.db.query(models.RoutingRule).delete()
        self.db.commit()
        self.db.refresh(self.web)
        self.assertFalse(backends.update_backend(self.shop.id, off, self.db).enabled)

    def test_values_that_can_never_work_are_refused(self):
        for kind, value in (("path_prefix", "api"), ("host", "https://a.example.com"), ("host", "a.example.com/x")):
            route = schemas.RouteCreate(frontend_id=self.web.id, backend_id=self.shop.id, rule_type=kind, match_value=value)
            self.refused(400, services.add_route, route, self.db)
        servers = [{"name": "main", "address": "10.0.0.5", "port": 80}] * 2
        with self.assertRaises(ValidationError):
            schemas.BackendCreate(name="twice", servers=servers)

    def test_odd_rules_of_older_releases_do_not_block_the_entry(self):
        self.rule(self.shop, "api", "path_prefix")
        frontends.update_frontend(
            self.web.id, schemas.FrontendCreate(**self.entry_as_the_page_sends_it(self.web)), self.db
        )

    def test_passwords_keep_their_spaces(self):
        self.assertEqual(schemas.PortalUserCreate(username=" anna ", password=" Strong-pass1! ").password, " Strong-pass1! ")
        self.assertEqual(schemas.PassphraseRequest(passphrase="correct horse ").passphrase, "correct horse ")
        self.assertEqual(schemas.OffsiteSettings(passphrase="correct horse ").passphrase, "correct horse ")


class PublishTests(SeamFixture):
    def test_any_number_of_equal_first_labels(self):
        names = [self.publish(f"app.{letter}.example.com")["name"] for letter in "abcd"]
        self.assertEqual(names, ["app", "app-2", "app-3", "app-4"])

    def test_the_longer_path_stays_reachable(self):
        self.publish("x.example.com", name="site")
        self.publish("x.example.com", "/api/v2", name="new")
        self.publish("x.example.com", "/api", name="old")
        for path, name in (("/api/v2/a", "new"), ("/api/a", "old"), ("/", "site")):
            result = trace.trace(self.db, f"http://x.example.com{path}", live=False)
            self.assertEqual(result["backend"]["name"], name, path)
        self.refused(409, self.publish, "x.example.com", "/api")

    def test_a_star_stands_for_every_name(self):
        for hostname in ("*.example.com", "one.example.com"):
            backend = self.shop if hostname.startswith("*") else self.api
            services.add_route(schemas.RouteCreate(
                frontend_id=self.web.id, backend_id=backend.id, rule_type="host", match_value=hostname
            ), self.db)
        self.db.refresh(self.web)
        for host, name in (("one.example.com", "api"), ("two.example.com", "shop"), ("a.b.example.com", "shop")):
            self.assertEqual(trace.trace(self.db, f"http://{host}/", live=False)["backend"]["name"], name)
        self.assertEqual(trace.trace(self.db, "http://example.com/", live=False)["outcome"], "503")
        self.assertIn("-m end -i .example.com", engines.generate(self.db, "haproxy"))
        nginx = engines.generate(self.db, "nginx")
        self.assertIn("server_name *.example.com;", nginx)
        caddy = json.loads(engines.generate(self.db, "caddy"))
        routes = caddy["apps"]["http"]["servers"]["web"]["routes"]
        self.assertIn("*.*.example.com", json.dumps(routes))

    def test_a_broken_target_is_explained(self):
        self.refused(400, services.parse_target, "http://[::1")

    def test_the_statistics_port_is_taken(self):
        self.refused(409, services.publish_port, schemas.PortPublish(
            name="game", protocol="tcp", port=8404, address="10.0.0.9", target_port=1
        ), self.db)
        self.web.bind_port = 8404
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "statistics"):
            engines.generate(self.db)


class HistoryTests(SeamFixture):
    def test_nothing_is_restored_during_a_trial(self):
        changes.PENDING_PATH.write_text(json.dumps({"backup": "x", "deadline": 9e12}))
        self.refused(409, config.apply_and_reload, self.db)
        with patch.object(config.storage, "BACKUP_DIR", self.folder):
            name = "haproxy_20260101_000000.cfg"
            (self.folder / name).write_text("global")
            with patch.object(config.storage, "backup_has_state", return_value=True):
                self.refused(409, config.restore_backup, name, False, self.db)

    def test_discard_keeps_what_never_had_to_be_applied(self):
        certificate = self.certificate()
        old = models.Frontend(
            name="old", bind_address="*", bind_port=443, mode="http", ssl_enabled=True, ssl_cert_id=certificate.id, enabled=False,
        )
        self.db.add(old)
        self.db.commit()
        text, state = restore.generate_consistent(self.db)
        restore.record_applied_state(text, state)
        self.shop.title, self.shop.status_page = "New", True
        self.db.add(models.GlobalConfig(key="config_backup_limit", value="77"))
        self.db.delete(old)
        self.db.commit()
        self.db.delete(certificate)
        self.db.add(models.Frontend(name="extra", bind_address="*", bind_port=81, mode="http", enabled=True))
        self.db.commit()
        with patch.object(changes, "_read_live", return_value=text):
            changes.discard(self.db)
        self.db.expire_all()
        self.assertEqual((self.shop.title, self.shop.status_page), ("New", True))
        self.assertEqual(self.db.query(models.GlobalConfig).filter_by(key="config_backup_limit").one().value, "77")
        self.assertEqual({row.name for row in self.db.query(models.Frontend)}, {"web", "old"})
        self.assertIsNone(self.db.query(models.Frontend).filter_by(name="old").one().ssl_cert_id)

    def test_certificates_that_came_later_survive_a_restore(self):
        def row(number, path, provider=None):
            return {"id": number, "domain": path, "combined_path": path, "dns_provider_id": provider}

        merged = restore.keep_newer(
            {"certificates": [row(1, "/one"), row(2, "/gone")], "dns_providers": [{"id": 1, "name": "a", "credential_ref": "a"}]},
            {"certificates": [row(1, "/one"), row(2, "/two", 1)], "dns_providers": [{"id": 1, "name": "b", "credential_ref": "b"}]},
        )
        self.assertEqual([(item["id"], item["domain"]) for item in merged["certificates"]], [(1, "/one"), (2, "/gone"), (3, "/two")])
        self.assertEqual(merged["certificates"][2]["dns_provider_id"], 2)
        self.assertEqual([item["name"] for item in merged["dns_providers"]], ["a", "b"])

    def test_a_moved_passthrough_is_shown(self):
        def state(entry):
            return {"tables": {
                "frontends": [{"id": 1, "name": "a", "default_backend_id": None}, {"id": 2, "name": "b", "default_backend_id": None}],
                "passthrough_routes": [{"id": 1, "name": "mail", "frontend_id": entry, "domains": '["m.example.com"]'}],
            }}

        found = changes.compare_states(state(1), state(2))
        self.assertEqual(found[0]["fields"], [{"field": "entry", "before": "a", "after": "b"}])

    def test_import_keeps_checks_and_separates_names(self):
        parsed = parse_haproxy_config(
            "defaults\n mode tcp\nlisten mysql\n bind :3306\n option mysql-check\n option allbackups\n"
            " timeout tunnel 2h\n server a 10.0.0.1:3306 check\nfrontend site\n bind :81\n default_backend site\n"
            "backend site\n server a 10.0.0.2:80\n"
        )
        listen = next(item for item in parsed["backends"] if item["name"] == "bk_mysql")
        for line in ("option mysql-check", "option allbackups", "timeout tunnel 2h"):
            self.assertIn(line, listen["extra_config"])
        before = len(parsed["warnings"])
        imports._separate_names(parsed)
        self.assertEqual(len(parsed["warnings"]) - before, 1)
        self.assertIn("front-site", {item["name"] for item in parsed["frontends"]})


class ServerTests(SeamFixture):
    """The same settings must mean the same on all three web servers."""

    def stream(self, **values):
        tcp = self.backend("tcp", **values)
        tcp.mode = "tcp"
        self.db.add(models.Frontend(
            name="port", bind_address="*", bind_port=2222, mode="tcp", default_backend_id=tcp.id, enabled=True,
            extra_config="tcp-request connection reject unless { src 10.0.0.0/8 }\ntcp-request connection reject if { src 10.6.6.6 }",
        ))
        self.db.commit()
        return tcp

    def test_a_preview_explains_a_configuration_that_cannot_be_written(self):
        certificate = self.certificate()
        self.web.ssl_enabled = self.web.ssl_crt_list = True
        self.web.bind_port = 443
        self.web.certificate_links.append(models.FrontendCertificate(certificate_id=certificate.id, sort_order=0, is_default=True))
        self.rule(self.shop, "a.example.org")
        for name in ("nginx", "caddy"):
            self.assertIn("a.example.org", engine_routes.preview_engine(name, self.db)["error"])

    def test_blocked_and_refused_clients_come_before_allowed_ones(self):
        self.stream()
        text = engines.activate("nginx", engines.generate(self.db, "nginx"), ["192.0.2.7"], set())
        inner = text[text.index("listen 2222"):]
        order = [inner.index(line) for line in ("deny 192.0.2.7;", "deny 10.6.6.6;", "allow 10.0.0.0/8;", "deny all;")]
        self.assertEqual(order, sorted(order))

    def test_a_refusal_on_a_tcp_service_is_not_dropped_silently(self):
        self.stream(extra_config="tcp-request content reject if { src 203.0.113.9 }")
        for name in ("nginx", "caddy"):
            self.assertTrue([note for note in engines.notes(self.db, name) if note["kind"] == "blocking"])

    def test_letting_an_address_in_early_is_not_forgotten(self):
        text = "tcp-request content accept if { src 10.0.0.0/8 }\ntcp-request content reject"
        self.assertEqual(len(extras.translate(text, tls=False).blocking), 1)
        self.assertEqual(extras.translate("tcp-request content accept if { req_ssl_hello_type 1 }", tls=False).blocking, [])

    def test_weights_on_caddy(self):
        tcp = self.stream()
        tcp.servers.append(models.Server(name="two", address="10.0.0.6", port=80, enabled=True, weight=30))
        self.shop.servers.append(models.Server(name="two", address="10.0.0.6", port=80, enabled=True, weight=0))
        self.rule(self.shop, "shop.example.com")
        text = engines.generate(self.db, "caddy")
        layer4 = json.dumps(json.loads(text)["apps"]["layer4"])
        self.assertIn('"weight": 30', layer4)
        self.assertNotIn('"weights"', layer4)
        self.assertNotIn("10.0.0.6", json.dumps(json.loads(text)["apps"]["http"]))
        active = json.loads(engines.activate("caddy", text, [], {"shop/one"}))
        self.assertIn('"status_code": 503', json.dumps(active["apps"]["http"]))

    def test_own_forwarded_headers_reach_the_application_on_caddy(self):
        self.shop.extra_config = "http-request set-header X-Forwarded-Proto https"
        self.rule(self.shop, "shop.example.com")
        text = engines.generate(self.db, "caddy")
        self.assertIn('"{http.vars.rpm_x_forwarded_proto}"', text)
        self.assertIn('"rpm_x_forwarded_proto": "{http.request.header.X-Forwarded-Proto}"', text)

    def test_every_family_listens(self):
        self.web.bind_address = "::"
        self.rule(self.shop, "shop.example.com")
        self.rule(self.api, "api.example.com")
        self.assertEqual(engines.generate(self.db, "nginx").count("ipv6only=off"), 1)

    def test_redirect_forgets_the_port_of_the_plain_entry(self):
        self.web.http_to_https = True
        self.db.commit()
        self.assertIn("redirect scheme https code 301", engines.generate(self.db))
        self.web.bind_port = 8080
        self.db.commit()
        self.assertIn("location https://%[hdr(host),host_only]%[pathq]", engines.generate(self.db))

    def test_computers_under_a_star(self):
        ways = {"*.example.com": "any", "pc.example.com": "pc"}
        entry = rdp.Entry({"name": "rdp"}, ways, None)
        self.assertEqual([entry.way(name) for name in ("pc.example.com", "b.example.com", "example.org", "")], ["pc", "any", None, None])

    def test_a_day_is_an_interval_too(self):
        self.assertEqual(health._seconds("1d"), 86_400)


class PredictionTests(SeamFixture):
    def outcome(self, url="http://shop.example.com/", source="", **values):
        return trace.trace(self.db, url, source, live=False, **values)["outcome"]

    def setUp(self):
        super().setUp()
        self.rule(self.shop, "shop.example.com")

    def test_blocked_visitors(self):
        self.db.add(models.BlockedClient(address="203.0.113.9", reason="manual", created_at=auth.utcnow()))
        self.db.commit()
        self.assertEqual(self.outcome(source="203.0.113.9"), "refused")
        self.assertEqual(self.outcome(source="203.0.113.8"), "backend")

    def test_directives_that_refuse(self):
        self.web.extra_config = "tcp-request connection reject if { src 203.0.113.0/24 }"
        self.db.commit()
        self.assertEqual(self.outcome(source="203.0.113.9"), "refused")
        self.web.extra_config, self.shop.extra_config = "", "http-request deny if { path_beg /admin }"
        self.db.commit()
        self.assertEqual(self.outcome("http://shop.example.com/admin"), "403")
        self.assertEqual(self.outcome(), "backend")

    def test_two_entries_on_one_port(self):
        self.web.bind_address = "10.0.0.1"
        other = models.Frontend(name="other", bind_address="10.0.0.2", bind_port=80, mode="http", enabled=True)
        self.api.maintenance = True
        self.db.add(other)
        self.db.flush()
        self.db.add(models.RoutingRule(frontend_id=other.id, backend_id=self.api.id, rule_type="host", match_value="api.example.com"))
        self.db.commit()
        self.assertEqual(self.outcome("http://api.example.com/"), "503")
        items = [{"host": "api.example.com", "port": 80, "tls": False, "frontend_id": other.id}]
        self.assertEqual(changes._closed_on_purpose(self.db, items), {"api.example.com:80"})


class HelperTests(unittest.TestCase):
    def test_a_slow_helper_is_explained(self):
        """It runs as root, so it cannot be stopped, and nobody may wait for it."""
        start = subprocess.Popen
        with (
            patch.object(privileged.subprocess, "Popen", side_effect=lambda _command, **options: start(["sleep", "4"], **options)),
            patch.object(start, "kill", side_effect=PermissionError(1, "Operation not permitted")),
        ):
            begin = time.monotonic()
            with self.assertRaisesRegex(privileged.HelperTimeout, "took longer"):
                privileged.run_helper("check", text_input="x" * 200_000, timeout=0.3)
            self.assertLess(time.monotonic() - begin, 3)
        with patch.object(privileged.subprocess, "Popen", side_effect=PermissionError(13, "Permission denied")):
            with self.assertRaisesRegex(privileged.PrivilegedOperationError, "could not be started"):
                privileged.run_helper("check")

    def test_a_second_operation_does_not_wait_forever(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(helper, "LOCK_PATH", Path(folder) / "lock"):
            with patch.object(helper, "LOCK_SECONDS", 0.2), helper.exclusive_lock():
                with self.assertRaisesRegex(helper.HelperError, "busy"), helper.exclusive_lock():
                    pass


    def test_a_backup_holds_only_the_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            data, config = Path(folder) / "data", Path(folder) / "haproxy.cfg"
            (data / "certs").mkdir(parents=True)
            (data / "backups").mkdir()
            for path in (config, data / "reverse_proxy_manager.db", data / "certs" / "a.pem"):
                path.write_text(path.name)
            with (
                patch.object(helper, "DATA_DIR", data), patch.object(helper, "CERT_DIR", data / "certs"),
                patch.object(helper, "BACKUP_DIR", data / "backups"), patch.object(helper, "HAPROXY_CONFIG", config),
                patch.object(helper, "live_engine", return_value="haproxy"),
                patch.object(helper, "app_ids", return_value=(os.getuid(), os.getgid())),
            ):
                backup = helper.make_backup()
            self.assertEqual(list((data / "backups").iterdir()), [backup])
            self.assertEqual(backup.read_text(), "haproxy.cfg")


class NoticeTests(SeamFixture):
    def test_an_ending_certificate_is_announced_once_per_step(self):
        certificate = self.certificate()
        self.web.ssl_enabled, self.web.ssl_cert_id = True, certificate.id
        self.db.commit()
        told = []

        def look():
            before = len(journal.list_events())
            watch.check_certificates(self.db)
            told.append(len(journal.list_events()) - before)

        now = auth.utcnow().replace(microsecond=0)
        end = now + timedelta(days=40)
        with patch.object(ssl_manager, "get_cert_expiry", side_effect=lambda _path: end), patch.object(auth, "utcnow") as clock:
            for left in (40, 22, 20, 19, 13, 6.5, 6.4, 2, 0.5, -1, -2):
                clock.return_value = end - timedelta(days=left)
                look()
            self.assertEqual(told, [0, 0, 1, 0, 1, 1, 0, 1, 1, 1, 0])
            events = journal.list_events()
            self.assertEqual(events[0]["kind"], "certificate_expired")
            self.assertEqual({event["kind"] for event in events[1:]}, {"certificate_expiring"})
            # Another certificate in its place starts again.
            told.clear()
            end += timedelta(days=9)
            look()
            look()
        self.assertEqual(told, [1, 0])

    def test_every_announced_event_has_words_in_both_languages(self):
        for kind in notify.EVENTS:
            for language in ("en", "ru"):
                self.assertIn(kind, notify.TEXT[language])
        sources = "".join(path.read_text(encoding="utf-8") for path in Path("app").rglob("*.py") if path.name != "notify.py")
        self.assertEqual([kind for kind in notify.EVENTS if f'"{kind}"' not in sources], [])

    def test_a_silent_site_is_not_called_an_error(self):
        event = {"kind": "site_down", "subject": "a.example.com", "data": {"status": 0, "error": "timeout"}}
        self.assertEqual(notify.message(event, "en"), "🔴 a.example.com does not answer: timeout")

    def test_a_pressed_button_is_not_lost(self):
        sent = []

        def call(_token, method, payload):
            if method != "sendMessage":
                raise OSError("query is too old")
            sent.append(payload["text"])

        update = {"update_id": 1, "callback_query": {"id": "1", "data": "keep x.cfg", "message": {"message_id": 1, "chat": {"id": 5}}}}
        with patch.object(bot, "call", call), patch.object(bot.changes, "confirm", return_value=True), \
                patch.object(bot.changes, "pending", return_value={"backup": "x.cfg"}):
            bot.Bot().handle(update, {"notify_telegram_token": "t", "notify_telegram_chat": "5"})
        self.assertEqual(sent, ["The new configuration stays."])

    def test_uploaded_certificates_tell_their_names(self):
        path = self.folder / "two.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "9",
            "-subj", "/CN=a.example.com", "-addext", "subjectAltName=DNS:a.example.com,DNS:B.example.com",
            "-keyout", str(self.folder / "key.pem"), "-out", str(path),
        ], check=True, capture_output=True)
        self.assertEqual(ssl_manager.certificate_hosts(str(path)), ["a.example.com", "b.example.com"])
        old = self.certificate("a.example.com")
        old.cert_path = str(path)
        self.db.commit()
        watch.learn_names(self.db)
        self.assertEqual(old.san_domains, "b.example.com")


class SourceTests(unittest.TestCase):
    def test_the_service_may_compile_regular_expressions(self):
        """The helper checks configurations inside this unit, and PCRE writes machine code."""
        unit = Path("deploy/reverse-proxy-manager.service").read_text()
        self.assertNotIn("\nMemoryDenyWriteExecute=true", unit)
        self.assertIn("ReadWritePaths=-/etc/haproxy", unit)

    def test_every_stage_of_issuing_has_words(self):
        page = Path("static/js/pages/certificates.js").read_text(encoding="utf-8")
        for stage in ("Preparing certificate request", "Certbot is validating the HTTP-01 challenge", "Certificate issued successfully"):
            self.assertIn(stage, Path(certificates.__file__).read_text(encoding="utf-8"))
            self.assertIn(f"'{stage}'", page)
