import tempfile
import unittest
import shutil
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app import engines, models, protection, storage
from app.engines import haproxy
from tests.test_privileged_certificates import helper


class HAProxyConfigTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        models.Base.metadata.create_all(self.engine)
        self.db = Session(self.engine)
        self.db.add_all(
            [
                models.GlobalConfig(key="stats_enabled", value="false"),
                models.GlobalConfig(key="global_maxconn", value="50000"),
            ]
        )
        backend = models.Backend(name="app", mode="http", enabled=True)
        backend.servers.append(
            models.Server(name="app-1", address="127.0.0.1", port=9000)
        )
        self.db.add(backend)
        self.db.flush()
        self.db.add(
            models.Frontend(
                name="public",
                bind_address="*",
                bind_port=8080,
                mode="http",
                default_backend_id=backend.id,
                enabled=True,
            )
        )
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def test_generates_valid_structure(self):
        config = haproxy.generate_config(self.db)
        self.assertIn("frontend public", config)
        self.assertIn("backend app", config)
        self.assertIn("server app-1 127.0.0.1:9000", config)

    def test_tcp_frontend_terminates_tls_with_single_certificate(self):
        certificate = models.Certificate(
            domain="tcp.example.com",
            cert_type="upload",
            cert_path="/tmp/tcp.crt",
            key_path="/tmp/tcp.key",
            combined_path="/tmp/tcp.pem",
        )
        self.db.add(certificate)
        self.db.flush()
        self.db.add(
            frontend := models.Frontend(
                name="tls-tcp",
                bind_address="*",
                bind_port=8443,
                mode="tcp",
                ssl_enabled=True,
                ssl_cert_id=certificate.id,
                enabled=True,
            )
        )
        self.db.flush()
        backend = self.db.query(models.Backend).filter_by(name="app").one()
        frontend.routing_rules.append(
            models.RoutingRule(
                backend_id=backend.id,
                rule_type="sni",
                match_value="tcp.example.com",
                priority=0,
            )
        )
        self.db.commit()

        config = haproxy.generate_config(self.db)
        section = config.split("frontend tls-tcp", 1)[1].split("\n\n", 1)[0]

        self.assertIn("bind *:8443 ssl crt /tmp/tcp.pem", section)
        self.assertNotIn("alpn h2,http/1.1", section)
        self.assertIn("mode tcp", section)
        self.assertIn("acl sni_app ssl_fc_sni -i tcp.example.com", section)
        self.assertNotIn("req.ssl_sni", section)
        self.assertNotIn("tcp-request inspect-delay", section)

    def test_rejects_reference_to_disabled_backend(self):
        backend = self.db.query(models.Backend).filter_by(name="app").one()
        backend.enabled = False
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "disabled backend"):
            haproxy.generate_config(self.db)

    def test_text_with_special_characters_stays_one_word(self):
        backend = self.db.query(models.Backend).filter_by(name="app").one()
        backend.health_check, backend.health_check_uri = True, "/a'b#c\\d"
        password = models.GlobalConfig(key="stats_pass", value="")
        self.db.query(models.GlobalConfig).filter_by(key="stats_enabled").one().value = "true"
        self.db.add(password)
        for value in ("#Secret123", "hunter#2secret", "two words here", "back\\slash99", "sec\"ret'pass", "$HOME#${x}"):
            password.value = value
            self.db.commit()
            words = [helper.tokenize(line) for line in haproxy.generate_config(self.db).splitlines()]
            self.assertIn(["stats", "auth", f"admin:{value}"], words)
            self.assertIn(["option", "httpchk", "GET", "/a'b#c\\d"], words)
        password.value = "ordinary$pass"
        self.db.commit()
        self.assertIn("    stats auth admin:ordinary$pass\n", haproxy.generate_config(self.db))

    def test_own_lines_never_become_the_nginx_for_udp(self):
        for key in ("global_extra", "defaults_extra"):
            self.db.add(models.GlobalConfig(key=key, value="# note\n#udp note"))
        self.db.commit()
        self.assertEqual(haproxy.companion_config(haproxy.generate_config(self.db)), "")

    def test_rejects_duplicate_active_bind(self):
        self.db.add(
            models.Frontend(
                name="duplicate",
                bind_address="127.0.0.1",
                bind_port=8080,
                mode="http",
                enabled=True,
            )
        )
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "bind conflict"):
            haproxy.generate_config(self.db)

    def test_plain_http_frontend_redirects_except_acme(self):
        self.db.add(models.Frontend(
            name="plain", bind_address="*", bind_port=80, mode="http",
            http_to_https=True, maxconn=1234, enabled=True,
        ))
        self.db.commit()
        section = haproxy.generate_config(self.db).split("frontend plain", 1)[1].split("\n\n", 1)[0]
        self.assertIn("http-request redirect scheme https code 301 unless is_acme", section)
        self.assertLess(
            section.index("http-request redirect"),
            section.index("use_backend acme_challenge"),
        )
        self.assertIn("maxconn 1234", section)

    def test_ssl_frontend_without_certificate_is_never_generated(self):
        self.db.add(models.Frontend(
            name="https", bind_address="*", bind_port=443, mode="http",
            ssl_enabled=True, enabled=True,
        ))
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "no certificate"):
            haproxy.generate_config(self.db)

    def test_rules_for_one_backend_keep_their_own_priority(self):
        app = self.db.query(models.Backend).filter_by(name="app").one()
        api = models.Backend(name="api", mode="http", enabled=True)
        self.db.add(api)
        self.db.flush()
        frontend = self.db.query(models.Frontend).one()
        for priority, (backend, path) in enumerate([(app, "/api/v2"), (api, "/api"), (app, "/")]):
            frontend.routing_rules.append(models.RoutingRule(
                backend_id=backend.id, rule_type="path_prefix",
                match_value=path, priority=priority,
            ))
        self.db.commit()
        config = haproxy.generate_config(self.db)
        names = [line.split()[1] for line in config.splitlines() if " path_beg -i " in line]
        self.assertEqual(len(names), 3)
        self.assertEqual(len(set(names)), 3)

    def test_backend_certificate_verification(self):
        backend = self.db.query(models.Backend).filter_by(name="app").one()
        backend.ssl_to_backend = True
        self.db.commit()
        self.assertIn("ssl verify none", haproxy.generate_config(self.db))
        backend.ssl_verify = True
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "TLS server name"):
            haproxy.generate_config(self.db)
        backend.ssl_server_name = "app.example.com"
        self.db.commit()
        self.assertIn(
            "ssl verify required ca-file /etc/ssl/certs/ca-certificates.crt "
            "sni str(app.example.com) verifyhost app.example.com",
            haproxy.generate_config(self.db),
        )

    def test_mixed_tls_passthrough_and_external_http01(self):
        backend = self.db.query(models.Backend).filter_by(name="app").one()
        test_certificate = os.environ.get("HAPROXY_TEST_CERT", "/tmp/app.pem")
        certificate = models.Certificate(
            domain="app.example.com",
            cert_type="upload",
            cert_path="/tmp/app.crt",
            key_path="/tmp/app.key",
            combined_path=test_certificate,
        )
        self.db.add(certificate)
        self.db.flush()
        http = models.Frontend(
            name="http",
            bind_address="*",
            bind_port=80,
            mode="http",
            enabled=True,
        )
        https = models.Frontend(
            name="https",
            bind_address="*",
            bind_port=443,
            mode="http",
            ssl_enabled=True,
            ssl_cert_id=certificate.id,
            enabled=True,
        )
        self.db.add_all([http, https])
        self.db.flush()
        self.db.add(models.RoutingRule(
            frontend_id=https.id,
            backend_id=backend.id,
            rule_type="host",
            match_value="app.example.com",
            priority=0,
        ))
        route = models.PassthroughRoute(
            name="mail",
            frontend_id=https.id,
            target_address="10.0.0.25",
            target_port=443,
            health_check=True,
            forward_acme=True,
            acme_port=80,
            enabled=True,
        )
        route.domains = ["mail.example.com", "autodiscover.example.com", "*.pass.example.org"]
        self.db.add(route)
        self.db.commit()

        config = haproxy.generate_config(self.db)
        outer = config.split("frontend https", 1)[1].split("\n\n", 1)[0]
        inner = config.split(f"frontend rpm_terminated_{https.id}", 1)[1].split("\n\n", 1)[0]
        http_section = config.split("frontend http", 1)[1].split("\n\n", 1)[0]

        self.assertIn("bind *:443", outer)
        self.assertNotIn("bind *:443 ssl", outer)
        self.assertIn("mode tcp", outer)
        self.assertIn("req.ssl_sni -i mail.example.com", outer)
        self.assertIn("req.ssl_sni -m end -i .pass.example.org", outer)
        self.assertIn(f"default_backend rpm_tls_terminate_{https.id}", outer)
        self.assertIn(
            f"bind 127.0.0.1:{18000 + https.id} accept-proxy ssl crt {test_certificate}",
            inner,
        )
        self.assertIn(f"server local_tls 127.0.0.1:{18000 + https.id} send-proxy-v2", config)
        self.assertIn("acl host_app hdr(host),host_only -i app.example.com", inner)
        self.assertIn(
            f"{protection.MISDIRECTED}-i mail.example.com autodiscover.example.com }}", inner
        )
        self.assertNotIn("status 421", outer + http_section)
        self.assertIn(f"backend rpm_pt_tls_{route.id}", config)
        self.assertIn("server passthrough_target 10.0.0.25:443 check", config)
        self.assertIn(f"backend rpm_pt_acme_{route.id}", config)
        self.assertLess(
            http_section.index(f"use_backend rpm_pt_acme_{route.id}"),
            http_section.index("use_backend acme_challenge"),
        )
        if shutil.which("haproxy") and os.environ.get("HAPROXY_TEST_CERT"):
            valid, output = haproxy.validate_config(config)
            self.assertTrue(valid, output)

        self.assertIn(f"listen 127.0.0.1:{19000 + route.id} proxy_protocol;", engines.generate(self.db, "nginx"))
        self.db.add(models.Frontend(
            name="taken", bind_address="*", bind_port=19000 + route.id, mode="tcp", default_backend_id=backend.id, enabled=True,
        ))
        self.db.commit()
        with self.assertRaisesRegex(ValueError, f"{19000 + route.id} is needed by passthrough 'mail'"):
            engines.generate(self.db, "nginx")
        haproxy.generate_config(self.db)

    def test_rejects_overlapping_passthrough_domains(self):
        certificate = models.Certificate(
            domain="app.example.com",
            cert_type="upload",
            cert_path="/tmp/app.crt",
            key_path="/tmp/app.key",
            combined_path="/tmp/app.pem",
        )
        self.db.add(certificate)
        self.db.flush()
        https = models.Frontend(
            name="https",
            bind_address="*",
            bind_port=443,
            mode="http",
            ssl_enabled=True,
            ssl_cert_id=certificate.id,
            enabled=True,
        )
        self.db.add(https)
        self.db.flush()
        wildcard = models.PassthroughRoute(
            name="wildcard",
            frontend_id=https.id,
            target_address="10.0.0.20",
            enabled=True,
        )
        wildcard.domains = ["*.example.com"]
        exact = models.PassthroughRoute(
            name="mail",
            frontend_id=https.id,
            target_address="10.0.0.21",
            enabled=True,
        )
        exact.domains = ["mail.example.com"]
        self.db.add_all([wildcard, exact])
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "overlaps"):
            haproxy.generate_config(self.db)

    def test_certificate_set_writes_frontend_specific_crt_list(self):
        backend = self.db.query(models.Backend).filter_by(name="app").one()
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            default_pem = temp_path / "default.pem"
            app_pem = temp_path / "app.pem"
            default_pem.write_text("default", encoding="utf-8")
            app_pem.write_text("app", encoding="utf-8")
            default_cert = models.Certificate(
                domain="default.example.net",
                cert_type="upload",
                cert_path=str(default_pem),
                key_path=str(default_pem),
                combined_path=str(default_pem),
            )
            app_cert = models.Certificate(
                domain="app.example.com",
                cert_type="upload",
                cert_path=str(app_pem),
                key_path=str(app_pem),
                combined_path=str(app_pem),
            )
            self.db.add_all([default_cert, app_cert])
            self.db.flush()
            frontend = models.Frontend(
                name="certificate-set",
                bind_address="*",
                bind_port=8443,
                mode="http",
                ssl_enabled=True,
                ssl_crt_list=True,
                ssl_strict_sni=True,
                enabled=True,
            )
            self.db.add(frontend)
            self.db.flush()
            frontend.certificate_links.extend([
                models.FrontendCertificate(
                    certificate=app_cert,
                    is_default=False,
                    sort_order=0,
                ),
                models.FrontendCertificate(
                    certificate=default_cert,
                    is_default=True,
                    sort_order=1,
                ),
            ])
            frontend.routing_rules.append(models.RoutingRule(
                backend_id=backend.id,
                rule_type="host",
                match_value="app.example.com",
                priority=0,
            ))
            self.db.commit()

            crt_list_dir = temp_path / "crt-lists"
            with patch.object(storage, "CRT_LIST_DIR", crt_list_dir):
                config = haproxy.generate_config(self.db)

            crt_lists = list(
                crt_list_dir.glob(f"frontend-{frontend.id}-*.txt")
            )
            self.assertEqual(len(crt_lists), 1)
            crt_list = crt_lists[0]
            self.assertIn(
                f"bind *:8443 ssl crt-list {crt_list} strict-sni alpn h2,http/1.1",
                config,
            )
            self.assertEqual(
                crt_list.read_text(encoding="utf-8").splitlines(),
                [str(default_pem), str(app_pem)],
            )

    def test_certificate_set_is_used_by_passthrough_termination_frontend(self):
        backend = self.db.query(models.Backend).filter_by(name="app").one()
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            certificate_path = temp_path / "app.pem"
            certificate_path.write_text("app", encoding="utf-8")
            certificate = models.Certificate(
                domain="app.example.com",
                cert_type="upload",
                cert_path=str(certificate_path),
                key_path=str(certificate_path),
                combined_path=str(certificate_path),
            )
            self.db.add(certificate)
            self.db.flush()
            frontend = models.Frontend(
                name="mixed-set",
                bind_address="*",
                bind_port=9443,
                mode="http",
                ssl_enabled=True,
                ssl_crt_list=True,
                enabled=True,
            )
            self.db.add(frontend)
            self.db.flush()
            frontend.certificate_links.append(models.FrontendCertificate(
                certificate=certificate,
                is_default=True,
                sort_order=0,
            ))
            frontend.routing_rules.append(models.RoutingRule(
                backend_id=backend.id,
                rule_type="host",
                match_value="app.example.com",
                priority=0,
            ))
            route = models.PassthroughRoute(
                name="mail-set",
                frontend_id=frontend.id,
                target_address="10.0.0.25",
                target_port=443,
                enabled=True,
            )
            route.domains = ["mail.example.com"]
            self.db.add(route)
            self.db.commit()

            crt_list_dir = temp_path / "crt-lists"
            with patch.object(storage, "CRT_LIST_DIR", crt_list_dir):
                config = haproxy.generate_config(self.db)

            outer = config.split("frontend mixed-set", 1)[1].split("\n\n", 1)[0]
            inner_name = f"frontend rpm_terminated_{frontend.id}"
            inner = config.split(inner_name, 1)[1].split("\n\n", 1)[0]
            self.assertNotIn(" ssl ", outer)
            crt_lists = list(
                crt_list_dir.glob(f"frontend-{frontend.id}-*.txt")
            )
            self.assertEqual(len(crt_lists), 1)
            self.assertIn(f"ssl crt-list {crt_lists[0]}", inner)

    def test_named_certificate_set_is_shared_and_content_addressed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            first_pem = temp_path / "first.pem"
            second_pem = temp_path / "second.pem"
            first_pem.write_text("first", encoding="utf-8")
            second_pem.write_text("second", encoding="utf-8")
            first = models.Certificate(
                domain="first.example.com",
                cert_type="upload",
                cert_path=str(first_pem),
                key_path=str(first_pem),
                combined_path=str(first_pem),
            )
            second = models.Certificate(
                domain="second.example.net",
                cert_type="upload",
                cert_path=str(second_pem),
                key_path=str(second_pem),
                combined_path=str(second_pem),
            )
            self.db.add_all([first, second])
            self.db.flush()
            certificate_set = models.CertificateSet(
                name="public",
                default_certificate_id=first.id,
            )
            certificate_set.certificate_links.extend([
                models.CertificateSetCertificate(
                    certificate=first,
                    sort_order=0,
                ),
                models.CertificateSetCertificate(
                    certificate=second,
                    sort_order=1,
                ),
            ])
            self.db.add(certificate_set)
            self.db.flush()
            self.db.add_all([
                models.Frontend(
                    name="set-one",
                    bind_address="*",
                    bind_port=9444,
                    mode="http",
                    ssl_enabled=True,
                    ssl_crt_list=True,
                    certificate_set_id=certificate_set.id,
                    enabled=True,
                ),
                models.Frontend(
                    name="set-two",
                    bind_address="*",
                    bind_port=9445,
                    mode="http",
                    ssl_enabled=True,
                    ssl_crt_list=True,
                    certificate_set_id=certificate_set.id,
                    enabled=True,
                ),
            ])
            self.db.commit()

            crt_list_dir = temp_path / "crt-lists"
            with patch.object(storage, "CRT_LIST_DIR", crt_list_dir):
                config = haproxy.generate_config(self.db)

            crt_lists = list(crt_list_dir.glob(f"set-{certificate_set.id}-*.txt"))
            self.assertEqual(len(crt_lists), 1)
            self.assertEqual(config.count(f"crt-list {crt_lists[0]}"), 2)
            self.assertEqual(
                crt_lists[0].read_text(encoding="utf-8").splitlines(),
                [str(first_pem), str(second_pem)],
            )

            certificate_set.default_certificate_id = second.id
            self.db.commit()
            with patch.object(storage, "CRT_LIST_DIR", crt_list_dir):
                changed_config = haproxy.generate_config(self.db)
            changed_lists = list(
                crt_list_dir.glob(f"set-{certificate_set.id}-*.txt")
            )
            self.assertEqual(len(changed_lists), 2)
            self.assertNotEqual(config, changed_config)

    def test_validation_uses_unique_private_tempfile(self):
        completed = SimpleNamespace(returncode=0, stdout="valid", stderr="")
        with tempfile.TemporaryDirectory() as temp_dir:
            with (
                patch.object(storage, "TMP_DIR", Path(temp_dir)),
                patch.object(haproxy.subprocess, "run", return_value=completed) as run_mock,
            ):
                valid, _ = haproxy.validate_config("global\n")
        self.assertTrue(valid)
        config_path = Path(run_mock.call_args.args[0][-1])
        self.assertNotEqual(str(config_path), "/tmp/haproxy_test.cfg")
        self.assertFalse(config_path.exists())


if __name__ == "__main__":
    unittest.main()
