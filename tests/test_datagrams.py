"""UDP entry points and HTTP/3."""

import json
import re
import socket
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from pydantic import ValidationError

from app import changes, config_parser, engines, models, schemas, trace
from app.engines import haproxy
from app.engines import health, logs, stats
from app.routes import backends, frontends, services
from tests.test_privileged_certificates import helper
from tests.test_services import ServiceFixture


class DatagramFixture(ServiceFixture):
    def setUp(self):
        super().setUp()
        self.rule(self.shop, "shop.example.com")
        able = patch.object(engines, "supports_http3", return_value=True)
        # The account of an installed manager, which a test machine does not have.
        account = patch.object(helper, "app_ids", return_value=(12345, 12345))
        for replaced in (able, account):
            replaced.start()
            self.addCleanup(replaced.stop)

    def port(self, **values):
        return services.publish_port(schemas.PortPublish(**{
            "name": "vpn", "protocol": "udp", "port": 51820, "address": "10.0.0.9", "target_port": 51820,
            "udp_timeout": 180, **values,
        }), self.db)


class DatagramTests(DatagramFixture):
    def test_one_step_creates_a_service_and_its_entry(self):
        self.port(allow_networks="192.168.0.0/16")
        entry = self.db.query(models.Frontend).filter_by(name="front-vpn").one()
        self.assertEqual((entry.mode, entry.default_backend.name, entry.default_backend.udp_timeout), ("udp", "vpn", 180))
        with self.assertRaises(HTTPException):
            self.port(port=51821)
        with self.assertRaises(HTTPException):
            self.port(name="other")

    def test_one_port_number_serves_both_protocols(self):
        self.assertEqual(self.port(name="dns", protocol="both", port=53)["names"], ["dns-tcp", "dns-udp"])
        with patch.object(engines, "NGINX", "/bin/sh"):
            sockets = helper.needed_sockets("haproxy", engines.generate(self.db, "haproxy"))
        self.assertLess({("tcp", "", 53), ("udp", "", 53)}, sockets)

    def test_nginx_and_caddy_carry_it_themselves(self):
        self.port(allow_networks="192.168.0.0/16")
        nginx, caddy = engines.generate(self.db, "nginx"), engines.generate(self.db, "caddy")
        self.assertIn("listen 51820 udp reuseport;", nginx)
        self.assertIn("proxy_timeout 180s;", nginx)
        self.assertIn("allow 192.168.0.0/16;", nginx)
        helper.check_nginx_policy(nginx)
        helper.check_caddy_policy(caddy)
        self.assertIn("udp4/0.0.0.0:51820", caddy)
        self.assertIn("udp/10.0.0.9:51820", caddy)
        self.assertIn(("udp", "", 51820), helper.needed_sockets("nginx", nginx))
        self.assertIn(("udp", "", 51820), helper.needed_sockets("caddy", caddy))
        self.assertIn("udp_timeout", {note["code"] for note in engines.notes(self.db, "caddy")})

    def test_haproxy_gets_an_nginx_beside_it(self):
        self.assertEqual(haproxy.companion_config(engines.generate(self.db, "haproxy")), "")
        self.port()
        with patch.object(engines, "NGINX", "/nonexistent"), self.assertRaisesRegex(ValueError, "Install nginx"):
            engines.generate(self.db, "haproxy")
        with patch.object(engines, "NGINX", "/bin/sh"):
            config = engines.generate(self.db, "haproxy")
        # Not a word of it is meant for HAProxy itself.
        self.assertFalse([line for line in config.splitlines() if "51820" in line and not line.startswith("#udp ")])
        beside = helper.companion_text(config)
        self.assertEqual(beside, haproxy.companion_config(config))
        self.assertNotIn("http {", beside)
        helper.check_policy(config)
        helper.check_nginx_policy(beside)
        self.assertIn(("udp", "", 51820), helper.needed_sockets("haproxy", config))
        active = engines.activate("udp", beside, ["192.0.2.7"], set())
        self.assertIn("192.0.2.7", active)
        helper.check_nginx_policy(active)

    def test_entry_and_service_must_fit(self):
        data = schemas.FrontendCreate(name="u", bind_port=99, mode="udp", default_backend_id=self.shop.id)
        with self.assertRaisesRegex(HTTPException, "both be UDP"):
            frontends._validate_frontend_references(self.db, data)
        with self.assertRaises(ValidationError):
            schemas.FrontendCreate(name="u", bind_port=99, mode="udp", routing_rules=[
                {"rule_type": "sni", "match_value": "a.example.com", "backend_id": self.shop.id},
            ])
        plain = schemas.FrontendCreate(name="u", bind_port=99, mode="udp", ssl_enabled=True, http3=True, extra_config="x")
        self.assertEqual((plain.ssl_enabled, plain.http3, plain.extra_config), (False, False, ""))

    def test_an_entry_and_a_service_have_different_names(self):
        with self.assertRaisesRegex(HTTPException, "already called"):
            frontends._refuse_name_of_service(self.db, "shop")
        with self.assertRaisesRegex(HTTPException, "already called"):
            backends._refuse_name_of_entry(self.db, self.db.query(models.Frontend).first().name)

    def test_route_check_tells_the_protocols_apart(self):
        self.port()
        self.assertEqual(trace.trace(self.db, "udp://proxy.example.com:51820", live=False)["backend"]["name"], "vpn")
        self.assertEqual(trace.trace(self.db, "tcp://proxy.example.com:51820", live=False)["outcome"], "refused")

    def test_an_old_restore_point_does_not_show_the_new_field(self):
        self.assertEqual(changes.NEW_FIELDS["udp_timeout"], models.Backend.__table__.c.udp_timeout.default.arg)

    def test_the_log_line_nginx_is_told_to_write_can_be_read(self):
        self.port()
        written = engines.generate(self.db, "nginx")
        format_ = next(part for part in written.split("log_format ") if '"type":"udp"' in part).partition(";")[0]
        text = "".join(re.findall(r"'([^']*)'", format_))
        values = {"remote_addr": "192.0.2.1", "bytes_sent": "16", "bytes_received": "6", "session_time": "2.0",
                  "upstream_addr": "10.0.0.9:51820", "upstream_connect_time": "0.0", "status": "200"}
        entry = logs.nginx(json.loads(re.sub(r"\$(\w+)", lambda match: values.get(match[1], ""), text)))
        self.assertEqual((entry["type"], entry["method"], entry["bytes"], entry["in"], entry["be"]),
                         ("udp", "UDP", 16, 6, "vpn"))

    def test_versions_of_http(self):
        self.assertEqual([logs.http_version(value) for value in ("HTTP/3.0", "HTTP/1.1", "")], ["3", "1.1", ""])


class Http3Tests(DatagramFixture):
    def setUp(self):
        super().setUp()
        entry = self.db.query(models.Frontend).filter_by(mode="http").first()
        certificate = models.Certificate(
            domain="shop.example.com", cert_type="custom", cert_path="/x/c.pem", key_path="/x/k.pem",
            combined_path="/opt/reverse-proxy-manager/data/certs/x/combined.pem",
        )
        self.db.add(certificate)
        self.db.flush()
        entry.ssl_enabled, entry.ssl_cert_id, entry.bind_port, entry.http3 = True, certificate.id, 443, True
        self.db.commit()

    def test_every_server_listens_for_quic_and_says_so(self):
        config = engines.generate(self.db, "haproxy")
        self.assertIn("limited-quic", config)
        self.assertRegex(config, r"bind quic4@\*:443 ssl crt \S+ alpn h3")
        self.assertIn('alt-svc', config)
        helper.check_policy(config)
        nginx = engines.generate(self.db, "nginx")
        self.assertEqual(nginx.count("quic reuseport default_server"), 1)
        self.assertNotIn("proxy_set_header Host $http_host", nginx)
        server = next(iter(json.loads(engines.generate(self.db, "caddy"))["apps"]["http"]["servers"].values()))
        self.assertIn("h3", server["protocols"])
        for name, text in (("haproxy", config), ("nginx", nginx), ("caddy", engines.generate(self.db, "caddy"))):
            self.assertIn(("udp", "", 443), helper.needed_sockets(name, text), name)

    def test_importing_the_own_configuration_keeps_the_switch(self):
        parsed = config_parser.parse_haproxy_config(engines.generate(self.db, "haproxy"))
        entry = next(item for item in parsed["frontends"] if item["bind_port"] == 443)
        self.assertTrue(entry["http3"])
        self.assertNotIn("alt-svc", entry["extra_config"])
        self.assertFalse([warning for warning in parsed["warnings"] if "quic" in warning], parsed["warnings"])

    def test_a_build_without_quic_leaves_it_out(self):
        with patch.object(engines, "supports_http3", return_value=False):
            self.assertNotIn("quic", engines.generate(self.db, "nginx"))
            self.assertNotIn("quic", engines.generate(self.db, "haproxy"))
            for name in ("nginx", "haproxy"):
                self.assertIn("http3", {note["code"] for note in engines.notes(self.db, name)})

    def test_quic_takes_the_udp_port_too(self):
        with self.assertRaises(HTTPException):
            self.port(port=443)
        self.port(port=444)


class DatagramHealthTests(unittest.TestCase):
    def test_a_closed_port_is_noticed_and_silence_is_fine(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as quiet:
            quiet.bind(("127.0.0.1", 0))
            port = quiet.getsockname()[1]
            self.assertTrue(health._datagram("127.0.0.1", port, 0.2)[0])
        self.assertFalse(health._datagram("127.0.0.1", port, 0.5)[0])

    def test_only_udp_servers_are_checked_for_haproxy(self):
        row = {"enabled": 1, "health_check_interval": "5s", "ssl_to_backend": 0, "health_check": 0, "health_check_uri": "/"}
        server = {"enabled": 1, "check": 1, "address": "10.0.0.1", "port": 53, "ssl": 0}
        tables = {
            "backends": [{"id": 1, "name": "a", "mode": "http", **row}, {"id": 2, "name": "b", "mode": "udp", **row}],
            "servers": [{"backend_id": 1, "name": "x", **server}, {"backend_id": 2, "name": "x", **server}],
        }
        with patch.object(health.applied, "tables", return_value=tables), \
                patch.object(health, "live", return_value="haproxy"):
            self.assertEqual(list(health.wanted()), ["b/x"])

    def test_sessions_are_counted_for_udp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as two:
            one.bind(("127.0.0.1", 0))
            two.connect(one.getsockname())
            listening, _ours, clients = stats.connections("udp")
            self.assertIn(one.getsockname()[1], listening)
            self.assertEqual(clients[one.getsockname()], 1)


class CompanionTests(unittest.TestCase):
    TEXT = "global\n#udp user www-data;\n#udp pid /run/reverse-proxy-udp.pid;\n#udp stream { server { listen 53 udp; } }\n"

    def test_only_streams_are_allowed_beside_haproxy(self):
        web = helper.companion_text(self.TEXT.replace("stream {", "http {").replace("53 udp", "80"))
        with patch.dict(helper.ENGINES["nginx"], {"binary": "/bin/sh"}), self.assertRaisesRegex(helper.HelperError, "only carries UDP"):
            helper.check_companion(web)

    def test_a_port_of_another_program_stops_the_change(self):
        with patch.object(helper, "live_engine", return_value="haproxy"), \
                patch.object(helper, "port_holders", return_value={("udp", 53): ("resolved", "systemd-resolved.service")}):
            with self.assertRaisesRegex(helper.HelperError, "Port 53/udp is used by systemd-resolved"):
                helper.refuse_foreign_ports(self.TEXT, False)
        with patch.object(helper, "live_engine", return_value="haproxy"), \
                patch.object(helper, "port_holders", return_value={}) as holders:
            helper.refuse_foreign_ports(self.TEXT, False)
        self.assertIn(helper.COMPANION_UNIT, holders.call_args.args[1])

    def test_addresses_are_compared(self):
        output = 'UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("resolved",pid=1,fd=3))\n'
        with patch.object(helper, "run"), patch.object(helper, "require_success", side_effect=lambda *_: output):
            self.assertIn(("udp", 53), helper.port_holders({("udp", "", 53)}))
            self.assertIn(("udp", 53), helper.port_holders({("udp", "127.0.0.53", 53)}))
            self.assertNotIn(("udp", 53), helper.port_holders({("udp", "10.0.0.1", 53)}))


if __name__ == "__main__":
    unittest.main()
