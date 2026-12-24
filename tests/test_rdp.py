"""Remote Desktop computers behind one port, told apart by name."""

import asyncio
import json
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from pydantic import ValidationError

from app import accesslog, config_parser, engines, models, rdp, schemas, topology, trace
from app.engines import haproxy
from app.engines import logs
from app.routes import services
from tests.test_datagrams import DatagramFixture
from tests.test_privileged_certificates import helper


LINE = "PROXY TCP4 203.0.113.7 192.0.2.1 50000 3389"


def greeting(name: str | None) -> bytes:
    """What a TLS client says first."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    session = context.wrap_bio(incoming, outgoing, server_hostname=name)
    try:
        session.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


class ProtocolTests(unittest.TestCase):
    def test_first_packet(self):
        plain = rdp.request(rdp.EVERYTHING)
        self.assertEqual(plain.hex(), "030000130ee00000000000010008000b000000")
        self.assertEqual(rdp.read_request(plain), (11, ""))
        cookie = b"Cookie: mstshash=anna\r\n"
        for tail, wanted in ((plain[11:], 11), (plain[11:] + bytes(36), 11), (b"", 0)):
            self.assertEqual(rdp.read_request(plain[:11] + cookie + tail), (wanted, "anna"))
        # A routing token of a session broker is not a user.
        self.assertEqual(rdp.read_request(plain[:11] + b"Cookie: msts=1.2.3\r\n" + plain[11:]), (11, ""))
        for broken in (b"GET / HTTP/1.1\r\n", plain[:5], b"\x16\x03\x01" + bytes(30)):
            with self.assertRaises(rdp.Refused):
                rdp.read_request(broken)

    def test_answer(self):
        self.assertEqual(rdp.read_answer(rdp.answer(8, 0x1F)), (8, 0x1F))
        self.assertIsNone(rdp.read_answer(bytes.fromhex("030000130ed000001234000300080005000000")))
        self.assertEqual([rdp.offer(8, wanted) for wanted in (11, 3, 1, 0)], [8, 2, 1, 0])
        self.assertEqual([rdp.offer(1, wanted) for wanted in (11, 2)], [1, 0])

    def test_name_in_the_greeting(self):
        self.assertEqual(rdp.server_name(greeting("PC.example.com")[5:]), "pc.example.com")
        self.assertEqual(rdp.server_name(greeting(None)[5:]), "")
        hello = greeting("pc.example.com")[5:]
        for size in range(0, len(hello), 7):
            rdp.server_name(hello[:size])  # never fails

    def test_long_names_are_not_taken_over(self):
        def hello(name):
            entry = b"\0" + len(name).to_bytes(2, "big") + name
            body = len(entry).to_bytes(2, "big") + entry
            body = b"\0\0" + len(body).to_bytes(2, "big") + body
            return bytes(38) + b"\0" + b"\0\0" + b"\0" + len(body).to_bytes(2, "big") + body

        self.assertEqual(rdp.server_name(hello(b"pc.example.com.")), "pc.example.com")
        self.assertEqual(rdp.server_name(hello(b"a" * 60_000)), "")
        plain = rdp.request(rdp.EVERYTHING)
        user = rdp.read_request(plain[:11] + b"Cookie: mstshash=" + b"\xff" * 4000 + b"\r\n" + plain[11:])
        self.assertEqual((user[0], len(user[1])), (11, 64))

    def test_addresses_are_compared_by_value(self):
        for bound in ("2001:DB8:0::1", "[2001:db8::1]", "*", "::", ""):
            self.assertTrue(rdp.same_address(bound, "2001:db8::1"), bound)
        for bound in ("2001:db8::2", "192.0.2.1", "name"):
            self.assertFalse(rdp.same_address(bound, "2001:db8::1"), bound)
        self.assertTrue(rdp.same_address("192.0.2.1", "::ffff:192.0.2.1"))


class DispatcherTests(unittest.TestCase):
    """The program itself, with stand-ins for the web server and the computers."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name) / "state.json"
        self.kinds = {"new": rdp.NLA_PLUS, "old": rdp.TLS}
        self.seen = []
        computers = {name: self.listen(self.computer(kind)) for name, kind in self.kinds.items()}
        inner = {name: self.listen(self.computer(kind, True)) for name, kind in self.kinds.items()}
        self.ports = {1: inner["new"], 2: inner["old"]}
        self.write([
            {"id": index, "frontend_id": 5, "backend_id": index, "match_value": f"{name}.Example.com", "priority": index}
            for index, name in ((1, "new"), (2, "old"))
        ], [
            {"backend_id": index, "name": "main", "address": "127.0.0.1", "port": computers[name], "enabled": True}
            for index, name in ((1, "new"), (2, "old"))
        ])
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(5)
        self.addCleanup(receiver.close)
        self.log = receiver
        for name, value in {"LOG": receiver.getsockname(), "rule_port": self.ports.get}.items():
            replaced = patch.object(rdp, name, value)
            replaced.start()
            self.addCleanup(replaced.stop)
        listener = socket.create_server(("127.0.0.1", 0))
        self.address = listener.getsockname()
        loop = asyncio.new_event_loop()
        dispatcher = self.dispatcher = rdp.Dispatcher(self.state)
        task = loop.create_task(dispatcher.run(listener, None))
        thread = threading.Thread(target=self.run_loop, args=(loop, task), daemon=True)
        thread.start()

        def stop():
            loop.call_soon_threadsafe(task.cancel)
            thread.join(5)
            listener.close()
            dispatcher.log.close()

        self.addCleanup(stop)

    @staticmethod
    def run_loop(loop, task):
        try:
            loop.run_until_complete(task)
        except asyncio.CancelledError:
            pass
        loop.close()

    def write(self, rules, servers=None, networks="", engine="haproxy", default=None):
        self.servers = servers or self.servers
        self.state.write_text(json.dumps({"tables": {
            "backends": [{"id": 1, "name": "rdp-new", "allow_networks": networks}, {"id": 2, "name": "rdp-old"}], "servers": self.servers,
            "frontends": [{"id": 5, "name": "front-rdp", "enabled": True, "rdp": True, "bind_address": "*",
                           "bind_port": 3389, "default_backend_id": default}],
            "routing_rules": rules, "global_config": [{"key": "engine", "value": engine}],
        }}))

    def listen(self, handle) -> int:
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def loop():
            while True:
                try:
                    connection = listener.accept()[0]
                except OSError:
                    return
                with connection:
                    connection.settimeout(5)
                    try:
                        handle(connection)
                    except OSError:
                        pass

        threading.Thread(target=loop, daemon=True).start()
        return listener.getsockname()[1]

    def computer(self, kind: int, announced: bool = False):
        def handle(connection):
            stream = connection.makefile("rb")
            line = stream.readline().decode().strip() if announced else ""
            head = stream.read(4)
            first = head + stream.read(head[3] - 4)
            chosen = rdp.offer(kind, rdp.read_request(first)[0])
            connection.sendall(rdp.answer(chosen, 0x1F))
            record = stream.read(5)
            if record:
                hello = record + stream.read(int.from_bytes(record[3:5], "big"))
                self.seen.append((line, first, hello))
                connection.sendall(f"hello from {kind}".encode())

        return handle

    def visit(self, name, wanted=rdp.EVERYTHING, pieces=1, line=LINE) -> tuple[int, bytes, dict]:
        first, hello = rdp.request(wanted), greeting(name)
        with socket.create_connection(self.address, 5) as client:
            client.sendall(b"PROXY TCP4 203.0.113.7 192.0.2.1 50000 3389\r\n" + first)
            found = rdp.read_answer(client.recv(100))
            size = len(hello) // pieces + 1
            for start in range(0, len(hello), size):
                client.sendall(hello[start:start + size])
            try:
                answer = client.recv(100)
            except OSError:
                answer = b""
        value = accesslog.parse_line(self.log.recv(4000).decode())
        if answer:
            self.assertEqual(self.seen.pop(), (line, first, hello))
        return found[0], answer, value

    def test_the_name_decides(self):
        chosen, answer, entry = self.visit("new.example.com", pieces=5)
        self.assertEqual((chosen, answer), (8, b"hello from 8"))
        self.assertEqual((entry["type"], entry["ip"], entry["fe"], entry["be"], entry["srv"], entry["host"], entry["term"]),
                         ("rdp", "203.0.113.7", "front-rdp", "rdp-new", "main", "new.example.com", ""))
        self.assertGreater(entry["in"], 100)
        self.assertEqual(self.visit("new.example.com", wanted=3)[:2], (2, b"hello from 8"))

    def test_computers_of_different_kinds(self):
        # Nobody can know which one is meant, so the second attempt has to work at the latest.
        self.visit("old.example.com")
        self.assertEqual(self.visit("old.example.com")[:2], (1, b"hello from 1"))
        self.visit("new.example.com")
        self.assertEqual(self.visit("new.example.com")[:2], (8, b"hello from 8"))

    def test_the_computer_for_everything_else_may_differ_too(self):
        with patch.object(rdp, "default_port", lambda _identifier: self.ports[2]):
            self.write([
                {"id": 1, "frontend_id": 5, "backend_id": 1, "match_value": "new.example.com", "priority": 0},
            ], default=2)
            self.assertEqual(self.visit(None)[1], b"")
            self.assertEqual(self.visit(None)[:2], (1, b"hello from 1"))

    def test_meaningless_bits_are_not_remembered(self):
        for bit in range(8, 14):
            self.assertEqual(self.visit("new.example.com", wanted=rdp.EVERYTHING | 1 << bit)[1], b"hello from 8")
        self.assertEqual(len(self.dispatcher.chosen), 1)

    def test_unknown_names_and_new_rules(self):
        _chosen, answer, entry = self.visit("other.example.com")
        self.assertEqual((answer, entry["host"], entry["be"], entry["term"]),
                         (b"", "other.example.com", "front-rdp", "no rule for this name"))
        self.assertEqual(self.visit(None)[2]["term"], "the client gave no name")
        self.write([{"id": 1, "frontend_id": 5, "backend_id": 1, "match_value": "other.example.com", "priority": 0}])
        self.assertEqual(self.visit("other.example.com")[1], b"hello from 8")
        self.assertEqual(self.visit("new.example.com")[1], b"")

    def test_networks(self):
        rules = [{"id": 1, "frontend_id": 5, "backend_id": 1, "match_value": "new.example.com", "priority": 0}]
        self.write(rules, networks="192.168.0.0/16 2001:db8::/32")
        self.assertEqual(self.visit("new.example.com")[2]["term"], "this network may not enter")
        self.write(rules, networks="203.0.113.0/24")
        self.assertEqual(self.visit("new.example.com")[1], b"hello from 8")

    def test_caddy_gets_no_proxy_line(self):
        self.ports[1] = self.listen(self.computer(rdp.NLA_PLUS))
        self.write([{"id": 1, "frontend_id": 5, "backend_id": 1, "match_value": "new.example.com", "priority": 0}],
                   engine="caddy")
        self.assertEqual(self.visit("new.example.com", line="")[1], b"hello from 8")

    def test_other_programs_are_turned_away(self):
        for sent in (b"GET / HTTP/1.1\r\n\r\n" + bytes(40), b"PROXY TCP4 203.0.113.7 192.0.2.1 50000 3389\r\n\x16\x03\x01\x02\x00" + bytes(40)):
            with socket.create_connection(self.address, 5) as client:
                client.sendall(sent)
                try:
                    self.assertEqual(client.recv(100), b"")
                except ConnectionResetError:
                    pass


class EntryTests(DatagramFixture):
    def publish(self, name="pc.example.com", address="10.0.0.20", **values):
        return services.publish_computer(schemas.ComputerPublish(hostname=name, address=address, **values), self.db)

    def test_computers_share_an_entry(self):
        first = self.publish("PC.example.com")
        second = self.publish("server.example.com", "10.0.0.30", allow_networks="192.168.0.0/16")
        self.assertEqual((first["name"], second["name"]), ("rdp-pc", "rdp-server"))
        self.assertEqual(first["frontend_id"], second["frontend_id"])
        entry = self.db.get(models.Frontend, first["frontend_id"])
        self.assertEqual([rule.match_value for rule in entry.routing_rules], ["pc.example.com", "server.example.com"])
        with self.assertRaises(HTTPException):
            self.publish()
        self.assertEqual(self.publish("pc.example.org")["name"], "rdp-pc-2")
        with self.assertRaises(ValidationError):
            schemas.ComputerPublish(hostname="", address="10.0.0.1")

    def test_an_ordinary_entry_learns_names(self):
        desk = self.backend("desk")
        desk.mode = "tcp"
        entry = models.Frontend(
            name="desk-in", bind_address="*", bind_port=3389, mode="tcp", ssl_enabled=True, default_backend_id=desk.id,
        )
        self.db.add(entry)
        self.db.commit()
        with self.assertRaises(HTTPException):
            self.publish()
        self.assertEqual(self.publish(convert=True)["frontend_id"], entry.id)
        self.db.refresh(entry)
        self.assertEqual((entry.rdp, entry.ssl_enabled, entry.default_backend_id), (True, False, desk.id))
        self.assertIn("name pc.example.com", haproxy.generate_config(self.db))

    def test_all_servers_get_the_same_ways(self):
        self.publish()
        self.publish("server.example.com", "10.0.0.30", allow_networks="192.168.0.0/16")
        entry = self.db.query(models.Frontend).filter_by(rdp=True).one()
        ports = [port for port, _name, _backend in topology.rdp_ways(entry)]
        for engine in ("haproxy", "nginx", "caddy"):
            config = engines.generate(self.db, engine)
            sockets = helper.needed_sockets(engine, config)
            self.assertLess({("tcp", "", 3389), *(("tcp", "127.0.0.1", port) for port in ports)}, sockets, engine)
            self.assertIn("127.0.0.1:8406", config)
        helper.check_policy(engines.generate(self.db, "haproxy"))
        helper.check_nginx_policy(engines.generate(self.db, "nginx"))
        helper.check_caddy_policy(engines.generate(self.db, "caddy"))

    def test_importing_brings_the_entry_back(self):
        self.publish()
        self.publish("server.example.com", "10.0.0.30")
        config = engines.generate(self.db, "haproxy")
        parsed = config_parser.parse_haproxy_config(config)
        entry = next(item for item in parsed["frontends"] if item["name"] == "front-rdp")
        self.assertTrue(entry["rdp"])
        self.assertEqual(entry["extra_config"], "")
        self.assertEqual([(rule["rule_type"], rule["match_value"], rule["backend_name"]) for rule in entry["routing_rules"]],
                         [("sni", "pc.example.com", "rdp-pc"), ("sni", "server.example.com", "rdp-server")])
        self.assertEqual({item["extra_config"] for item in parsed["backends"] if item["name"].startswith("rdp-")}, {""})

    def test_mistakes_are_refused(self):
        form = {"name": "desk", "bind_port": 3389, "mode": "tcp", "rdp": True, "ssl_enabled": True}
        self.assertFalse(schemas.FrontendCreate(**form).ssl_enabled)
        self.assertFalse(schemas.FrontendCreate(**{**form, "mode": "http", "ssl_enabled": False}).rdp)
        created = self.publish()
        backend = self.db.get(models.Backend, created["id"])
        backend.ssl_to_backend = True
        with self.assertRaisesRegex(ValueError, "encrypt by themselves"):
            haproxy.generate_config(self.db)
        backend.ssl_to_backend = False
        rule = self.db.query(models.RoutingRule).filter_by(backend_id=backend.id).one()
        self.web.bind_port = rdp.rule_port(rule.id)
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "is needed by 'front-rdp'"):
            haproxy.generate_config(self.db)

    def test_route_check(self):
        self.publish()
        result = trace.trace(self.db, "rdp://pc.example.com", live=False)
        self.assertEqual((result["outcome"], result["backend"]["name"]), ("backend", "rdp-pc"))
        self.assertEqual(trace.trace(self.db, "rdp://other.example.com", live=False)["outcome"], "refused")
        self.assertEqual(trace.trace(self.db, "tcp://pc.example.com:3389", live=False)["steps"][-1]["code"], "only_rdp")
        self.assertEqual(trace.trace(self.db, "rdp://shop.example.com:80", live=False)["steps"][-1]["code"], "not_rdp")

    def test_the_way_inside_is_not_logged_twice(self):
        for front, back in (("front-rdp", "rpm_rdp_to_3/dispatcher"), ("rpm_rdp_3", "rdp-pc/main")):
            self.assertIsNone(accesslog.parse_line(
                f"192.0.2.9:5000 [23/Dec/2026:10:00:00.000] {front} {back} 1/0/60000 900 -- 1/1/0/0/0 0/0"
            ))
        tables = {"frontends": [{"id": 3, "bind_port": 3389, "rdp": True, "enabled": True, "mode": "tcp", "name": "front-rdp"}],
                  "routing_rules": [{"id": 7, "frontend_id": 3}]}
        with patch.object(logs.applied, "tables", return_value=tables):
            for port in (3389, 21007):
                line = json.dumps({"logger": "layer4", "msg": "connection stats", "remote": "192.0.2.9:5000",
                                   "local": f"192.0.2.1:{port}", "network": "tcp", "duration": 1})
                self.assertIsNone(logs.parse(line))


if __name__ == "__main__":
    unittest.main()
