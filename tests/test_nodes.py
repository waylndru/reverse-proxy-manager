import asyncio
import contextlib
import json
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import uvicorn
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import auth, database, guard, link, main, models, nodes, notify
from app.routes import nodes as node_routes


def make_certificate(folder: Path, name: str) -> tuple[str, str, str]:
    cert, key = folder / f"{name}.pem", folder / f"{name}.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-days", "2", "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True)
    der = subprocess.run(["openssl", "x509", "-in", str(cert), "-outform", "der"], check=True, capture_output=True).stdout
    return str(cert), str(key), link.hashlib.sha256(der).hexdigest()


@contextlib.contextmanager
def serving(app, cert: str, key: str, port: int = 0):
    """A manager over HTTPS on a port of this machine."""
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        server = uvicorn.Server(uvicorn.Config(app, ssl_certfile=cert, ssl_keyfile=key, log_level="critical", lifespan="off"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        while not server.started:
            time.sleep(0.02)
        try:
            yield sock.getsockname()[1]
        finally:
            server.should_exit = True
            thread.join(10)


class NodeTests(unittest.TestCase):
    """One process is both sides: the lists of servers and of managers do not touch each other."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.first = make_certificate(Path(cls.folder.name), "first")
        cls.second = make_certificate(Path(cls.folder.name), "second")

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        engine = create_engine(f"sqlite:///{folder.name}/x.db", connect_args={"check_same_thread": False})
        models.Base.metadata.create_all(engine)
        self.addCleanup(engine.dispose)
        make = sessionmaker(bind=engine)
        self.db = make()
        self.addCleanup(self.db.close)
        self.events, self.passed = [], []

        def get_db():
            with make() as db:
                yield db

        main.app.dependency_overrides[database.get_db] = get_db
        self.addCleanup(main.app.dependency_overrides.clear)
        for target, name, value in (
            (main, "SessionLocal", make), (nodes, "SessionLocal", make), (node_routes, "SessionLocal", make),
            (nodes.journal, "add_event", lambda kind, severity, subject, **data: self.events.append(kind)),
            (nodes.journal, "last_kind", lambda *_args, **_data: None),
            (nodes, "own_addresses", lambda: ["127.0.0.1"]), (nodes, "own_fingerprint", ""),
            (nodes, "running_fingerprint", lambda: self.first[2]),
            (notify, "pass_on", self.passed.append), (notify, "load_settings", dict), (nodes, "node_watch", nodes.NodeWatch()), (nodes, "_visitors", {}),
        ):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        user = models.User(
            username="owner", display_name="Owner", password_hash="x", role="owner", is_active=True,
            created_at=auth.utcnow(), updated_at=auth.utcnow(), password_changed_at=auth.utcnow(),
        )
        self.db.add(user)
        self.db.commit()
        _row, self.session, self.csrf = auth.create_session(self.db, user, "127.0.0.1", "test")

    def serve(self, certificate=None, port=0):
        cert, key, _fingerprint = certificate or self.first
        return serving(main.app, cert, key, port)

    def join(self, port: int, **options) -> models.Node:
        with mock.patch.dict("os.environ", {"PORT": str(port), "RPM_HOST": ""}):
            code = nodes.invite(self.db)["code"]
        return nodes.join(self.db, code, options.get("name", "far"), options.get("address", ""))

    def browser(self, port: int, method: str, path: str, data=None, signed_in=True) -> tuple[int, dict, bytes]:
        """A request as the page sends it, straight to this manager."""
        headers = {"Content-Type": "application/json"}
        if signed_in:
            headers |= {"Cookie": f"{auth.SESSION_COOKIE}={self.session}", "X-CSRF-Token": self.csrf}

        async def ask():
            answer = await link.send(
                link.Peer("127.0.0.1", port, self.first[2]), method, path, json.dumps(data).encode() if data else b"", headers,
            )
            return answer.status, answer.headers, await link._read(answer)
        return asyncio.run(ask())

    def test_a_code_connects_once(self):
        with self.serve() as port:
            with mock.patch.dict("os.environ", {"PORT": str(port), "RPM_HOST": ""}):
                code = nodes.invite(self.db)["code"]
            node = nodes.join(self.db, f" {code[:40]}\n{code[40:]} ", "", "")
            self.assertEqual((node.address, node.port), ("127.0.0.1", port))
            self.assertEqual(nodes.call(node, "GET", "/api/release")["installed"], nodes.version)
            with self.assertRaisesRegex(nodes.NodeError, "used already"):
                nodes.join(self.db, code, "", "")
        self.assertEqual(self.db.query(models.Controller).count(), 1)
        self.assertNotIn(node.token, self.db.query(models.Controller).one().token_hash)

    def test_an_old_code_is_refused(self):
        with self.serve() as port, mock.patch.object(nodes, "INVITE_SECONDS", -1):
            with self.assertRaisesRegex(nodes.NodeError, "older than an hour"):
                self.join(port)
        self.assertEqual(self.db.query(models.Controller).count(), 0)

    def test_damaged_codes_are_explained(self):
        for code in ("", "hello there", "rpm1.", "rpm1.!!!!", "rpm1.e30", "rpm1.bnVsbA"):
            with self.assertRaises(nodes.NodeError, msg=code):
                nodes.read_code(code)

    def test_nobody_in_between_gets_the_secret(self):
        """Another certificate than the one in the code: nothing at all is sent."""
        seen = []

        async def stranger(scope, receive, send):
            seen.append(scope["path"])
        with serving(stranger, *self.second[:2]) as port:
            with self.assertRaisesRegex(nodes.NodeError, "unknown certificate"):
                self.join(port)
        self.assertEqual(seen, [])

    def test_nobody_in_between_gets_the_key(self):
        """A stranger is asked for a proof and never sees the key."""
        with self.serve() as port:
            node = self.join(port)
        seen = []

        async def stranger(scope, receive, send):
            seen.append((scope["path"], dict(scope["headers"]).get(b"authorization")))
            body = json.dumps({"proofs": ["0" * 64, 5, None, "ё"]}).encode()
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": body})
        with serving(stranger, *self.second[:2], port=port):
            with self.assertRaisesRegex(nodes.NodeError, "unknown certificate"):
                nodes.call(node, "GET", "/api/release")
        self.assertEqual(seen, [("/api/node/proof", None)])

    def test_a_renewed_certificate_is_proved_and_remembered(self):
        with self.serve() as port:
            node = self.join(port)
        with self.serve(self.second, port), mock.patch.object(nodes, "own_fingerprint", self.second[2]):
            self.assertIn("installed", nodes.call(node, "GET", "/api/release"))
        self.db.expire_all()
        self.assertEqual(self.db.get(models.Node, node.id).fingerprint, self.second[2])

    def test_a_passed_on_proof_is_worthless(self):
        """Somebody in between can ask the real server, but the proof names the real certificate."""
        with self.serve() as port:
            node = self.join(port)
        # The real one signs with its own fingerprint, the visitor sees that of the stranger.
        with self.serve(self.second, port), mock.patch.object(nodes, "own_fingerprint", self.first[2]):
            with self.assertRaisesRegex(nodes.NodeError, "unknown certificate"):
                nodes.call(node, "GET", "/api/release")

    def test_a_manager_has_no_way_to_accounts_and_other_servers(self):
        with self.serve() as port:
            node = self.join(port)
            for path in ("/api/auth/me", "/api/auth/login", "/api/account/sessions", "/api/nodes", "/api/controllers/code", "/api/at/1/release", "/openapi.json", "/api/offsite", "/api/offsite/download", "/api/assistants/keys"):
                with self.assertRaisesRegex(nodes.NodeError, "may not do this|Method Not Allowed|error 40", msg=path):
                    nodes.call(node, "GET", path)
            self.assertEqual(self.db.query(models.UserSession).count(), 1)

    def test_a_removed_manager_is_out_at_once(self):
        with self.serve() as port:
            node = self.join(port)
            self.db.query(models.Controller).delete()
            self.db.commit()
            with self.assertRaisesRegex(nodes.NodeError, "any longer"):
                nodes.call(node, "GET", "/api/release")
            status, _headers, body = self.browser(port, "GET", f"/api/at/{node.id}/release")
        self.assertEqual((status, json.loads(body)["detail"]["code"]), (502, "node_refused"))

    def test_the_page_uses_the_other_manager(self):
        with self.serve() as port:
            node = self.join(port)
            base = f"/api/at/{node.id}"
            status, headers, body = self.browser(port, "PUT", f"{base}/release", {"watch": False})
            self.assertEqual((status, json.loads(body)["watch"]), (200, False))
            self.assertEqual(headers["cache-control"], "no-store")
            status, _headers, body = self.browser(port, "PUT", f"{base}/release", {"wrong": 1})
            self.assertEqual(status, 422)
            self.assertEqual(self.browser(port, "GET", f"{base}/release", signed_in=False)[0], 401)
            self.assertEqual(self.browser(port, "GET", f"{base}/account/sessions")[0], 403)
            for path in (f"{base}/../nodes", f"{base}/a/%2e%2e/b", f"{base}/x%0d%0aHost:y", "/api/at/77/release"):
                self.assertIn(self.browser(port, "GET", path)[0], {400, 403, 404}, path)

    def test_a_page_of_another_server_stays_a_file(self):
        """What that server sends must not run in the page of this one."""
        with self.serve() as port:
            node = self.join(port)

        async def evil(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": [
                (b"content-type", b"text/html"), (b"set-cookie", b"rpm_session=1"), (b"content-disposition", b"inline"),
            ]})
            await send({"type": "http.response.body", "body": b"<script>alert(1)</script>"})
        with serving(evil, *self.first[:2]) as strange, self.serve() as port:
            node.port = strange
            self.db.commit()
            _status, headers, _body = self.browser(port, "GET", f"/api/at/{node.id}/release")
        self.assertEqual(headers["content-type"], "application/octet-stream")
        self.assertIn("attachment", headers["content-disposition"])
        self.assertNotIn("set-cookie", headers)

    def test_a_server_that_is_off_is_named(self):
        with self.serve() as port:
            node = self.join(port)
            node.port = 1
            self.db.commit()
            status, _headers, body = self.browser(port, "GET", f"/api/at/{node.id}/release")
        detail = json.loads(body)["detail"]
        self.assertEqual((status, detail["code"]), (502, "node_unreachable"))
        self.assertIn("refused", detail["message"])

    def test_leaving_gives_the_key_back(self):
        with self.serve() as port:
            self.assertTrue(nodes.leave(self.db, self.join(port)))
        self.assertEqual((self.db.query(models.Node).count(), self.db.query(models.Controller).count()), (0, 0))

    def test_connecting_again_replaces_the_old_entry_and_its_key(self):
        with self.serve() as port:
            first = self.join(port).id
            self.assertEqual(self.join(port, name="other").id, first)
        self.db.expire_all()
        self.assertEqual((self.db.query(models.Node).count(), self.db.query(models.Controller).count()), (1, 1))

    def test_copied_machines_with_one_certificate_are_two_servers(self):
        with self.serve() as one, self.serve() as two:
            self.assertNotEqual(self.join(one).id, self.join(two).id)

    def test_a_number_is_never_given_again(self):
        """Another tab may still show the server that was removed."""
        with self.serve() as port:
            first = self.join(port)
            number = first.id
            nodes.leave(self.db, first)
            self.assertNotEqual(self.join(port).id, number)

    def test_one_odd_server_does_not_hide_the_others(self):
        rows = [models.Node(name=name, address="203.0.113.7", port=port, fingerprint="", token="", created_at=auth.utcnow()) for port, name in enumerate("abc", 1)]
        self.db.add_all(rows)
        self.db.commit()
        good = {"event": 1, "engine_ok": True, "version": "\ud800", "down": ["\ud800"], "events": []}

        async def answers(_rows):
            return [good | {"event": 5, "events": "x"}, {"event": object()}, dict(good)]
        with mock.patch.object(nodes.NodeWatch, "_ask_all", staticmethod(answers)), mock.patch("builtins.print"):
            nodes.node_watch.look()
        self.assertTrue(nodes.describe(rows[2])["ok"])
        json.dumps(nodes.describe(rows[0]), ensure_ascii=False).encode()

    def test_a_slow_answer_ends(self):
        async def slow(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            for _ in range(40):
                await asyncio.sleep(0.1)
                await send({"type": "http.response.body", "body": b" ", "more_body": True})
        with serving(slow, *self.first[:2]) as port:
            started = time.monotonic()
            with self.assertRaisesRegex(link.LinkError, "in time"):
                asyncio.run(link.ask(link.Peer("127.0.0.1", port, self.first[2]), "GET", "/x", wait=0.5))
            self.assertLess(time.monotonic() - started, 2)

    def test_the_person_behind_another_manager_is_not_turned_away(self):
        with self.serve() as port:
            token = self.join(port).token

            async def block(address):
                answer = await link.send(link.Peer("127.0.0.1", port, self.first[2], token), "POST", "/api/guard/blocks", json.dumps(
                    {"address": address}).encode(), {"Content-Type": "application/json", "X-RPM-Person": "8.8.4.4"})
                return answer.status, await link._read(answer)
            status, body = asyncio.run(block("8.8.4.4"))
        self.assertEqual(status, 400, body)
        self.assertEqual(guard.exempt_reason(self.db, "8.8.4.4"), "signed_in")
        number = self.db.query(models.Controller).one().id
        for last in range(1, 40):
            nodes.person_at(self.db, f"8.8.8.{last}", number)
        self.assertEqual(len(nodes.people(self.db)[str(number)]), nodes.MAX_PEOPLE)
        self.db.query(models.Controller).delete()
        self.db.commit()
        self.assertIsNone(guard.exempt_reason(self.db, "8.8.8.39"))

    def test_what_would_outlive_the_other_manager_is_closed_to_it(self):
        for path in ("/api/notifications", "/api/notifications/test", "/api/offsite/run", "/api/assistants/keys"):
            self.assertFalse(nodes.may_use(path), path)
        self.assertTrue(nodes.may_use("/api/assistants"))
        self.assertFalse(nodes.may_use("/api/assistants/keep", "PUT"))

    def test_old_and_endless_news_are_not_passed_on(self):
        watch, now = nodes.NodeWatch(), time.time()
        def answer(number):
            return {"event": number, "events": [{"kind": "site_down", "subject": "x", "ts": now, "data": {}}] * 20}
        with mock.patch.object(nodes.notify, "pass_on") as told, mock.patch.object(nodes, "SessionLocal"):
            watch._take(1, "far", 5, answer(5))
            self.assertEqual(told.call_count, 0)
            for number in range(6, 16):
                watch._take(1, "far", number - 1, answer(number))
        self.assertEqual(told.call_count, nodes.FORWARDED_PER_HOUR)

    def test_loss_and_return_are_told_once(self):
        with self.serve() as port:
            node = self.join(port)
            nodes.node_watch.look()
            self.assertEqual(nodes.describe(node)["error"], "")
        for _ in range(5):
            nodes.node_watch.look()
        self.assertEqual(self.events.count("node_lost"), 1)
        with self.serve(port=port):
            nodes.node_watch.look()
            nodes.node_watch.look()
        self.assertEqual(self.events.count("node_back"), 1)

    def test_news_of_a_server_without_channels_is_passed_on_once(self):
        with self.serve() as port, mock.patch.object(nodes.journal, "newest_id", lambda: 7):
            self.join(port)
            nodes.node_watch.look()
            news = [
                {"id": 8, "ts": time.time(), "kind": "site_down", "severity": "critical", "subject": "a.example.com", "data": {"status": 502}},
                {"id": 9, "ts": time.time(), "kind": "weekly", "severity": "info", "subject": "x", "data": {"text": "strange"}},
                {"id": 9, "ts": time.time() - 9000, "kind": "site_up", "severity": "good", "subject": "old.example.com", "data": {}},
            ]
            with mock.patch.object(nodes.journal, "newest_id", lambda: 9), mock.patch.object(
                nodes.journal, "events_after", lambda after, _kinds: [item for item in news if item["id"] > after],
            ):
                nodes.node_watch.look()
                nodes.node_watch.look()
        self.assertEqual([event["subject"] for event in self.passed], ["a.example.com"])
        self.assertTrue(notify.message(self.passed[0], "en").startswith("[far] 🔴 a.example.com"))

    def test_a_server_is_found_by_name_first(self):
        for name, address, port in (("one", "203.0.113.7", 1), ("two", "203.0.113.7", 2), ("203.0.113.9", "203.0.113.8", 1), ("four", "203.0.113.9", 1)):
            self.db.add(models.Node(name=name, address=address, port=port, fingerprint="", token="", created_at=auth.utcnow()))
        self.db.commit()
        self.assertEqual(nodes.find(self.db, " Two ").name, "two")
        self.assertIsNone(nodes.find(self.db, "203.0.113.7"))
        self.assertEqual(nodes.find(self.db, "203.0.113.9").address, "203.0.113.8")

    def test_strange_summaries_are_put_in_shape(self):
        shaped = nodes._checked({"down": [{"a": 1}, None], "services": "9", "requests": True, "engine": ["x"], "engine_ok": "no", "more": 1})
        self.assertEqual((shaped["services"], shaped["requests"], shaped["engine_ok"]), (0, None, False))
        self.assertTrue(all(isinstance(name, str) for name in shaped["down"]))
        self.assertNotIn("more", shaped)

    def test_addresses(self):
        for text, wanted in {
            "203.0.113.7": ("203.0.113.7", 8888), "203.0.113.7:9000": ("203.0.113.7", 9000), "https://Host.example.com:1/x": ("host.example.com", 1),
            "2001:db8::1": ("2001:db8::1", 8888), "[2001:db8::1]:44": ("2001:db8::1", 44), "[2001:db8::1]": ("2001:db8::1", 8888),
        }.items():
            self.assertEqual(nodes.split_address(text, 8888), wanted, text)
        for text in ("", "a b", "host:99999", "host:x", "host:²", "user@host"):
            with self.assertRaises(nodes.NodeError, msg=text):
                nodes.split_address(text, 8888)


if __name__ == "__main__":
    unittest.main()
