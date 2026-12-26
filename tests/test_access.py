import json
import time
import unittest
from collections import deque
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

from app import auth, bot, discovery, engines, guard, journal, models, nodes, notify, offsite, passes, portal, protection, qr, storage, totp, watch


class DatabaseFixture(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        self.addCleanup(self.engine.dispose)
        models.Base.metadata.create_all(self.engine)
        self.db = Session(self.engine)
        self.addCleanup(self.db.close)

    def setting(self, key, value):
        self.db.add(models.GlobalConfig(key=key, value=value))
        self.db.commit()


class SecondFactorTests(DatabaseFixture):
    SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    def test_codes_match_the_standard(self):
        for moment, code in ((59, "287082"), (1111111109, "081804"), (20000000000, "353130")):
            self.assertEqual(totp.code_at(self.SECRET, moment // 30), code)

    def test_a_code_works_once_and_recovery_codes_are_spent(self):
        codes, stored = totp.new_recovery_codes()
        user = models.User(totp_secret=self.SECRET, totp_last_step=0, recovery_codes=stored)
        current = totp.code_at(self.SECRET, int(time.time()) // 30)
        self.assertEqual(totp.verify(user, current), "code")
        self.assertIsNone(totp.verify(user, current))
        self.assertEqual(totp.verify(user, codes[0].upper()), "recovery")
        self.assertIsNone(totp.verify(user, codes[0]))
        self.assertIsNone(totp.verify(user, "".join(chr(0x660 + int(digit)) for digit in current)))
        self.assertIsNone(totp.matching_step(self.SECRET, "\u0661" * 6))
        self.assertEqual(len(json.loads(user.recovery_codes)), 7)

    def test_sign_in_needs_the_code_and_wrong_codes_are_throttled(self):
        now = auth.utcnow()
        self.db.add(models.User(
            username="owner", display_name="Owner", password_hash=auth.hash_password("Right-pass1!"),
            created_at=now, updated_at=now, password_changed_at=now, totp_secret=self.SECRET,
        ))
        self.db.commit()
        with self.assertRaises(auth.SecondFactorRequired):
            auth.authenticate_password(self.db, "owner", "Right-pass1!", "192.0.2.1")
        for _ in range(5):
            with self.assertRaises(auth.SecondFactorRequired):
                auth.authenticate_password(self.db, "owner", "Right-pass1!", "192.0.2.1", code="000000x")
        self.assertIsNotNone(auth.active_lock_until(self.db, "192.0.2.1"))
        code = totp.code_at(self.SECRET, int(time.time()) // 30)
        self.assertIsNotNone(
            auth.authenticate_password(self.db, "owner", "Right-pass1!", "192.0.2.2", code=code)
        )

    def test_qr_code_has_the_expected_shape(self):
        grid = qr.matrix(totp.address(self.SECRET, "owner"))
        self.assertEqual(len(grid) % 4, 1)
        self.assertEqual(grid[0][:8], [1] * 7 + [0])


class GuardTests(DatabaseFixture):
    def test_guesses_among_good_requests_are_noticed_and_honest_visitors_are_not(self):
        def told(*requests, times=300, every=0.5):
            watch, found = guard.Guard(), []
            watch._act = lambda *args: found.append(args[1])
            for number in range(times):
                for method, path, status in requests:
                    watch.observe({"type": "http", "ip": "203.0.113.9", "status": status, "srv": "one", "ts": 1000 + number * every,
                                   "host": "a.example.com", "path": path, "fe": "web", "method": method})
            time.sleep(0.05)
            return found[:1]
        self.assertEqual(told(("POST", "/login", 401), ("GET", "/login", 200)), ["passwords"])
        self.assertEqual(told(("GET", "/private", 401), ("GET", "/public", 200), times=500), ["passwords"])
        self.assertEqual(told(("GET", "/private", 401), ("GET", "/private", 200)), [])
        self.assertEqual(told(("GET", "/socket", 401), ("GET", "/socket", 101)), [])
        self.assertEqual(told(("GET", "/api/me", 401), ("GET", "/", 200), ("GET", "/style.css", 200), every=5), [])

    def judge(self, entries):
        now = 1_000_000.0
        return guard.Guard._judge(deque((now, *entry) for entry in entries), now)

    def test_scanners_are_recognised(self):
        probes = [(True, 404, f"a{path}", True) for path in ("/.env", "/wp-login.php", "/.git/config")]
        self.assertEqual(self.judge(probes)[0], "scanner")
        self.assertIsNone(self.judge(probes + [(False, 200, "a/", False)] * 5))
        self.assertIsNone(self.judge([(True, 404, "a/favicon.ico", False)] * 200))
        self.assertEqual(self.judge([(True, 404, f"a/{n}", False) for n in range(30)])[0], "guessing")
        self.assertEqual(self.judge([(True, 401, "a/", False)] * 60)[0], "passwords")

    def test_only_suspicious_paths_count_as_probes(self):
        for path in ("/.env", "/wp-admin/setup.php", "/vendor/phpunit/x", "/backup.sql", "<BADREQ>"):
            self.assertRegex(path, guard.PROBE_RE)
        for path in ("/", "/index.php/apps/files", "/api/config", "/setup", "/settings/environment"):
            self.assertNotRegex(path, guard.PROBE_RE)

    def test_local_allowed_and_signed_in_clients_are_exempt(self):
        self.assertEqual(guard.exempt_reason(self.db, "192.168.1.5"), "local")
        self.assertIsNone(guard.exempt_reason(self.db, "8.8.8.8"))
        self.db.add(models.AppSetting(key="guard_allow", value="8.8.8.0/24"))
        self.db.commit()
        self.assertEqual(guard.exempt_reason(self.db, "8.8.8.8"), "allowed")

    def test_blocks_grow_and_ipv6_clients_are_networks(self):
        with patch.object(guard.runtime, "update") as update, patch.object(guard.journal, "add_event"):
            lengths = []
            for _ in range(4):
                row = guard.block(self.db, "8.8.4.4", reason="scanner")
                lengths.append(row.until - row.created_at)
            self.assertEqual(lengths, [*guard.LENGTHS, guard.LENGTHS[-1]])
            update.assert_called_with(protection.BLOCKED_TABLE, add=["::ffff:8.8.4.4"])
            self.assertIsNone(guard.block(self.db, "8.8.4.4", reason="manual", automatic=False).until)
        self.assertEqual(guard.client_key("2001:db8:1:2:3::9"), "2001:db8:1:2::")
        self.assertEqual(guard.client_key("::ffff:8.8.4.4"), "8.8.4.4")


class PortalTests(DatabaseFixture):
    def setUp(self):
        super().setUp()
        self.setting("portal_host", "login.example.com")
        self.setting("portal_domain", "example.com")
        self.setting("status_host", "status.example.com")
        now = auth.utcnow()
        self.db.add(models.PortalUser(
            username="anna", display_name="Anna <b>", password_hash=auth.hash_password("Right-pass1!"), created_at=now,
        ))
        frontend = models.Frontend(name="web", bind_address="*", bind_port=443, mode="http", enabled=True, ssl_enabled=True)
        for name, users in (("photos", ""), ("private", "bob")):
            backend = models.Backend(name=name, mode="http", enabled=True, sso=True, sso_users=users, status_page=name == "photos")
            frontend.routing_rules.append(models.RoutingRule(
                backend=backend, rule_type="host", match_value=f"{name}.example.com", match_host="", priority=0,
            ))
        self.db.add(frontend)
        self.db.commit()
        for target in (
            patch.object(portal, "SessionLocal", lambda: Session(self.engine)),
            patch.object(passes, "issue", lambda user, session, _seconds: "x." + passes._encode(json.dumps({"sid": session, "sub": user}).encode()) + ".y"),
            patch.object(portal.runtime, "update"),
        ):
            target.start()
            self.addCleanup(target.stop)
        self.client = TestClient(portal.app, base_url="https://login.example.com", follow_redirects=False)

    def sign_in(self, password="Right-pass1!", to="https://photos.example.com/a?b=1"):
        return self.client.post("/login", data={"username": "Anna", "password": password, "to": to},
                                headers={"X-Real-IP": "192.0.2.7"})

    def test_sign_in_returns_to_the_service_and_sign_out_revokes(self):
        response = self.sign_in()
        self.assertEqual((response.status_code, response.headers["location"]), (303, "https://photos.example.com/a?b=1"))
        cookie = response.headers["set-cookie"]
        for part in ("Domain=example.com", "HttpOnly", "Secure", "SameSite=lax"):
            self.assertIn(part, cookie)
        page = self.client.get("/")
        # With "no-referrer" browsers send "Origin: null" and signing in fails.
        self.assertEqual(page.headers["referrer-policy"], "same-origin")
        home = page.text
        self.assertIn("photos.example.com", home)
        self.assertNotIn("private.example.com", home)
        self.assertIn("Anna &lt;b&gt;", home)
        self.assertEqual(self.client.post("/logout", headers={"Origin": "https://evil.example"}).status_code, 403)
        self.client.post("/logout")
        self.assertEqual(self.db.query(models.RevokedPortalSession).count(), 1)
        self.assertIn("password", self.client.get("/").text)
        # Outlives the session, so the guard still knows that this address belongs to a visitor.
        self.assertEqual([row.ip_address for row in self.db.query(models.SecurityEvent).filter_by(event_type="portal_login")], ["192.0.2.7"])

    def test_a_remembered_password_does_not_wait_for_the_guesses_of_others(self):
        import base64
        import threading
        people = [{"username": "anna", "hash": "$6$x$y"}]
        header = "Basic " + base64.b64encode(b"anna:right").decode()
        self.addCleanup(portal._passwords.clear)
        with patch.object(protection, "verify_password", return_value=True):
            self.assertTrue(portal._password_matches(people, header))
        answers = []
        with portal._password_turn.of("192.0.2.1"):
            asking = threading.Thread(target=lambda: answers.append(portal._password_matches(people, header)), daemon=True)
            asking.start()
            asking.join(5)
            self.assertEqual(answers, [True])

    def test_a_name_nobody_has_is_checked_like_any_other(self):
        import base64
        people = [{"username": "anna", "hash": "$6$x$y"}]
        with patch.object(protection, "verify_password", return_value=True) as check:
            self.assertFalse(portal._password_matches(people, "Basic " + base64.b64encode(b"olga:any").decode()))
        check.assert_called_once()

    def test_a_signing_key_that_was_cut_short_is_repaired(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory, patch.object(passes, "KEY_DIR", Path(directory) / "portal"):
            private, public = passes.ensure_keys()
            keys = private.read_bytes(), public.read_bytes()
            self.assertEqual(private.stat().st_mode & 0o777, 0o600)
            for damage in (b"", keys[1][:100]):
                public.write_bytes(damage)
                passes.ensure_keys()
                self.assertEqual((private.read_bytes(), public.read_bytes()), keys)  # passes in use stay valid
            private.write_bytes(b"")
            passes.ensure_keys()
            self.assertNotEqual(public.read_bytes(), keys[1])
            self.assertEqual(passes._run("pkey", "-pubout", data=private.read_bytes()), public.read_bytes())
            self.assertEqual(sorted(path.name for path in private.parent.iterdir()), ["private.pem", "public.pem"])

    def test_wrong_passwords_lock_the_address(self):
        self.assertEqual([self.sign_in("bad").status_code for _ in range(6)], [401] * 4 + [429] * 2)
        self.assertIsNone(auth.active_lock_until(self.db, "192.0.2.7"))

    def test_only_addresses_of_the_domain_are_followed(self):
        settings = protection.Portal("login.example.com", "example.com", "")
        for bad in ("https://evil.com/", "http://a.example.com/", "https://example.com.evil.com/", "//evil.com",
                    "https://evil.com\\.example.com/", "https://a.example.com@evil.com/", "https://login.example.com/",
                    "javascript:alert(1)", "https://notexample.com/"):
            self.assertEqual(portal._target(settings, bad), "", bad)
        self.assertTrue(portal._target(settings, "https://a.b.example.com:8443/x?y=z"))

    def test_unanswered_loop_ends_with_an_explanation(self):
        self.sign_in()
        codes = [self.client.get("/", params={"to": "https://photos.example.com/"}).status_code for _ in range(3)]
        self.assertEqual(codes, [303, 303, 200])

    def test_every_page_links_to_the_source(self):
        # Section 13 of the license asks for it.
        link = f'href="{portal.SOURCE}"'
        self.assertIn(link, self.client.get("/").text)
        self.assertIn(link, self.client.get("https://status.example.com/").text)
        script = (portal.STATIC / "js" / "core.js").read_text()
        self.assertIn(f"export const SOURCE = '{portal.SOURCE}';", script)

    def test_status_page_and_foreign_hosts(self):
        portal._status_cache["until"] = 0
        with patch.object(portal.journal, "availability", return_value={}):
            page = self.client.get("https://status.example.com/").text
        self.assertIn("photos", page)
        self.assertNotIn("private", page)
        self.assertEqual(self.client.get("https://other.example.com/").status_code, 404)
        self.assertEqual(self.client.get("/_portal/..%2f..%2fapp%2fmain.py").status_code, 404)

    def test_service_rules_need_an_address_for_the_sign_in_page(self):
        backend = models.Backend(id=1, name="x", mode="http", sso=True, sso_users="anna", sso_open_paths="",
                                 allow_networks="", auth_users_json="[]")
        with self.assertRaises(ValueError):
            protection.rule_lines(backend, None)
        with patch.object(passes, "public_key_path", return_value="/k.pem"):
            text = "\n".join(protection.rule_lines(backend, protection.Portal("login.example.com", "example.com", "")))
        self.assertIn("jwt_verify(RS256,/k.pem)", text)
        self.assertLess(text.index("deny_status 401"), text.index("replace-header Cookie"))


class CopyTests(unittest.TestCase):
    def test_copies_survive_a_round_trip_and_refuse_tampering(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory) / "data"
            (data / "certs").mkdir(parents=True)
            (data / "certs" / "a.pem").write_text("secret key")
            connection = sqlite3.connect(data / "reverse_proxy_manager.db")
            for table in ("user_sessions", "portal_sessions", "backends"):
                connection.execute(f"CREATE TABLE {table} (id INTEGER)")
                connection.execute(f"INSERT INTO {table} VALUES (1)")
            connection.commit()
            connection.close()
            with patch.object(storage, "DATA_DIR", data), patch.object(engines.haproxy, "CONFIG", str(data / "none")):
                copy = offsite.create("a long passphrase")
                self.assertNotIn(b"secret key", copy)
                files = offsite.unpack(copy, "a long passphrase")
                self.assertEqual(files["data/certs/a.pem"], b"secret key")
                for wrong in ((copy, "another passphrase"), (copy[:-40], "a long passphrase"), (b"x", "y")):
                    with self.assertRaises(ValueError):
                        offsite.unpack(*wrong)
                (data / "certs" / "a.pem").unlink()
                offsite.restore_files(files)
                self.assertEqual((data / "certs" / "a.pem").read_text(), "secret key")
                connection = sqlite3.connect(data / "reverse_proxy_manager.db")
                counts = [connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("user_sessions", "backends")]
                connection.close()
                self.assertEqual(counts, [0, 1])


class WatchTests(DatabaseFixture):
    def run_checks(self, results):
        events = []
        item = {"host": "a.example.com", "port": 443, "address": "127.0.0.1", "tls": True, "backend": "a", "backend_id": None}
        site_watch = watch.SiteWatch()
        with (
            patch.object(watch, "SessionLocal", lambda: Session(self.engine)),
            patch.object(watch.collector, "snapshot", {"ok": True, "proxies": {"desk": {"backend": {"mode": "tcp"}, "servers": {}}}}),
            patch.object(watch.sitecheck, "targets", return_value=[item]),
            patch.object(watch.journal, "store_minute"),
            patch.object(watch.journal, "response_times", return_value={"slow": (900, 50, [100.0] * 30), "desk": (9000, 50, [100.0] * 30), "calm": (120, 50, [100.0] * 30)}),
            patch.object(watch.journal, "add_event", side_effect=lambda kind, *_a, **_k: events.append(kind)),
        ):
            for status in results:
                with patch.object(watch.sitecheck, "check_all", return_value={"a.example.com:443": {"status": status, "ms": 5, "error": None}}):
                    site_watch.check()
        return site_watch, events

    def test_one_failure_is_not_an_outage(self):
        self.assertEqual(self.run_checks([200, 502, 200])[1], [])

    def test_outage_is_announced_once_and_marks_the_service(self):
        site_watch, events = self.run_checks([200, 502, 502, 502])
        self.assertEqual(events, ["site_down"])
        self.assertEqual(site_watch.trouble["a"]["status"], 502)
        self.assertEqual(site_watch.trouble["slow"], {"kind": "slow", "ms": 900, "usual": 100})
        self.assertNotIn("calm", site_watch.trouble)
        self.assertNotIn("desk", site_watch.trouble)
        self.assertEqual(self.run_checks([502, 502, 200])[1], ["site_down", "site_up"])


class BotTests(DatabaseFixture):
    def test_only_the_configured_chat_is_answered(self):
        settings = {"notify_telegram_token": "1:x", "notify_telegram_chat": "42", "notify_language": "en"}
        with patch.object(bot, "call") as call, patch.object(bot, "SessionLocal", lambda: Session(self.engine)):
            bot.Bot().handle({"update_id": 1, "message": {"chat": {"id": 7}, "text": "/undo"}}, settings)
            call.assert_not_called()
            bot.Bot().handle({"update_id": 2, "message": {"chat": {"id": 42}, "text": "/help"}}, settings)
            self.assertIn("/status", call.call_args.args[2]["text"])

    def test_the_other_servers_have_a_line_each(self):
        with patch.object(bot, "status_text", return_value="fine"), patch.object(nodes.node_watch, "states", {}) as states:
            self.assertEqual(bot.answer(self.db, "/status", bot.TEXT["en"])[0], "fine")
            for number, name in enumerate(("a", "b", "c", "d", "e"), 1):
                self.db.add(models.Node(id=number, name=name, address="192.0.2.7", port=8888, fingerprint="f", token="t", created_at=auth.utcnow()))
            self.db.commit()
            states.update({
                1: {"ok": True, "summary": {"engine_ok": True, "down": []}},
                2: {"ok": True, "summary": {"engine_ok": True, "down": ["Wiki", "Shop", "Mail", "Chat"]}},
                3: {"ok": True, "summary": {"engine_ok": False, "down": 5}},
                4: {"ok": False, "summary": None, "error": "no answer in time"},
            })
            self.assertEqual(bot.answer(self.db, "/status", bot.TEXT["en"])[0].splitlines(), [
                "fine", "", "🟢 a: works", "🔴 b: not working: Wiki, Shop, Mail +1", "🔴 c: the web server does not respond",
                "🔴 d: cannot be reached", "⚪ e: not asked yet",
            ])
            self.assertIn("🔴 d: нет связи", bot.answer(self.db, "/status", bot.TEXT["ru"])[0])

    def test_maintenance_refuses_to_apply_foreign_changes(self):
        self.db.add(models.Backend(id=1, name="shop", mode="http", enabled=True))
        self.db.commit()
        with patch.object(bot.changes, "review", return_value={"dirty": True}), patch.object(bot.changes, "apply") as apply:
            reply, _ = bot.answer(self.db, "close 1", bot.TEXT["en"])
            self.assertEqual(reply, bot.TEXT["en"]["dirty"])
            apply.assert_not_called()

    def test_nobody_prepares_anything_while_a_service_is_closed(self):
        import threading
        self.db.add(models.Backend(id=1, name="shop", mode="http", enabled=True))
        self.db.commit()
        free = []

        def look(_db):
            def take():
                free.append(bot.FRONTEND_WRITE_LOCK.acquire(blocking=False))
                if free[-1]:
                    bot.FRONTEND_WRITE_LOCK.release()
            other = threading.Thread(target=take)
            other.start()
            other.join()
            return {"dirty": False}

        with patch.object(bot.changes, "review", side_effect=look), patch.object(bot.changes, "apply", return_value={"ok": True}):
            bot.answer(self.db, "close 1", bot.TEXT["en"])
        self.assertEqual(free, [False])

    def test_a_button_decides_only_about_its_own_trial(self):
        settings = {"notify_telegram_token": "1:x", "notify_telegram_chat": "42", "bot_enabled": "true"}
        event = {"kind": "applied", "subject": "configuration", "data": {"backup": "haproxy_20260102_030405_123456.cfg", "confirm_seconds": 60}}
        with patch.object(notify, "load_settings", return_value=settings), patch.object(notify, "_post") as post:
            notify.deliver(event)
        data = [button["callback_data"] for button in post.call_args.args[1]["reply_markup"]["inline_keyboard"][0]]
        self.assertLessEqual(max(map(len, data)), 64)
        nothing = bot.TEXT["en"]["nothing"]
        with patch.object(bot.changes, "pending", return_value={"backup": "haproxy_20260102_040000_123456.cfg"}) as pending, \
                patch.object(bot.changes, "confirm", return_value=True) as confirm, \
                patch.object(bot.changes, "roll_back_pending", return_value=(True, "")) as undo, \
                patch.object(bot, "SessionLocal", lambda: Session(self.engine)), patch.object(bot, "call") as call:
            for words in data:
                self.assertEqual(bot.answer(self.db, words, bot.TEXT["en"])[0], nothing)
            press = {"id": "1", "data": "keep", "message": {"chat": {"id": 42}, "message_id": 1}}
            bot.Bot().handle({"update_id": 1, "callback_query": press}, settings)
            self.assertEqual(call.call_args.args[2]["text"], nothing)
            confirm.assert_not_called()
            undo.assert_not_called()
            pending.return_value = event["data"]
            self.assertEqual(bot.answer(self.db, data[0], bot.TEXT["en"])[0], bot.TEXT["en"]["kept"])
            self.assertEqual(bot.answer(self.db, "/undo", bot.TEXT["en"])[0], bot.TEXT["en"]["undone"])

    def test_the_blocked_are_looked_up_once(self):
        now = auth.utcnow()
        self.db.add_all([models.BlockedClient(address=f"8.8.8.{n}", times=1, reason="x", created_at=now, until=None) for n in range(9)])
        self.db.commit()
        with patch.object(bot.runtime, "blocked_addresses", return_value=["8.8.8.1"]) as look:
            self.assertIn("8.8.8.1", bot.answer(self.db, "/blocked", bot.TEXT["en"])[0])
        look.assert_called_once()

    def test_the_week_is_counted_and_sent_again_if_nobody_got_it(self):
        import tempfile
        from pathlib import Path
        now = 1767600005  # a Monday morning
        row = {field: 0 for field in journal.FIELDS} | {"req": 900, "up": 1.0}
        with tempfile.TemporaryDirectory() as directory, patch.object(journal, "DB_PATH", Path(directory) / "m.db"), \
                patch.object(journal.time, "time", return_value=float(now)):
            connection = journal._connect()
            with connection:
                connection.executemany(
                    f"INSERT INTO quarter VALUES ({','.join('?' * 10)})",
                    [(ts, "*", *(row[field] for field in journal.FIELDS)) for ts in range((now // 900 - 900) * 900, now // 900 * 900, 900)],
                )
            connection.close()
            self.assertIn("604 800 requests", bot.weekly_text(self.db, bot.TEXT["en"]))
        settings = {"notify_weekly": "true", "notify_webhook": "https://example.com/hook"}
        monday = time.struct_time((2026, 1, 5, 9, 0, 0, 0, 5, 0))
        with patch.object(notify, "load_settings", return_value=settings), patch.object(bot, "weekly_text", return_value="x"), \
                patch.object(bot, "SessionLocal", lambda: Session(self.engine)), patch.object(notify, "deliver", side_effect=[["Webhook: timed out"], []]) as deliver:
            for _ in range(3):
                bot.send_weekly(monday)
        self.assertEqual(deliver.call_count, 2)


class DiscoveryTests(unittest.TestCase):
    def test_only_small_private_networks_are_searched(self):
        self.assertEqual(str(discovery.parse_network("192.168.1.7/24")), "192.168.1.0/24")
        for bad in ("8.8.8.0/24", "10.0.0.0/8", "169.254.0.0/24", "fd00::/120", "x"):
            with self.assertRaises(ValueError):
                discovery.parse_network(bad)

    def test_reasons_of_a_rollback_are_translated(self):
        event = {"kind": "rolled_back", "subject": "configuration", "data": {"reason": "no answer from a.example.com"}}
        self.assertIn("не отвечает a.example.com", notify.message(event, "ru"))
        self.assertIn("no answer from a.example.com", notify.message(event, "en"))

    def test_the_proxy_itself_is_not_offered(self):
        asked = []
        with patch.object(discovery, "_is_open", lambda target: asked.append(target)), \
                patch.object(discovery, "PORTS", (443, 3000)):
            discovery._run(discovery.parse_network("127.0.0.0/30"), {}, {443})
        self.assertEqual({port for _host, port in asked}, {3000})


if __name__ == "__main__":
    unittest.main()
