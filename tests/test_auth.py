import unittest
import io
import json
import re
import tempfile
import time
from datetime import timedelta
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app import auth, cli, main, models, server, totp
from app.database import get_db


VALID_PASSWORD = "ValidPass1!"


class PasswordPolicyTests(unittest.TestCase):
    def test_accepts_required_character_classes(self):
        auth.validate_password(VALID_PASSWORD)
        auth.validate_password("ПарольТест1!")

    def test_rejects_short_or_incomplete_passwords(self):
        invalid = [
            "Short1!",
            "lowercase1!",
            "UPPERCASE1!",
            "NoDigits!!",
            "NoSpecial1",
            "Has Space1!",
            "Has\tTab1!",
            "Password1!",
        ]
        for password in invalid:
            with self.subTest(password=password):
                with self.assertRaises(auth.PasswordPolicyError):
                    auth.validate_password(password)

    def test_argon2id_hash_round_trip(self):
        password_hash = auth.hash_password(VALID_PASSWORD)
        self.assertTrue(password_hash.startswith("$argon2id$"))
        self.assertTrue(auth.verify_password(VALID_PASSWORD, password_hash))
        self.assertFalse(auth.verify_password("WrongPass1!", password_hash))


class AuthenticationLockTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        models.Base.metadata.create_all(self.engine)
        self.db = Session(self.engine)
        now = auth.utcnow()
        self.user = models.User(
            username="admin",
            display_name="Administrator",
            password_hash=auth.hash_password(VALID_PASSWORD),
            role="owner",
            is_active=True,
            failed_login_attempts=0,
            created_at=now,
            updated_at=now,
            password_changed_at=now,
        )
        self.db.add(self.user)
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    CLIENT = "192.0.2.1"

    def _login(self, password, client=CLIENT, username="admin"):
        return auth.authenticate_password(self.db, username, password, client)

    def _throttle(self, client=CLIENT):
        return self.db.get(models.LoginThrottle, client)

    def _preset_failures(self, failures):
        self.db.merge(models.LoginThrottle(
            client=self.CLIENT, failures=failures, locked_until=None, updated_at=auth.utcnow(),
        ))
        self.db.commit()

    def test_progressive_lock_schedule_and_one_hour_cap(self):
        for stage, minutes in enumerate([5, 10, 30, 60, 60], start=1):
            self._preset_failures(stage * 5 - 1)
            self.assertIsNone(self._login("WrongPass1!"))
            throttle = self._throttle()
            self.assertEqual(throttle.failures, stage * 5)
            remaining = throttle.locked_until - auth.utcnow()
            self.assertGreater(remaining, timedelta(minutes=minutes) - timedelta(seconds=5))
            self.assertLessEqual(remaining, timedelta(minutes=minutes))
            # Even the right password is not evaluated while blocked.
            self.assertIsNone(self._login(VALID_PASSWORD))
            self.assertEqual(self._throttle().failures, stage * 5)

    def test_attacker_cannot_lock_the_owner_out(self):
        for _ in range(6):
            self.assertIsNone(self._login("WrongPass1!"))
        self.assertIsNotNone(auth.active_lock_until(self.db, self.CLIENT))
        self.assertIsNotNone(self._login(VALID_PASSWORD, client="192.0.2.2"))

    def test_unknown_usernames_count_and_success_resets(self):
        self._login("WrongPass1!", username="missing")
        self.assertEqual(self._throttle().failures, 1)
        self.assertIsNotNone(self._login(VALID_PASSWORD))
        self.assertIsNone(self._throttle())

    def test_ipv6_clients_are_throttled_by_network(self):
        self.assertEqual(auth.client_key("2001:db8::1"), auth.client_key("2001:db8::ffff"))
        self.assertNotEqual(auth.client_key("2001:db8::1"), auth.client_key("2001:db8:0:1::1"))
        self.assertEqual(auth.client_key("::ffff:192.0.2.1"), "192.0.2.1")

    def test_expired_and_idle_sessions_are_rejected(self):
        session, token, _csrf = auth.create_session(self.db, self.user)
        session.last_seen_at = auth.utcnow() - auth.SESSION_IDLE_TIMEOUT - timedelta(seconds=1)
        self.db.commit()
        self.assertIsNone(auth.get_valid_session(self.db, token))
        self.db.refresh(session)
        self.assertIsNotNone(session.revoked_at)


class AuthenticatedApiTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        models.Base.metadata.create_all(self.engine)
        self.factory = sessionmaker(bind=self.engine)
        self.original_session_local = main.SessionLocal
        main.SessionLocal = self.factory

        def override_db():
            db = self.factory()
            try:
                yield db
            finally:
                db.close()

        main.app.dependency_overrides[get_db] = override_db
        now = auth.utcnow()
        with self.factory() as db:
            db.add(
                models.User(
                    username="admin",
                    display_name="Administrator",
                    password_hash=auth.hash_password(VALID_PASSWORD),
                    role="owner",
                    is_active=True,
                    failed_login_attempts=0,
                    created_at=now,
                    updated_at=now,
                    password_changed_at=now,
                )
            )
            db.commit()
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        main.SessionLocal = self.original_session_local
        main.app.dependency_overrides.clear()
        self.engine.dispose()

    def test_every_non_public_api_route_requires_authentication(self):
        public = {"/api/auth/login", "/api/auth/state"}
        checked = 0
        for path, methods in main.app.openapi()["paths"].items():
            if not path.startswith("/api/") or path in public:
                continue
            concrete = re.sub(r"\{\w+\}", "1", path)
            for method in methods:
                with self.subTest(method=method, path=path):
                    self.assertEqual(self.client.request(method.upper(), concrete).status_code, 401)
                checked += 1
        self.assertGreater(checked, 100)

    def test_second_factor_needs_the_password_and_a_code_of_the_new_secret(self):
        def secret():
            with self.factory() as db:
                return db.query(models.User).one().totp_secret

        def send(path, **data):
            return self.client.post(f"/api/account/second-factor{path}", json=data, headers={
                "X-CSRF-Token": self.client.cookies.get(auth.CSRF_COOKIE),
            }).status_code

        self.client.post("/api/auth/login", json={"username": "admin", "password": VALID_PASSWORD})
        new = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        step = int(time.time()) // 30
        code = totp.code_at(new, step)
        near = {totp.code_at(new, step + offset) for offset in range(-3, 4)}
        wrong = next(value for value in ("000000", *map(str, range(100000, 100010))) if value not in near)
        self.assertEqual(send("", secret=new, code=code, password="WrongPass1!"), 400)
        self.assertEqual(send("", secret=new, code=wrong, password=VALID_PASSWORD), 400)
        self.assertFalse(secret())
        self.assertEqual(send("", secret=new, code=code, password=VALID_PASSWORD), 200)
        self.assertEqual(secret(), new)
        self.assertEqual(send("/disable", password="WrongPass1!"), 400)
        self.assertEqual(secret(), new)
        self.assertEqual(send("", secret=new, code=code, password=VALID_PASSWORD), 409)
        self.assertEqual(send("/disable", password=VALID_PASSWORD), 400)
        self.assertEqual(send("/disable", password=VALID_PASSWORD, code=totp.code_at(new, step + 1)), 200)
        self.assertFalse(secret())

    def test_wrong_codes_are_counted_for_the_account_and_the_right_password_is_noted(self):
        new, step = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", int(time.time()) // 30
        with self.factory() as db:
            db.query(models.User).one().totp_secret = new
            db.commit()
            ask = lambda address, code="": auth.authenticate_password(db, "admin", VALID_PASSWORD, address, "", code)
            for _ in range(2):
                with self.assertRaises(auth.SecondFactorRequired):
                    ask("192.0.2.1")
            self.assertEqual(db.query(models.SecurityEvent).filter_by(event_type="second_factor_asked").count(), 1)
            for number in range(20):
                with self.assertRaises(auth.SecondFactorRequired):
                    ask(f"192.0.2.{number + 10}", "zzzzzz")
            with self.assertRaises(auth.SecondFactorRequired) as problem:
                ask("192.0.2.99", totp.code_at(new, step))
            self.assertEqual(problem.exception.args, (True, "locked"))
            db.query(models.LoginThrottle).delete()
            self.assertTrue(ask("192.0.2.99", totp.code_at(new, step)))

    def test_a_borrowed_session_cannot_guess_the_password(self):
        with self.factory() as db:
            user = db.query(models.User).one()
            for _ in range(5):
                self.assertFalse(auth.own_password_matches(db, user, "WrongPass1!"))
            with self.assertRaises(auth.Locked):
                auth.own_password_matches(db, user, VALID_PASSWORD)

    def test_one_client_does_not_get_every_place(self):
        turn = auth.Turn()
        with patch.object(auth, "PLACES_PER_CLIENT", 0), self.assertRaises(auth.Busy), turn.of("192.0.2.1"):
            pass
        self.assertEqual((turn._free, dict(turn._clients)), (10, {}))

    def test_a_flood_of_sign_ins_is_turned_away_instead_of_queued(self):
        turn = auth.Turn(waiting=1)
        with patch.object(auth, "MANAGER_TURN", turn), turn.of("192.0.2.1"):
            answer = self.client.post("/api/auth/login", json={"username": "admin", "password": VALID_PASSWORD})
        self.assertEqual((answer.status_code, answer.headers["retry-after"]), (503, "5"))
        self.assertEqual(self.client.post("/api/auth/login", json={"username": "admin", "password": VALID_PASSWORD}).status_code, 200)

    def test_strangers_cannot_send_long_requests_and_nothing_sent_comes_back(self):
        for path in main.PUBLIC_API_PATHS - {"/api/auth/state"}:
            self.assertEqual(self.client.post(path, json={"x": [[]] * 9000}).status_code, 413, path)
        answer = self.client.post("/api/auth/login", json={"username": "admin", "password": {"secret": "Hidden1!"}})
        self.assertEqual(answer.status_code, 422)
        self.assertNotIn("Hidden1!", answer.text)

    def test_login_requires_csrf_for_mutation_and_logout_revokes_session(self):
        login = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": VALID_PASSWORD},
        )
        self.assertEqual(login.status_code, 200)
        self.assertIn(auth.SESSION_COOKIE, self.client.cookies)
        self.assertIn(auth.CSRF_COOKIE, self.client.cookies)
        set_cookie = ", ".join(login.headers.get_list("set-cookie")).lower()
        self.assertIn("httponly", set_cookie)
        self.assertIn("samesite=strict", set_cookie)

        protected = self.client.get("/api/auth/me")
        self.assertEqual(protected.status_code, 200)
        self.assertEqual(protected.headers["cache-control"], "no-store")
        self.assertEqual(protected.headers["x-frame-options"], "DENY")
        self.assertIn("frame-ancestors 'none'", protected.headers["content-security-policy"])

        rejected = self.client.post("/api/auth/logout")
        self.assertEqual(rejected.status_code, 403)

        csrf = self.client.cookies.get(auth.CSRF_COOKIE)
        logout = self.client.post(
            "/api/auth/logout",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(logout.status_code, 200)

    def test_lockout_is_reported_on_threshold_and_while_active(self):
        for _ in range(4):
            response = self.client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "WrongPass1!"},
            )
            self.assertEqual(response.status_code, 401)

        locked = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "WrongPass1!"},
        )
        self.assertEqual(locked.status_code, 429)
        self.assertEqual(locked.json()["detail"]["code"], "login_throttled")
        self.assertIn("5 minutes", locked.json()["detail"]["message"])
        self.assertGreater(int(locked.headers["retry-after"]), 0)

        still_locked = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": VALID_PASSWORD},
        )
        self.assertEqual(still_locked.status_code, 429)

        # The answer does not reveal whether a username exists.
        unknown = self.client.post(
            "/api/auth/login",
            json={"username": "missing", "password": "WrongPass1!"},
        )
        self.assertEqual(unknown.status_code, 429)

    def test_password_change_can_keep_other_sessions(self):
        first = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": VALID_PASSWORD},
        )
        self.assertEqual(first.status_code, 200)
        other_client = TestClient(main.app)
        try:
            second = other_client.post(
                "/api/auth/login",
                json={"username": "admin", "password": VALID_PASSWORD},
            )
            self.assertEqual(second.status_code, 200)
            csrf = self.client.cookies.get(auth.CSRF_COOKIE)
            changed = self.client.put(
                "/api/account/password",
                headers={"X-CSRF-Token": csrf},
                json={
                    "current_password": VALID_PASSWORD,
                    "new_password": "ChangedPass2!",
                    "revoke_other_sessions": False,
                },
            )
            self.assertEqual(changed.status_code, 200)
            self.assertEqual(other_client.get("/api/auth/me").status_code, 200)
        finally:
            other_client.close()


class CliPasswordResetTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        self.factory = sessionmaker(bind=self.engine)
        models.Base.metadata.create_all(self.engine)
        now = auth.utcnow()
        with self.factory() as db:
            user = models.User(
                username="admin",
                display_name="Administrator",
                password_hash=auth.hash_password(VALID_PASSWORD),
                role="owner",
                is_active=True,
                created_at=now,
                updated_at=now,
                password_changed_at=now,
            )
            db.add(user)
            db.add(models.LoginThrottle(
                client="192.0.2.1", failures=5,
                locked_until=now + timedelta(hours=1), updated_at=now,
            ))
            db.flush()
            auth.create_session(db, user)
        self.session_local_patch = patch.object(cli, "SessionLocal", self.factory)
        self.session_local_patch.start()

    def tearDown(self):
        self.session_local_patch.stop()
        self.engine.dispose()

    def _args(self, revoke=False, keep=False):
        return Namespace(
            username="admin",
            revoke_sessions=revoke,
            keep_sessions=keep,
        )

    def test_cli_reset_can_keep_sessions_and_always_clears_lock(self):
        with patch.object(cli, "_new_password", return_value="ResetPass2!"):
            result = cli.reset_password(self._args(keep=True))
        self.assertEqual(result, 0)
        with self.factory() as db:
            self.assertEqual(db.query(models.LoginThrottle).count(), 0)
            self.assertEqual(
                db.query(models.UserSession)
                .filter(models.UserSession.revoked_at.is_(None))
                .count(),
                1,
            )

    def test_cli_reset_can_revoke_sessions(self):
        with patch.object(cli, "_new_password", return_value="ResetPass2!"):
            result = cli.reset_password(self._args(revoke=True))
        self.assertEqual(result, 0)
        with self.factory() as db:
            self.assertEqual(
                db.query(models.UserSession)
                .filter(models.UserSession.revoked_at.is_(None))
                .count(),
                0,
            )

    def test_cli_audit_list_filters_and_emits_json_lines(self):
        with self.factory() as db:
            user = db.query(models.User).filter_by(username="admin").one()
            auth.add_security_event(
                db,
                "login_failed",
                user=user,
                ip_address="192.0.2.10",
                user_agent="test-agent",
                details={"attempt": 5},
            )
            auth.add_security_event(db, "profile_changed", user=user)
            db.commit()

        output = io.StringIO()
        args = Namespace(
            username="admin",
            event="login_failed",
            limit=10,
            verbose=True,
            json=True,
        )
        with redirect_stdout(output):
            result = cli.list_audit_events(args)

        self.assertEqual(result, 0)
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["event"], "login_failed")
        self.assertEqual(rows[0]["username"], "admin")
        self.assertEqual(rows[0]["details"]["attempt"], 5)
        self.assertEqual(rows[0]["user_agent"], "test-agent")

    def test_cli_help_describes_all_public_groups(self):
        help_text = cli.build_parser().format_help()
        self.assertIn("{user,sessions,copy,server,join-code,audit}", help_text)
        self.assertIn("security events", help_text)


class ServerTests(unittest.TestCase):
    def test_https_with_a_reused_private_certificate_is_the_default(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(server, "TLS_DIR", Path(directory) / "tls"),
            patch.dict("os.environ", {}, clear=True),
        ):
            options = server.server_options()
            key = Path(options["ssl_keyfile"])
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            content = key.read_text()
            server.server_options()
            self.assertEqual(key.read_text(), content)
            self.assertFalse(options["proxy_headers"])

    def test_plain_http_has_to_be_requested(self):
        with patch.dict("os.environ", {"RPM_TLS": "false", "PORT": "9000"}, clear=True):
            options = server.server_options()
        self.assertNotIn("ssl_certfile", options)
        self.assertEqual(options["port"], 9000)


if __name__ == "__main__":
    unittest.main()
