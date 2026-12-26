"""The command for root: what strangers wrote, and a change of the web server that fails."""

import io
import json
import os
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import auth, changes, cli, engines, models, nodes


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        self.addCleanup(engine.dispose)
        self.factory = sessionmaker(bind=engine)
        models.Base.metadata.create_all(engine)
        replaced = patch.object(cli, "SessionLocal", self.factory)
        replaced.start()
        self.addCleanup(replaced.stop)

    def test_a_recorded_name_cannot_control_the_terminal(self):
        name = "a\n2026-01-01\x1b[2J\x9b2J\u202e Жanna"
        with self.factory() as db:
            db.add(models.SecurityEvent(
                username=name, event_type="login_failed", ip_address="192.0.2.1", user_agent=name,
                details=json.dumps({"name": name}), created_at=auth.utcnow(),
            ))
            db.commit()
        for as_json in (False, True):
            output = io.StringIO()
            with redirect_stdout(output):
                cli.list_audit_events(Namespace(username=None, event=None, limit=5, verbose=True, json=as_json))
            lines = output.getvalue().splitlines()
            self.assertEqual(len(lines), 1 if as_json else 2)
            self.assertTrue(all(char.isprintable() or char == "\t" for line in lines for char in line), lines)
            self.assertIn("Жanna", lines[0])
            if as_json:
                self.assertEqual(json.loads(lines[0])["username"], name)

    def test_the_former_server_stays_chosen_after_any_failure(self):
        with self.factory() as db:
            db.add(models.GlobalConfig(key="engine", value="haproxy"))
            db.commit()
        for error in (OSError("disk full"), KeyboardInterrupt()):
            with patch.object(engines, "version", return_value="1"), patch.object(changes, "apply", side_effect=error):
                with self.assertRaises(type(error)):
                    cli.server_use(Namespace(name="nginx", take_over=False))
            with self.factory() as db:
                self.assertEqual(db.query(models.GlobalConfig).filter_by(key="engine").one().value, "haproxy")

    def join_code(self, settings: str, fingerprint=None) -> tuple:
        """The status, both outputs and where the running manager was asked."""
        with tempfile.NamedTemporaryFile("w") as file:
            file.write(settings)
            file.flush()
            output, errors = io.StringIO(), io.StringIO()
            with (
                patch.object(cli, "SETTINGS", file.name), patch.dict(os.environ, {"PORT": "1", "RPM_HOST": "x"}),
                patch.object(nodes, "own_fingerprint", ""), patch.object(nodes, "own_addresses", return_value=["192.0.2.7"]),
                patch.object(nodes, "_fingerprint_at", side_effect=fingerprint or ["f" * 64]) as asked,
                redirect_stdout(output), redirect_stderr(errors),
            ):
                status = cli.build_parser().parse_args(["join-code"]).handler(None)
        return status, output.getvalue(), errors.getvalue(), asked.call_args.args

    def test_a_joining_code_uses_the_settings_of_the_service(self):
        for settings, asked, addresses in (
            ("", ("127.0.0.1", 8888), ["192.0.2.7"]),
            ("# PORT=5\nPORT=9000\nRPM_TLS=true\nRPM_HOST=0.0.0.0\n", ("127.0.0.1", 9000), ["192.0.2.7"]),
            ("PORT='9000'\nRPM_HOST=::\n", ("::1", 9000), ["192.0.2.7"]),
            ('RPM_HOST="192.0.2.1" \n', ("192.0.2.1", 8888), ["192.0.2.1"]),
        ):
            with self.subTest(settings=settings):
                status, output, errors, address = self.join_code(settings)
                self.assertEqual((status, address), (0, asked), errors)
                self.assertRegex(output, r"\Arpm1\.[A-Za-z0-9_-]+\n\Z")
                self.assertIn("one hour", errors)
                code = nodes.read_code(output)
                self.assertEqual((code["addresses"], code["port"], code["fingerprint"]), (addresses, asked[1], "f" * 64))
                with self.factory() as db:
                    self.assertTrue(nodes.accept(db, code["secret"], "other", "192.0.2.9").startswith(nodes.PREFIX))

    def test_without_a_joining_code_the_reason_is_told(self):
        for settings, fingerprint, reason in (
            ("RPM_TLS=false\n", OSError, "plain HTTP"),
            ("RPM_TLS=true\n", OSError, "does not answer"),
            ("RPM_HOST=127.0.0.1\n", None, "this machine only"),
        ):
            with self.subTest(settings=settings):
                status, output, errors, _address = self.join_code(settings, fingerprint)
                self.assertEqual((status, output), (1, ""))
                self.assertIn(reason, errors)


if __name__ == "__main__":
    unittest.main()
