"""The command for root: what strangers wrote, and a change of the web server that fails."""

import io
import json
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import auth, changes, cli, engines, models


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


if __name__ == "__main__":
    unittest.main()
