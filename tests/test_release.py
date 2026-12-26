import json
import unittest
import urllib.error
from unittest import mock

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main, models, notify, release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        models.Base.metadata.create_all(engine)
        self.make = sessionmaker(bind=engine)
        self.db = self.make()
        self.addCleanup(engine.dispose)
        self.addCleanup(self.db.close)
        self.events, self.sent, self.errors, self.latest = [], [], [], "9.10.0"
        self.settings = {"notify_telegram_token": "1:x", "notify_telegram_chat": "1"}
        for target, name, value in (
            (release, "SessionLocal", self.make), (release, "ask", self.ask),
            (release.journal, "add_event", lambda *args, **data: self.events.append((args, data))),
            (notify, "load_settings", lambda: self.settings), (notify, "deliver", self.deliver),
            (release, "installed", "9.9.0"),
        ):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.asked = 0
        self.watch = release.ReleaseWatch()

    def ask(self):
        self.asked += 1
        if isinstance(self.latest, Exception):
            raise self.latest
        return self.latest

    def deliver(self, event):
        self.sent.append(event)
        return self.errors

    def test_versions_are_compared_as_numbers(self):
        self.assertTrue(release.is_newer("9.10.0"))
        for other in ("9.9.0", "9.8.12", "", "main", "9.10.0-rc1"):
            self.assertFalse(release.is_newer(other), other)

    def test_a_new_version_is_told_once(self):
        for _ in range(3):
            self.watch.look()
        self.assertEqual((self.asked, len(self.events), len(self.sent)), (1, 1, 1))
        self.assertTrue(release.describe(self.db)["available"])
        self.latest = "9.11.0"
        release.check(self.db)
        self.watch.look()
        self.assertEqual([event["subject"] for event in self.sent], ["9.10.0", "9.11.0"])

    def test_nothing_is_told_about_the_installed_version(self):
        self.latest = "9.9.0"
        self.watch.look()
        self.assertEqual((self.events, self.sent), ([], []))
        self.assertFalse(release.describe(self.db)["available"])

    def test_the_message_is_repeated_until_a_channel_takes_it(self):
        self.errors = ["Telegram: timed out"]
        self.watch.look()
        self.errors = []
        self.watch.look()
        self.watch.look()
        self.assertEqual((len(self.sent), len(self.events)), (2, 1))

    def test_a_channel_added_later_hears_of_it(self):
        saved, self.settings = self.settings, {}
        self.watch.look()
        self.assertEqual(self.sent, [])
        self.settings = saved
        self.watch.look()
        self.assertEqual(len(self.sent), 1)

    def test_switched_off_it_asks_nobody(self):
        self.db.add(models.AppSetting(key=release.SWITCH, value="false"))
        self.db.commit()
        self.watch.look()
        self.assertEqual((self.asked, self.sent), (0, []))

    def test_an_unreachable_github_is_left_alone_for_an_hour(self):
        self.latest = urllib.error.URLError("no route")
        self.watch.look()
        self.watch.look()
        self.assertEqual((self.asked, self.sent), (1, []))

    def test_messages_name_the_version_and_the_command(self):
        self.watch.look()
        for language in ("en", "ru"):
            text = notify.message(self.sent[0], language)
            for part in ("9.10.0", "9.9.0", "/releases/tag/v9.10.0", release.COMMAND):
                self.assertIn(part, text)

    def test_the_command_is_the_one_in_the_readme(self):
        with open("README.md", encoding="utf-8") as readme:
            self.assertIn(release.COMMAND, readme.read())

    def test_a_damaged_state_starts_over(self):
        for value in ("nonsense", "[]"):
            self.db.merge(models.AppSetting(key=release.STATE, value=value))
            self.db.commit()
            self.assertFalse(release.describe(self.db)["available"])


class AskTests(unittest.TestCase):
    def answer(self, url):
        response = mock.MagicMock()
        response.__enter__.return_value.url = url
        return mock.patch.object(release.urllib.request, "urlopen", return_value=response)

    def test_the_address_names_the_version(self):
        with self.answer(f"{release.SOURCE}/releases/tag/v4.10.0") as urlopen:
            self.assertEqual(release.ask(), "4.10.0")
        request = urlopen.call_args.args[0]
        self.assertNotIn(main.app.version, json.dumps([request.full_url, dict(request.header_items())]))

    def test_no_release_is_an_error(self):
        with self.answer(f"{release.SOURCE}/releases"), self.assertRaises(ValueError):
            release.ask()


if __name__ == "__main__":
    unittest.main()
