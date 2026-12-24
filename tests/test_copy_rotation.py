"""Which copies stay in the folder on the other server."""

import unittest
from unittest.mock import patch

from sqlalchemy.orm import Session

from app import models, offsite
from tests.test_access import DatabaseFixture


class FolderFixture:
    def __init__(self, *names):
        self.files = {name: b"old" for name in names}

    def store(self, name, content):
        self.files[name] = content

    def names(self):
        return list(self.files)

    def remove(self, name):
        del self.files[name]


class CopyRotationTests(DatabaseFixture):
    def setUp(self):
        super().setUp()
        for key, value in {
            "offsite_kind": "webdav", "offsite_url": "https://nas.example.com/copies",
            "offsite_passphrase": "a long passphrase", "offsite_keep": "2",
        }.items():
            self.db.add(models.AppSetting(key=key, value=value))
        self.db.commit()

    def run_with(self, folder):
        with (
            patch.object(offsite, "SessionLocal", lambda: Session(self.engine)),
            patch.object(offsite, "destination", return_value=folder),
            patch.object(offsite, "create", return_value=b"new"),
            patch.object(offsite.journal, "add_event"),
        ):
            return offsite.run()

    def test_the_oldest_copies_go(self):
        old = [f"reverse-proxy-manager-2026010{day}-030000.tar.gz.enc" for day in (3, 1, 2)]
        folder = FolderFixture(*old)
        result = self.run_with(folder)
        self.assertTrue(result["ok"], result["error"])
        self.assertEqual(folder.files, {old[0]: b"old", result["name"]: b"new"})
        self.assertEqual(result["kept"], 2)

    def test_nothing_goes_while_there_is_room(self):
        folder = FolderFixture("reverse-proxy-manager-20260101-030000.tar.gz.enc")
        self.assertTrue(self.run_with(folder)["ok"])
        self.assertEqual(len(folder.files), 2)

    def test_a_copy_that_did_not_arrive_costs_no_other(self):
        folder = FolderFixture(*(f"reverse-proxy-manager-2026010{day}-030000.tar.gz.enc" for day in (1, 2, 3)))
        with patch.object(folder, "store"):
            self.assertFalse(self.run_with(folder)["ok"])
        self.assertEqual(len(folder.files), 3)


if __name__ == "__main__":
    unittest.main()
