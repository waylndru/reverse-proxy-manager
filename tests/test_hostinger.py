"""Hostinger as the DNS provider, at the part with root rights."""

import contextlib
import io
import json
import tempfile
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from unittest.mock import patch

from app import dns, models
from tests.test_dns import ELSEWHERE, HERE, DnsTests, state
from tests.test_privileged_certificates import helper

ZONE, REF, TOKEN, VALUE = "example.com", "a" * 32, "t" * 48, "v" * 43


class _Hostinger:
    """Behaves like its API description says."""

    def __init__(self):
        self.sets = {
            ("@", "A"): [HERE], ("www", "CNAME"): ["example.com."], ("shop", "ALIAS"): ["cdn.example.net."],
            ("@", "TXT"): ['"v=spf1 -all"'], ("old", "A"): [ELSEWHERE],
        }
        self.asked, self.shown, self.disabled = [], True, set()

    def __call__(self, token, method, endpoint, payload=None):
        assert token == TOKEN
        self.asked.append((method, endpoint))
        if endpoint.startswith("/propagation/"):
            name = endpoint.split("/")[2].removesuffix(f".{ZONE}")
            return {"authoritative": {"nameservers": [
                {"nameserver": "ns1.dns-parking.com", "records": self.sets.get((name, "TXT")) if self.shown else None},
            ]}}
        if endpoint.split("/")[2] != ZONE:
            raise helper.HostingerError(404, "no zone")
        if method == "GET":
            return [
                {"name": name, "type": kind, "ttl": 300, "records": [{"content": item, "is_disabled": item in self.disabled} for item in values]}
                for (name, kind), values in self.sets.items()
            ]
        if method == "POST":
            values = self.sets.setdefault((payload["name"], payload["type"]), [])
            values.append(payload["content"])
            return {"message": "Request accepted"}
        for wanted in payload["filters"]:
            key = wanted["name"], wanted["type"]
            if wanted["content"] not in self.sets.get(key, []):
                raise helper.HostingerError(404, "nothing matches")
            self.sets[key].remove(wanted["content"])
            if not self.sets[key]:
                del self.sets[key]
        return {"message": "Request accepted"}


class HelperFixture(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.api, self.folder = _Hostinger(), Path(folder.name)
        for name, value in {
            "HOSTINGER_DIR": self.folder / "hostinger", "MADE_RECORDS": self.folder / "records.json", "DNS_LOCK": self.folder / "lock",
            "hostinger_request": self.api,
        }.items():
            patcher = patch.object(helper, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ("time.sleep", "os.chown"):
            patcher = patch(name)
            setattr(self, name.partition(".")[2], patcher.start())
            self.addCleanup(patcher.stop)
        self.call("hostinger_store", api_token=TOKEN, zones=[ZONE])

    def call(self, command, **payload):
        output = io.StringIO()
        with patch.object(helper, "read_json", return_value={"credential_ref": REF, **payload}), contextlib.redirect_stdout(output):
            getattr(helper, command)()
        return json.loads(output.getvalue()) if output.getvalue().startswith("{") else output.getvalue()

    def records(self, action, zone=ZONE, **values):
        return self.call("hostinger_records", zone=zone, action=action, **values)

    def challenge(self, action, domain=ZONE, value=VALUE, left="0", seconds="30"):
        said = io.StringIO()
        with patch.dict("os.environ", CERTBOT_DOMAIN=domain, CERTBOT_VALIDATION=value, CERTBOT_REMAINING_CHALLENGES=left), contextlib.redirect_stderr(said):
            helper.hostinger_challenge(action, REF, *([seconds] if action == "add" else []))
        return said.getvalue()


class HelperTests(HelperFixture):
    def test_the_token_is_proved_and_kept_for_root_alone(self):
        path = helper.HOSTINGER_DIR / f"{REF}.json"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(helper.read_hostinger(REF), (TOKEN, [ZONE]))
        self.assertEqual([method for method, _ in self.api.asked], ["GET", "POST", "DELETE"])
        self.assertEqual(self.api.sets[("@", "TXT")], ['"v=spf1 -all"'])
        with self.assertRaisesRegex(helper.HelperError, "no DNS zone 'other.org'"):
            self.call("hostinger_store", api_token=TOKEN, zones=["other.org"])
        self.assertEqual(helper.read_hostinger(REF)[1], [ZONE])
        self.call("hostinger_delete")
        self.assertRaisesRegex(helper.HelperError, "missing", helper.read_hostinger, REF)

    def test_only_records_made_here_are_deleted(self):
        rows = self.records("list")["records"]
        self.assertEqual({(row["type"], row["name"], row["content"]) for row in rows} & {
            ("A", ZONE, HERE), ("CNAME", "www.example.com", ZONE), ("ALIAS", "shop.example.com", "cdn.example.net"),
        }, {("A", ZONE, HERE), ("CNAME", "www.example.com", ZONE), ("ALIAS", "shop.example.com", "cdn.example.net")})
        self.assertFalse(any(row["made_here"] for row in rows))
        for row in rows:
            self.assertRaisesRegex(helper.HelperError, "not made by", self.records, "delete", record_id=row["id"])
        made = self.records("create", type="A", name="new.example.com", content=HERE)["record"]
        self.assertEqual([row["name"] for row in self.records("list")["records"] if row["made_here"]], ["new.example.com"])
        self.api.sets[("new", "A")].append(ELSEWHERE)  # somebody added a second address
        self.assertTrue(self.records("delete", record_id=made["id"])["deleted"])
        self.assertEqual(self.api.sets[("new", "A")], [ELSEWHERE])
        self.assertEqual(json.loads(helper.MADE_RECORDS.read_text()), {})

    def test_a_record_entered_again_by_hand_is_not_ours(self):
        self.records("create", type="CNAME", name="*.new.example.com", content=ZONE)
        self.assertEqual(self.api.sets.pop(("*.new", "CNAME")), ["example.com."])
        self.records("list")
        made, now = dict(self.api.sets), helper.time.time()
        with patch.object(helper.time, "time", return_value=now + 90000):
            self.api.sets = {}
            self.records("list")  # an empty zone is no answer
            self.assertTrue(json.loads(helper.MADE_RECORDS.read_text()))
            self.api.sets = made
            self.records("list")
        self.api.sets[("*.new", "CNAME")] = ["example.com."]
        self.assertFalse(any(row["made_here"] for row in self.records("list")["records"]))

    def test_a_foreign_record_cannot_be_claimed(self):
        before = dict(self.api.sets)
        for kind, name, content in (("A", "old", ELSEWHERE), ("A", "old", HERE), ("CNAME", "old", ZONE), ("A", "www", HERE), ("AAAA", "shop", "2001:db8::1")):
            with self.assertRaisesRegex(helper.HelperError, "already has a record"):
                self.records("create", type=kind, name=f"{name}.example.com", content=content)
        self.assertEqual(self.api.sets, before)
        self.assertFalse(helper.MADE_RECORDS.exists())

    def test_a_lost_answer_does_not_lose_the_record(self):
        for problem, kept in ((helper.HelperError("unavailable"), True), (helper.HostingerError(502, "x"), True), (helper.HostingerError(422, "x"), False)):
            helper.MADE_RECORDS.unlink(missing_ok=True)
            with patch.object(helper, "hostinger_add", side_effect=problem), self.assertRaises(helper.HelperError):
                self.records("create", type="A", name="new.example.com", content=HERE)
            self.assertEqual(bool(json.loads(helper.MADE_RECORDS.read_text())), kept)

    def test_an_unreadable_list_is_put_aside(self):
        for text in ("{", "[]", "null", '{"example.com": []}', '{"example.com": {"a": "b"}}'):
            helper.MADE_RECORDS.write_text(text)
            self.assertFalse(any(row["made_here"] for row in self.records("list")["records"]))
            self.assertEqual(helper.MADE_RECORDS.with_suffix(".broken").read_text(), text)

    def test_the_other_names_get_their_time_when_the_last_one_fails(self):
        with patch.object(helper, "hostinger_add", side_effect=helper.HostingerError(500, "x")), self.assertRaises(helper.HelperError):
            self.challenge("add")
        self.sleep.assert_called_once_with(30)

    def test_the_token_is_used_for_its_zones_only(self):
        self.api.asked.clear()
        for action in ("list", "create", "delete"):
            self.assertRaisesRegex(helper.HelperError, "does not belong", self.records, action, zone="other.org")
        self.assertRaisesRegex(helper.HelperError, "outside", self.records, "create", type="A", name="a.other.org", content=HERE)
        self.assertRaisesRegex(helper.HelperError, "outside", self.challenge, "add", "other.org")
        self.assertEqual(self.api.asked, [])

    def test_preflight(self):
        self.assertTrue(self.call("hostinger_preflight", zones=[ZONE], domains=[ZONE, "*.example.com"])["ready"])
        self.api.sets[("_acme-challenge", "CNAME")] = ["elsewhere.net."]
        self.assertRaisesRegex(helper.HelperError, "CNAME to 'elsewhere.net'", self.call, "hostinger_preflight", zones=[ZONE], domains=[ZONE])
        self.assertRaisesRegex(helper.HelperError, "outside", self.call, "hostinger_preflight", zones=[ZONE], domains=["other.org"])

    def test_a_name_and_its_wildcard_are_proved_together(self):
        other = "w" * 43
        self.challenge("add", left="1")
        self.sleep.assert_not_called()
        self.challenge("add", value=other)
        self.sleep.assert_called_once_with(30)
        self.assertEqual(self.api.sets[("_acme-challenge", "TXT")], [VALUE, other])
        self.challenge("remove")
        self.assertEqual(self.api.sets[("_acme-challenge", "TXT")], [other])
        self.challenge("remove", value=other)
        self.challenge("remove", value=other)  # gone already
        self.assertNotIn(("_acme-challenge", "TXT"), self.api.sets)
        self.assertRaisesRegex(helper.HelperError, "Invalid challenge", self.challenge, "add", value="x; reboot")

    def test_a_domain_with_other_name_servers_is_explained(self):
        self.api.shown = False
        with patch.object(helper.time, "monotonic", side_effect=[0, 1, 50, 100]):
            self.assertIn("Is the DNS of this domain at Hostinger?", self.challenge("add"))

    def test_certbot_gets_commands_it_can_repeat(self):
        run = {}

        def certbot(command, timeout):
            run.update(command=command, timeout=timeout)
            raise helper.HelperError("enough")

        with (
            patch.object(helper, "run", certbot), patch.object(helper, "install_deploy_hook"), patch.object(helper, "register_lineage"),
            patch.object(helper, "write_lineage_key"), patch.object(helper, "forget_lineage"), patch.object(helper, "registered_key", return_value=None),
            self.assertRaisesRegex(helper.HelperError, "enough"),
        ):
            self.call(
                "issue_certificate", domain=ZONE, domains=[ZONE, "*.example.com"], challenge_type="dns-01", dns_provider="hostinger",
                storage_key="b" * 32, propagation_seconds=40,
            )
        self.assertIn(f"{helper.HELPER} hostinger-challenge-add {REF} 40", run["command"])
        self.assertIn(f"{helper.HELPER} hostinger-challenge-remove {REF}", run["command"])
        self.assertNotIn(TOKEN, " ".join(run["command"]))
        self.assertLess(run["timeout"], 390 + 40)


class AnswerTests(unittest.TestCase):
    def ask(self, *answers):
        problems = []
        for code, body, headers in answers:
            message = Message()
            for key, value in headers.items():
                message[key] = value
            problems.append(urllib.error.HTTPError("https://example.com", code, "", message, io.BytesIO(body)) if code != 200 else io.BytesIO(body))
        with patch.object(helper._hostinger, "open", side_effect=problems) as opened, patch.object(helper.time, "sleep") as slept:
            self.opened, self.slept = opened, slept
            return helper.hostinger_request(TOKEN, "GET", "/zones/example.com")

    def test_problems_are_told_apart(self):
        for code, body, text in (
            (403, b"<html>Attention Required! | Cloudflare", "does not let this server in"), (403, b'{"message": "No access"}', "No access"),
            (401, b'{"message": "Unauthenticated"}', "rejected the token"), (422, b'{"message": "The ttl field is wrong."}', "The ttl field is wrong"),
            (500, b"", "HTTP 500"), (302, b"", "HTTP 302"), (429, b"", "too many requests"),
        ):
            with self.assertRaisesRegex(helper.HelperError, text) as caught:
                self.ask((code, body, {}))
            self.assertNotIn(TOKEN, str(caught.exception))

    def test_a_short_pause_is_kept(self):
        self.assertEqual(self.ask((429, b"", {"Retry-After": "7"}), (200, b"[]", {})), [])
        self.slept.assert_called_once_with(8)
        with self.assertRaisesRegex(helper.HelperError, "too many"):
            self.ask((429, b"", {"Retry-After": "600"}))


class RecordTests(DnsTests):
    """Everything that works with Cloudflare works here too."""

    def setUp(self):
        super().setUp()
        self.db.query(models.DNSProvider).one().provider = "hostinger"
        self.db.commit()

    def test_names_that_point_on_and_records_switched_off_stay(self):
        row = {"id": "1", "name": "new.example.com", "proxied": False, "made_here": False}
        with patch.object(dns.socket, "getaddrinfo", return_value=[(2, 1, 6, "", (ELSEWHERE, 0))]):
            self.assertEqual(dns._judge([{**row, "type": "ALIAS", "content": "cdn.example.net"}], "new.example.com", HERE)[0], "points_elsewhere")
        off = {**row, "type": "A", "content": HERE, "disabled": True}
        self.assertEqual(dns._judge([off], "new.example.com", HERE), ("points_elsewhere", [f"A {HERE} (switched off)"]))
        self.assertEqual(dns._judge([off, {**row, "name": "*.example.com", "type": "A", "content": HERE}], "new.example.com", HERE)[0], "points_here")
        self.ask_nobody(outside=HERE)
        with patch.object(dns.applied, "tables", return_value=state("new.example.com")):
            self.assertEqual(dns.own_address(self.db, [{**off, "content": ELSEWHERE}]), HERE)

    def test_there_is_no_proxy(self):
        with self.assertRaisesRegex(dns.DnsProblem, "Only Cloudflare"):
            dns.create(self.db, "new.example.com", proxied=True)


if __name__ == "__main__":
    unittest.main()
