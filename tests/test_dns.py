"""Records at Cloudflare for what is published here."""

import contextlib
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from app import assistant, dns, models
from app.privileged import PrivilegedOperationError
from tests.test_assistants import AssistantFixture
from tests.test_privileged_certificates import helper

HERE, ELSEWHERE = "93.184.216.34", "93.184.216.99"


class _Zone:
    """Answers like the helper does, for one zone."""

    def __init__(self, *rows):
        self.rows = [
            {"id": f"{number:032x}", "type": kind, "name": name, "content": content, "proxied": False, "made_here": ours}
            for number, (kind, name, content, ours) in enumerate(rows)
        ]
        self.broken = False

    def __call__(self, _command, *, json_input, timeout):
        if self.broken:
            raise PrivilegedOperationError("Cloudflare API is unavailable: URLError")
        if json_input["action"] == "list":
            return {"records": [dict(row) for row in self.rows]}
        if json_input["action"] == "create":
            row = {"id": f"{len(self.rows) + 100:032x}", "made_here": True, **{key: json_input[key] for key in ("type", "name", "content", "proxied")}}
            self.rows.append(row)
            return {"record": dict(row)}
        self.rows = [row for row in self.rows if row["id"] != json_input["record_id"]]
        return {"deleted": True}

    def names(self):
        return [row["name"] for row in self.rows]


def state(*names, enabled=True):
    return {
        "frontends": [{"id": 1, "enabled": enabled, "mode": "http", "ssl_enabled": True}],
        "routing_rules": [{"frontend_id": 1, "rule_type": "host", "match_value": name, "match_host": ""} for name in names],
    }


class DnsTests(AssistantFixture):
    def setUp(self):
        super().setUp()
        provider = models.DNSProvider(name="cf", credential_ref="a" * 32)
        provider.zones = ["example.com"]
        self.db.add(provider)
        self.db.add(models.AppSetting(key=dns.AUTO, value="true"))
        self.db.add(models.AppSetting(key=dns.ADDRESS, value=HERE))
        self.db.commit()
        self.zone = _Zone(
            ("A", "wiki.example.com", HERE, False), ("A", "example.com", HERE, False), ("CNAME", "www.example.com", "example.com", False),
            ("A", "old.example.com", ELSEWHERE, False), ("A", "made.example.com", HERE, True), ("MX", "mail.example.com", "mx.example.com", False),
        )
        patcher = patch.object(dns, "run_helper_json", self.zone)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_missing_record_comes_and_goes_with_the_name(self):
        done = dns.follow(self.db, state("wiki.example.com"), state("wiki.example.com", "new.example.com"))
        self.assertEqual(done, [{"name": "new.example.com", "result": "created", "points_to": HERE}])
        done = dns.follow(self.db, state("new.example.com"), state())
        self.assertEqual(done, [{"name": "new.example.com", "result": "deleted"}])
        self.assertNotIn("new.example.com", self.zone.names())

    def test_records_of_others_stay_as_they_are(self):
        before = [dict(row) for row in self.zone.rows]
        done = dns.follow(self.db, {}, state("old.example.com", "www.example.com", "app.other.org"))
        self.assertEqual({item["name"]: item["result"] for item in done}, {"old.example.com": "points_elsewhere", "www.example.com": "points_here"})
        dns.follow(self.db, state("old.example.com", "wiki.example.com"), state())
        self.assertEqual(self.zone.rows, before)

    def test_switched_off_is_not_gone(self):
        dns.follow(self.db, state("made.example.com"), state("made.example.com", enabled=False))
        self.assertIn("made.example.com", self.zone.names())

    def test_nothing_happens_until_the_owner_allows_it(self):
        self.db.get(models.AppSetting, dns.AUTO).value = "false"
        self.db.commit()
        self.assertEqual(dns.follow(self.db, {}, state("new.example.com")), [])
        self.assertFalse(dns.look(self.db, "new.example.com")["will_be_created"])

    def test_a_silent_cloudflare_does_not_hold_up_anything(self):
        self.zone.broken = True
        self.assertEqual(dns.follow(self.db, {}, state("new.example.com"))[0]["result"], "failed")
        self.assertEqual(dns.look(self.db, "new.example.com")["state"], "unknown")

    def test_a_wildcard_is_enough_only_when_it_leads_here(self):
        for address, expected in ((HERE, "points_here"), (ELSEWHERE, "missing")):
            known = _Zone(("A", "*.example.com", address, False), ("A", "a.b.example.com", ELSEWHERE, False)).rows
            self.assertEqual(dns._judge(known, "new.example.com", HERE)[0], expected)
            # A name that exists without an address hides the wildcard from the names below it.
            self.assertEqual(dns._judge([*known, {**known[0], "name": "b.example.com", "type": "TXT"}], "x.b.example.com", HERE)[0], "missing")

    def test_the_address_is_taken_from_the_names_that_work(self):
        self.db.get(models.AppSetting, dns.ADDRESS).value = ""
        self.db.commit()
        with patch.object(dns.applied, "tables", return_value=state("wiki.example.com", "example.com", "old.example.com")):
            self.assertEqual(dns.own_address(self.db, self.zone.rows), HERE)
        with patch.object(dns.applied, "tables", return_value={}), patch.object(dns, "_seen_from_outside", return_value=""):
            self.assertRaises(dns.DnsProblem, dns.own_address, self.db, self.zone.rows)

    def test_an_assistant_says_what_will_happen_and_creates_only_what_is_missing(self):
        token = self.key("apply")
        answer = self.use(token, "publish_site", hostname="new.example.com", target="http://10.0.0.7:80")
        self.assertTrue(answer["dns"]["will_be_created"])
        self.assertNotIn("new.example.com", self.zone.names())  # only prepared
        self.assertEqual(self.use(token, "create_dns_record", name="vpn.example.com")["created"]["content"], HERE)
        self.assertIn("not changed", self.use(token, "create_dns_record", name="old.example.com"))
        self.assertIn("not made by this manager", self.use(token, "delete_dns_record", name="old.example.com"))
        self.assertIn("No DNS account", self.use(token, "create_dns_record", name="app.other.org"))
        self.assertIn("invalid DNS domain", self.use(token, "create_dns_record", name="_acme-challenge.example.com"))
        self.assertEqual(self.use(token, "delete_dns_record", name="vpn.example.com"), {"deleted": [f"A {HERE}"]})
        self.assertEqual(self.use(token, "list_dns_records", name="old.example.com")["count"], 1)
        self.assertIn("may not do that", self.use(self.key("draft"), "create_dns_record", name="vpn.example.com"))


class HelperRecordTests(unittest.TestCase):
    """The part with root rights keeps the rules on its own."""

    def run_it(self, answers, **payload):
        self.asked = []

        def request(_token, method, endpoint, body=None):
            self.asked.append((method, endpoint, body))
            if endpoint.startswith("/zones?"):
                return {"result": [{"name": "example.com", "id": "z"}]}
            return {"result": answers}

        output = io.StringIO()
        with (
            patch.object(helper, "read_json", return_value={"credential_ref": "a" * 32, "zone": "example.com", **payload}),
            patch.object(helper, "read_cloudflare_token", return_value="t" * 40),
            patch.object(helper, "cloudflare_request", request), patch.object(helper, "installation_id", return_value="1" * 16),
            patch.object(helper, "own_address", return_value=HERE), contextlib.redirect_stdout(output),
        ):
            helper.cloudflare_records()
        return json.loads(output.getvalue())

    def test_only_marked_records_are_deleted(self):
        number = "0" * 32
        with self.assertRaises(helper.HelperError):
            self.run_it({"id": number, "comment": "by hand"}, action="delete", record_id=number)
        self.assertNotIn("DELETE", [method for method, *_ in self.asked])
        # Another installation in the same zone, and one from when all of them used the same mark.
        for record in (
            {"comment": f"{helper.RECORD_MARK} {'2' * 16}", "type": "A", "content": HERE},
            {"comment": helper.RECORD_MARK, "type": "A", "content": ELSEWHERE},
        ):
            with self.assertRaises(helper.HelperError):
                self.run_it({"id": number, **record}, action="delete", record_id=number)
            self.assertFalse(self.run_it([record], action="list")["records"][0]["made_here"])
        for record in (
            {"comment": f"{helper.RECORD_MARK} {'1' * 16}", "type": "A", "content": ELSEWHERE},
            {"comment": helper.RECORD_MARK, "type": "A", "content": HERE},
        ):
            self.assertTrue(self.run_it({"id": number, **record}, action="delete", record_id=number)["deleted"])
            self.assertTrue(self.run_it([record], action="list")["records"][0]["made_here"])

    def test_only_addresses_inside_the_zone_are_created(self):
        for values in (
            {"name": "app.other.org", "type": "A", "content": HERE}, {"name": "a.example.com", "type": "A", "content": "x"},
            {"name": "a.example.com", "type": "TXT", "content": "x"}, {"name": "a.example.com", "type": "MX", "content": "b.example.com"},
        ):
            with self.assertRaises(helper.HelperError):
                self.run_it({}, action="create", **values)
        self.run_it({"id": "1"}, action="create", name="a.example.com", type="A", content=HERE)
        self.assertEqual(self.asked[-1][2]["comment"], f"{dns.MARK} {'1' * 16}")

    def test_the_mark_of_this_installation_lasts(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(helper, "INSTALLATION_ID", Path(folder) / "id"):
            first = helper.installation_id()
            self.assertRegex(first, r"^[0-9a-f]{16}$")
            self.assertEqual(helper.installation_id(), first)

    def test_the_reason_of_cloudflare_is_shown(self):
        body = json.dumps({"success": False, "errors": [{"message": "An identical record already exists."}]}).encode()
        for answer, text in ((body, "An identical record already exists"), (b"<html>", "HTTP 400")):
            problem = urllib.error.HTTPError("https://example.com", 400, "Bad Request", None, io.BytesIO(answer))
            with patch.object(helper.urllib.request, "urlopen", side_effect=problem), \
                    self.assertRaisesRegex(helper.HelperError, text):
                helper.cloudflare_request("t" * 40, "POST", "/zones/z/dns_records", {})


if __name__ == "__main__":
    unittest.main()
