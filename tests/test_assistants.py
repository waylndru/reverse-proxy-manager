import json
import unittest
from datetime import timedelta
from unittest.mock import patch

from sqlalchemy.orm import sessionmaker
from starlette.testclient import TestClient

from app import assistant, auth, changes, guard, mcp, models, portal, protection, restore, schemas, sitecheck, trace
from app.main import app
from app.routes import assistants as routes
from tests.test_access import DatabaseFixture

META = "io.modelcontextprotocol/"


class AssistantFixture(DatabaseFixture):
    def setUp(self):
        super().setUp()
        sessions = sessionmaker(bind=self.engine)
        for module in (mcp, assistant, portal):
            patcher = patch.object(module, "SessionLocal", sessions)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.events = []
        patcher = patch.object(assistant.journal, "add_event", lambda *values, **data: self.events.append((*values, data)))
        patcher.start()
        self.addCleanup(patcher.stop)
        mcp._calls.clear()
        self.setting("mcp_host", "mcp.example.com")
        web = models.Backend(name="wiki", mode="http", extra_config="http-request set-header X-Key hunter2", auth_users_json=json.dumps([{"username": "a", "hash": "$6$secret"}]))
        web.servers = [models.Server(name="main", address="10.0.0.5", port=8080)]
        certificate = models.Certificate(domain="*.example.com", cert_type="upload", cert_path="/c", key_path="/k", combined_path="/ck")
        entry = models.Frontend(name="front-443", bind_port=443, mode="http", ssl_enabled=True, ssl_cert=certificate)
        self.db.add_all([web, entry])
        self.db.flush()
        self.db.add(models.RoutingRule(frontend_id=entry.id, backend_id=web.id, rule_type="host", match_value="wiki.example.com"))
        self.db.commit()
        self.client = TestClient(app, base_url="https://testserver")

    def key(self, level="read", days=0):
        return mcp.create_key(self.db, "Claude", level, days)[1]

    def post(self, token, method, params=None, headers=None, client=None, **extra):
        message = {"jsonrpc": "2.0", "id": 1, "method": method, **({} if params is None else {"params": params}), **extra}
        return (client or self.client).post("/mcp", json=message, headers={"Authorization": f"Bearer {token}", **(headers or {})})

    def use(self, token, name, /, **arguments):
        result = self.post(token, "tools/call", {"name": name, "arguments": arguments}).json()["result"]
        text = result["content"][0]["text"]
        return text if result["isError"] else json.loads(text)


class ProtocolTests(AssistantFixture):
    def modern(self, token, method, params=None, **headers):
        name = {"Mcp-Name": params["name"]} if method == "tools/call" else {}
        meta = {"_meta": {f"{META}protocolVersion": "2026-07-28", f"{META}clientCapabilities": {}, f"{META}clientInfo": {"name": "Probe", "version": "1"}}}
        return self.post(token, method, {**(params or {}), **meta}, {
            "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method, **name, **headers,
        })

    def test_nobody_gets_in_without_a_valid_key(self):
        token = self.key()
        self.db.add(models.AccessKey(
            name="old", level="apply", hint="x", token_hash=mcp._digest("rpm_old"), created_at=auth.utcnow(),
            expires_at=auth.utcnow() - timedelta(seconds=1),
        ))
        self.db.commit()
        for value in ("", "Bearer ", "Bearer rpm_wrong", "Bearer rpm_old", f"Basic {token}", "Bearer rpm_\u00e9".encode("latin-1")):
            answer = self.client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers={"Authorization": value})
            self.assertEqual(answer.status_code, 401, value)
            self.assertTrue(answer.headers["www-authenticate"].startswith("Bearer"))
        self.assertEqual(self.post(token, "ping").json(), {"jsonrpc": "2.0", "id": 1, "result": {}})
        self.assertEqual(self.client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers={"X-Api-Key": token}).status_code, 200)
        self.assertNotIn(token, str([row.__dict__ for row in self.db.query(models.AccessKey)]))

    def test_a_key_opens_nothing_else(self):
        for path in ("/api/backends", "/api/assistants", "/api/settings"):
            self.assertEqual(self.client.get(path, headers={"Authorization": f"Bearer {self.key('apply')}"}).status_code, 401)

    def test_programs_that_shake_hands_first(self):
        token = self.key()
        for asked, given in (("2025-06-18", "2025-06-18"), ("2024-11-05", "2025-11-25"), ("2030-01-01", "2025-11-25")):
            result = self.post(token, "initialize", {"protocolVersion": asked, "capabilities": {}, "clientInfo": {"name": "Old", "version": "1"}}).json()["result"]
            self.assertEqual(result["protocolVersion"], given)
            self.assertNotIn("resultType", result)
        note = self.client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers={"Authorization": f"Bearer {token}"})
        self.assertEqual((note.status_code, note.content), (202, b""))
        self.assertTrue(self.post(token, "tools/list", headers={"MCP-Protocol-Version": "2025-06-18"}).json()["result"]["tools"])
        self.assertEqual(self.post(token, "resources/list").json()["error"]["code"], -32601)
        self.assertEqual(self.db.query(models.AccessKey).one().last_client, "Old")

    def test_the_current_protocol(self):
        token = self.key()
        result = self.modern(token, "server/discover").json()["result"]
        self.assertEqual((result["resultType"], result["cacheScope"], result["supportedVersions"][0]), ("complete", "private", "2026-07-28"))
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(self.modern(token, "tools/call", {"name": "list_certificates"}).json()["result"]["resultType"], "complete")
        for answer, status, code in (
            (self.modern(token, "initialize"), 404, -32601),
            (self.modern(token, "tools/list", **{"Mcp-Method": "tools/call"}), 400, -32020),
            (self.modern(token, "tools/call", {"name": "overview"}, **{"Mcp-Name": "apply_changes"}), 400, -32020),
            (self.modern(token, "tools/list", **{"MCP-Protocol-Version": "2025-11-25"}), 400, -32020),
            (self.modern(token, "tools/call", {"name": "nothing"}), 400, -32602),
            (self.post(token, "tools/list", headers={"MCP-Protocol-Version": "1900-01-01"}), 400, -32022),
            (self.post(token, "tools/list", headers={"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"}), 400, -32602),
        ):
            self.assertEqual((answer.status_code, answer.json()["error"]["code"]), (status, code))
        self.assertEqual(self.modern(token, "tools/call", {"name": "overview"}, **{"Mcp-Name": "=?base64?b3ZlcnZpZXc=?="}).status_code, 200)

    def test_odd_messages_are_refused_politely(self):
        headers = {"Authorization": f"Bearer {self.key()}"}
        for body, status in (
            (b"{", 400), (b"[]", 400), (b"[" * 100_000, 400), (b'"x"', 400), (b'{"jsonrpc":"2.0","id":1}', 400),
            (b'{"jsonrpc":"2.0","id":null,"method":"ping"}', 400), (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}', 400),
            (b'{"jsonrpc":"2.0","id":1,"result":{}}', 202), (b" " * (mcp.MAX_BODY + 1), 413),
        ):
            self.assertEqual(self.client.post("/mcp", content=body, headers=headers).status_code, status, body[:60])
        for method in ("GET", "DELETE"):
            self.assertEqual(self.client.request(method, "/mcp", headers=headers).status_code, 405)

    def test_foreign_web_pages_may_not_connect(self):
        token = self.key()
        self.assertEqual(self.post(token, "ping", headers={"Origin": "https://evil.example"}).status_code, 403)
        self.assertEqual(self.post(token, "ping", headers={"Origin": "null"}).status_code, 403)
        self.assertEqual(self.post(token, "ping", headers={"Origin": "https://testserver"}).status_code, 200)

    def test_an_assistant_that_runs_in_circles_is_slowed_down(self):
        token = self.key()
        with patch.object(mcp, "CALLS_PER_MINUTE", 3):
            self.assertEqual([self.post(token, "ping").status_code for _ in range(4)], [200, 200, 200, 429])


class PublicAddressTests(AssistantFixture):
    def ask(self, visitor, host="mcp.example.com", path="/mcp", token=None):
        client = TestClient(portal.app, base_url=f"http://{host}")
        return client.post(path, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers={
            "Authorization": f"Bearer {token or self.token}", "X-Real-IP": visitor,
        }).status_code

    def test_only_the_cloud_and_the_own_network_may_knock(self):
        self.token = self.key()
        for visitor, status in (("160.79.104.9", 200), ("153.61.216.1", 200), ("::ffff:160.79.104.9", 200), ("10.0.0.7", 200), ("8.8.8.8", 403), ("", 403), ("x", 403)):
            self.assertEqual(self.ask(visitor), status, visitor)
        self.db.merge(models.AppSetting(key=mcp.ANYWHERE, value="true"))
        self.db.commit()
        self.assertEqual(self.ask("8.8.8.8"), 200)
        self.assertEqual(self.ask("8.8.8.8", token="rpm_wrong"), 401)

    def test_the_address_shows_nothing_of_the_manager(self):
        self.token = self.key("apply")
        self.assertEqual(self.ask("10.0.0.7", host="login.example.com"), 404)
        client = TestClient(portal.app, base_url="http://mcp.example.com")
        for path in ("/", "/api/backends", "/static/js/app.js", "/docs", "/.well-known/oauth-protected-resource", "/login", "/_portal/portal.css"):
            answer = client.get(path, headers={"X-Real-IP": "10.0.0.7"}, follow_redirects=False)
            self.assertEqual(answer.status_code, 404, path)
        for path in ("/login", "/logout"):
            self.assertEqual(client.post(path, follow_redirects=False).status_code, 404, path)

    def test_the_address_belongs_to_the_manager_on_every_web_server(self):
        settings = {"mcp_host": "mcp.example.com"}
        self.assertEqual(protection.portal_settings(settings).hosts, ["mcp.example.com"])
        self.assertIn(("mcp.example.com", "rpm_portal"), [(item["host"], item["backend"]) for item in sitecheck.targets(self.db)])
        found = trace.trace(self.db, "https://mcp.example.com/mcp", live=False)
        self.assertEqual((found["outcome"], found["steps"][-1]["code"]), ("own", "own_page"))
        self.assertEqual(changes._closed_on_purpose(self.db, sitecheck.targets(self.db)), set())

    def test_the_shared_addresses_of_the_cloud_are_not_blocked(self):
        self.assertEqual(guard.exempt_reason(self.db, "160.79.104.9"), "allowed")
        self.db.query(models.GlobalConfig).filter_by(key="mcp_host").update({"value": ""})
        self.db.commit()
        self.assertIsNone(guard.exempt_reason(self.db, "160.79.104.9"))

    def test_an_address_in_use_is_refused(self):
        with self.assertRaises(routes.HTTPException):
            routes.update_assistants(schemas.AssistantSettings(host="wiki.example.com"), self.db)
        passed = models.PassthroughRoute(name="mail", frontend=self.db.query(models.Frontend).one(), target_address="10.0.0.8")
        passed.domains = ["ai.example.com", "*.lab.example.com"]
        self.db.add(passed)
        self.db.commit()
        for host in ("ai.example.com", "mcp.lab.example.com"):
            with self.assertRaises(routes.HTTPException):
                routes.update_assistants(schemas.AssistantSettings(host=host), self.db)


class ToolTests(AssistantFixture):
    def test_each_level_sees_only_its_tools(self):
        seen = {}
        for level in mcp.LEVELS:
            tools = self.post(self.key(level), "tools/list").json()["result"]["tools"]
            seen[level] = {tool["name"] for tool in tools}
            for tool in tools:
                self.assertEqual(tool["inputSchema"]["type"], "object")
                self.assertFalse(tool["inputSchema"].get("additionalProperties", True))
                self.assertTrue(tool["description"])
        self.assertTrue(seen["read"] < seen["draft"] < seen["apply"])
        self.assertNotIn("publish_site", seen["read"])
        self.assertNotIn("apply_changes", seen["draft"])
        self.assertIn("needs the level", self.use(self.key("read"), "delete_service", service="wiki"))
        self.assertIn("needs the level", self.use(self.key("draft"), "apply_changes", version="0" * 16))
        self.assertEqual(self.db.query(models.Backend).count(), 1)

    def test_secrets_stay_inside(self):
        token = self.key("apply")
        with patch.object(assistant.changes, "review", return_value={
            "dirty": True, "error": None, "pending": None, "items": [
                {"kind": "service", "name": "wiki", "action": "changed", "fields": [{"field": "extra_config", "before": "", "after": "hunter2"}]},
                {"kind": "setting", "name": "global_extra", "action": "changed", "fields": [{"field": "value", "before": "", "after": "hunter2"}]},
            ],
        }), patch.object(assistant, "_fingerprint", return_value="f" * 16):
            answers = [self.use(token, "review_changes"), self.use(token, "list_services"), self.use(token, "list_services", service="wiki"), self.use(token, "list_certificates")]
        text = json.dumps(answers)
        for secret in ("hunter2", "$6$", "/ck"):
            self.assertNotIn(secret, text)
        self.assertEqual(answers[2]["own_directives_for"], ["haproxy"])

    def test_preparing_a_site_and_taking_it_away(self):
        token = self.key("draft")
        with patch.object(assistant, "_review", return_value={"problem": None, "changes": [1]}):
            made = self.use(token, "publish_site", hostname="photos.example.com", target="http://10.0.0.6:3000")
            self.assertEqual((made["service"], made["applied"], made["notes"]), ("photos", False, []))
            self.assertIn("already published", self.use(token, "publish_site", hostname="photos.example.com", target="10.0.0.6:1"))
            self.assertTrue(self.use(token, "add_address", service="photos.example.com", hostname="pics.example.com")["certificate_covers_it"])
            self.assertEqual(self.use(token, "remove_address", hostname="pics.example.com")["led_to"], ["photos"])
            self.assertEqual(self.use(token, "delete_service", service="photos")["addresses"], ["https://photos.example.com"])
            self.use(token, "publish_port", name="game", protocol="udp", port=27015, address="10.0.0.9", target_port=27015)
            self.assertEqual(self.use(token, "delete_service", service="game")["closed_ports"], [27015])
        self.assertEqual([row.name for row in self.db.query(models.Backend)], ["wiki"])
        self.assertEqual([row.name for row in self.db.query(models.Frontend)], ["front-443"])
        self.assertEqual(self.events[0][:3], ("assistant", "info", "Claude"))
        self.assertEqual(self.events[0][3], {"tool": "publish_site", "target": "photos.example.com"})

    def test_a_change_touches_only_what_was_named(self):
        token = self.key("draft")
        with patch.object(assistant, "_review", return_value={"problem": None, "changes": []}):
            self.use(token, "change_service", service="wiki", target="https://10.0.0.8", requests_per_minute=60, allow_networks="10.0.0.0/8")
        self.db.expire_all()
        row = self.db.query(models.Backend).one()
        self.assertEqual((row.servers[0].address, row.servers[0].port, row.servers[0].name, row.ssl_to_backend), ("10.0.0.8", 443, "main", True))
        self.assertEqual((row.rate_limit, row.allow_networks), (60, "10.0.0.0/8"))
        self.assertIn("hunter2", row.extra_config)
        self.assertEqual(row.auth_credentials[0]["hash"], "$6$secret")
        self.assertIn("is not an IP address", self.use(token, "change_service", service="wiki", allow_networks="home"))
        self.assertIn("Extra inputs", self.use(token, "change_service", service="wiki", extra_config="x"))
        self.assertIn("Known: wiki", self.use(token, "change_service", service="other", enabled=True))

    def test_an_entry_point_loses_its_default_service(self):
        token = self.key("draft")
        desk = models.Backend(name="desk", mode="tcp", servers=[models.Server(name="main", address="10.0.0.7", port=3389, check=False)])
        dns = models.Backend(name="dns", mode="udp", servers=[models.Server(name="main", address="10.0.0.7", port=53)])
        self.db.add_all([
            models.Frontend(name="front-rdp", bind_port=3389, mode="tcp", rdp=True, default_backend=desk),
            models.Frontend(name="front-dns", bind_port=53, mode="udp", default_backend=dns),
        ])
        self.db.commit()
        seen = self.use(token, "list_services")
        self.assertEqual({row["name"]: row["default_service"] for row in seen["entry_points"]}, {"front-443": None, "front-dns": "dns", "front-rdp": "desk"})
        self.assertIn("change_entry_point", self.use(token, "remove_address", hostname="*:3389"))
        with patch.object(assistant, "_review", return_value={"problem": None, "changes": []}):
            for wrong in ({"default_service": "wiki"}, {"default_service": "nothing"}, {}):
                self.assertIsInstance(self.use(token, "change_entry_point", entry="front-rdp", **wrong), str, wrong)
            self.assertIn("enabled=false", self.use(token, "change_entry_point", entry="front-dns", default_service=""))
            self.assertIn("Known: front-443", self.use(token, "change_entry_point", entry="x", enabled=False))
            made = self.use(token, "change_entry_point", entry="Front-RDP", default_service="")
            self.assertEqual((made["default_service_before"], made["default_service"], made["on"]), ("desk", None, True))
            self.assertEqual(self.use(token, "change_entry_point", entry="front-rdp", default_service="desk", enabled=False)["on"], False)
            self.assertEqual(self.use(token, "change_service", service="desk", check_servers=True)["changed"], ["check_servers"])
        self.db.expire_all()
        self.assertTrue(self.db.query(models.Server).filter_by(address="10.0.0.7", port=3389).one().check)
        self.assertIn("needs the level", self.use(self.key("read"), "change_entry_point", entry="front-rdp", enabled=False))

    def test_a_server_nobody_checks_is_not_called_working(self):
        token = self.key()
        for up, state in ((None, "not checked"), (True, "works"), (False, "down")):
            live = {"proxies": {"wiki": {"servers": {"main": {"up": up}}}}}
            with patch.object(assistant.metrics.collector, "snapshot", live), patch.object(assistant.site_watch, "sites", {}):
                self.assertEqual(self.use(token, "list_services", service="wiki")["now"]["state"], state)

    def test_a_target_without_a_port_keeps_the_present_one(self):
        with patch.object(assistant, "_review", return_value={"problem": None, "changes": []}):
            for target, server in (("10.0.0.6", "10.0.0.6:8080"), ("10.0.0.6:3000", "10.0.0.6:3000"), ("http://10.0.0.6", "10.0.0.6:80")):
                self.assertEqual(self.use(self.key("draft"), "change_service", service="wiki", target=target)["servers"], [f"http://{server}"])

    def test_what_is_only_prepared_is_not_shown_to_anybody(self):
        row = self.db.query(models.Backend).one()
        row.status_page = row.sso = True
        self.db.commit()
        tables = json.loads(json.dumps(restore.export_state(self.db)["tables"], default=str))
        site = {"host": "wiki.example.com", "backend": "wiki", "failures": 5, "status": 502, "ms": 1, "error": None}

        def seen():
            self.db.expire_all()
            portal._status_cache["until"] = 0
            return portal.status_rows(self.db), portal.allowed_services(self.db, models.PortalUser(username="anna"))

        self.addCleanup(portal._status_cache.update, until=0)
        with patch.object(portal.applied, "tables", return_value=tables), patch.object(portal.journal, "availability", return_value={}), \
                patch.object(portal.site_watch, "sites", {"wiki": site}), patch.object(portal.site_watch, "trouble", {"wiki": {"kind": "site"}}), \
                patch.object(assistant, "_review", return_value={"problem": None, "changes": []}):
            before = seen()
            self.assertEqual((before[0][0]["state"], before[1][0]["host"]), ("bad", "wiki.example.com"))
            draft = self.key("draft")
            self.assertIn("at once", self.use(draft, "change_service", service="wiki", title="Pay here"))
            self.use(draft, "change_service", service="wiki", maintenance=True)
            self.assertEqual(self.use(draft, "list_services", service="wiki")["now"]["state"], "answers with errors")
            self.use(draft, "add_address", service="wiki", hostname="a.example.com")
            self.use(draft, "remove_address", hostname="wiki.example.com")
            self.assertEqual(seen(), before)
            self.use(draft, "delete_service", service="wiki")
            self.use(draft, "publish_site", hostname="new.example.com", target="http://10.0.0.6:80", name="wiki")
            self.assertEqual(self.use(draft, "list_services", service="wiki")["now"]["state"], "not applied yet")
            self.assertEqual(seen(), before)

    def test_the_version_covers_what_is_switched_off(self):
        for broken in (False, True):
            with patch.object(assistant.restore.engines, "generate", side_effect=ValueError("broken") if broken else None, return_value="config"):
                first = assistant._fingerprint(self.db)
                self.assertEqual(first, assistant._fingerprint(self.db))
                self.db.add(models.Backend(name=f"draft-{broken}", mode="http", enabled=False))
                self.db.commit()
                self.assertNotEqual(first, assistant._fingerprint(self.db))

    def test_a_configuration_changed_by_hand_is_not_overwritten(self):
        review = {"dirty": True, "error": None, "pending": None, "items": None, "known": False}
        with patch.object(assistant.changes, "review", return_value=review), patch.object(assistant.changes, "apply") as apply:
            seen = self.use(self.key("apply"), "review_changes")
            self.assertNotIn("version", seen)
            self.assertIn("by hand", seen["note"])
            self.assertIn("by hand", self.use(self.key("apply"), "apply_changes", version="a" * 16))
            apply.assert_not_called()

    def test_a_block_is_never_shortened_and_says_whether_it_works(self):
        def ask(**arguments):
            return json.loads(assistant.call(assistant.TOOLS["block_client"], arguments, assistant.Caller(1, "Claude", "apply", "10.1.1.1"))[0])

        with patch.object(guard.runtime, "update", return_value=False):
            guard.block(self.db, "8.8.8.8", reason="manual", detail="owner", automatic=False)
            answer = ask(client="8.8.8.8")
            self.assertEqual((answer["until"], answer["in_force"]), (None, False))
            self.db.expire_all()
            self.assertEqual(self.db.get(models.BlockedClient, "8.8.8.8").detail, "owner")
        with patch.object(guard.runtime, "update", return_value=True):
            guard.block(self.db, "8.8.4.4", reason="scanner", detail="/.env")
            self.assertTrue(ask(client="8.8.4.4", hours=48)["in_force"])
        self.db.expire_all()
        row = self.db.get(models.BlockedClient, "8.8.4.4")
        self.assertEqual(row.detail, "/.env")
        self.assertGreater(row.until, auth.utcnow() + timedelta(hours=47))

    def test_only_what_was_reviewed_is_discarded(self):
        token = self.key("draft")
        review = {"dirty": True, "error": None, "pending": None, "items": []}
        with patch.object(assistant.changes, "review", return_value=review) as reviewed, \
                patch.object(assistant, "_fingerprint", return_value="a" * 16), \
                patch.object(assistant.changes, "discard") as discard:
            self.assertIn("not the ones you reviewed", self.use(token, "discard_changes", version="b" * 16))
            reviewed.return_value = {**review, "pending": {"deadline": 1}}
            self.assertIn("on trial", self.use(token, "discard_changes", version="a" * 16))
            discard.assert_not_called()
            reviewed.return_value = review
            self.assertTrue(self.use(token, "discard_changes", version="a" * 16)["discarded"])
            discard.assert_called_once()
        with patch.object(assistant.restore, "generate_consistent", side_effect=ValueError("broken")):
            self.assertEqual(len(assistant._fingerprint(self.db)), 16)

    def test_only_reviewed_changes_are_applied_and_always_on_trial(self):
        token = self.key("apply")
        review = {"dirty": True, "error": None, "pending": None, "items": []}
        applied = {"ok": True, "rolled_back": False, "broken": [], "sites": [1], "dns": [], "pending": {"deadline": 1}}
        with patch.object(assistant.changes, "review", return_value=review) as reviewed, \
                patch.object(assistant, "_fingerprint", return_value="a" * 16), \
                patch.object(assistant.changes, "apply", return_value=applied) as apply:
            self.assertIn("not the ones you reviewed", self.use(token, "apply_changes", version="b" * 16))
            self.assertIn("minutes", self.use(token, "apply_changes", version="a" * 16, minutes=0))
            apply.assert_not_called()
            self.assertEqual(self.use(token, "apply_changes", version="a" * 16)["owner_must_confirm_within_minutes"], 10)
            self.assertEqual(apply.call_args.kwargs["confirm_seconds"], 600)
            reviewed.return_value = {**review, "engine": {"from": "haproxy", "to": "nginx"}}
            self.assertIn("web server itself", self.use(token, "apply_changes", version="a" * 16))

    def test_an_assistant_keeps_changes_only_if_the_owner_lets_it(self):
        token = self.key("apply")
        answers = {"wiki.example.com:443": {"status": 200}}
        with patch.object(assistant.changes, "pending", return_value={"deadline": 1}) as pending, \
                patch.object(assistant.changes, "confirm", return_value=True) as confirm, \
                patch.object(assistant.sitecheck, "check_all", return_value=answers) as check:
            self.assertIn("The owner has to press", self.use(token, "keep_changes"))
            confirm.assert_not_called()
            self.assertTrue(routes.let_assistants_keep(schemas.AssistantsMayKeep(allowed=True), self.db)["may_keep"])
            self.assertIn("needs the level", self.use(self.key("draft"), "keep_changes"))
            check.return_value = {"wiki.example.com:443": {"status": 0}}
            self.assertIn("No site answers", self.use(token, "keep_changes"))
            confirm.assert_not_called()
            check.return_value = answers
            self.assertEqual(self.use(token, "keep_changes"), {"kept": True, "sites_checked": 1, "sites_that_do_not_answer": []})
            confirm.return_value = False
            self.assertIn("time is over", self.use(token, "keep_changes"))
            pending.return_value = None
            self.assertIn("Nothing is on trial", self.use(token, "keep_changes"))
            routes.let_assistants_keep(schemas.AssistantsMayKeep(allowed=False), self.db)
            self.assertIn("The owner has to press", self.use(token, "keep_changes"))

    def test_the_manager_itself_cannot_be_published(self):
        token = self.key("apply")
        for target in ("https://127.0.0.1:8888", "http://localhost:8888", "0.0.0.0:8405", "http://127.1.2.3:8404", "http://[::ffff:127.0.0.1]:8888"):
            for tool, arguments in (("publish_site", {"hostname": "x.example.com"}), ("change_service", {"service": "wiki"}), ("probe_application", {})):
                self.assertIn("belongs to the manager", self.use(token, tool, target=target, **arguments), (tool, target))
        self.db.merge(models.GlobalConfig(id=99, key="stats_port", value="9404"))
        self.db.commit()
        self.assertIn("belongs to the manager", self.use(token, "probe_application", target="127.0.0.1:9404"))
        self.assertIn("instead of a name", self.use(token, "publish_site", hostname="x.example.com", target="http://nas.example.com:8888"))
        assistant._keep_out(self.db, "192.0.2.9", 8888)
        assistant._keep_out(self.db, "nas.example.com", 8080)
        self.assertIn("belongs to the manager", self.use(token, "publish_port", name="x", protocol="tcp", port=9, address="127.0.0.1", target_port=8888))
        self.assertIn("belongs to the manager", self.use(token, "publish_remote_desktop", hostname="x.example.com", address="127.0.0.1", port_of_computer=8888))

    def test_the_owner_cannot_be_locked_out(self):
        caller = assistant.Caller(1, "Claude", "apply", "10.1.1.1")
        with patch.object(assistant.guard, "block") as block:
            for address in ("10.0.0.1", "127.0.0.1", "160.79.104.9", "x"):
                self.assertTrue(assistant.call(assistant.TOOLS["block_client"], {"client": address}, caller)[1], address)
            block.assert_not_called()

    def test_failures_do_not_show_the_inside(self):
        with patch.object(assistant.metrics, "collector", None):
            answer = self.use(self.key(), "overview")
        self.assertEqual(answer, "The manager could not do this because of an internal error.")


if __name__ == "__main__":
    unittest.main()
