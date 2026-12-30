import contextlib
import io
import asyncio
import json
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app import auth, discovery, guard, insights, journal, main, metrics, models, runtime, sitecheck, watch
from app.accesslog import AccessLog, parse_line
from app.engines import logs, stats
from app.privileged import PrivilegedOperationError
from app.routes import control, observability

HTTP = (
    'haproxy[1]: 203.0.113.9:51000 [23/Dec/2026:10:00:00.000] web~ shop/web1 '
    '0/0/1/12/13 200 5120 - - ---- 3/2/0/0/0 0/0 {shop.example.com|Mozilla/5.0} '
    '"GET /cart?token=secret HTTP/1.1"'
)
TCP = 'haproxy[1]: 203.0.113.9:51000 [23/Dec/2026:10:00:00.000] rdp rdp/pc 1/0/900 2048 -- 1/1/0/0/0 0/0'


class AccessLogTests(unittest.TestCase):
    def test_the_listener_survives_anything_written_to_it(self):
        log = AccessLog()
        log.subscribe(lambda entry: entry["missing"])
        with contextlib.redirect_stdout(io.StringIO()) as output:
            for line in (
                '{"type": "rdp", "ip": "1.2.3.4", "fe": "a", "be": "b", "host": "", "bytes": "x", "ms": 1, "why": "", "user": "", "srv": "s", "in": 1}',
                '{"logger": "http.log.access.a", "status": Infinity, "request": {"remote_ip": "1.2.3.4", "host": "x", "method": "GET", "uri": "/"}}',
                '{"type": "rdp", "ip": "1.2.3.4", "fe": "a", "be": "b", "host": "", "bytes": 1, "ms": 1, "why": "", "user": "", "srv": "s", "in": 1}',
            ):
                log._take(line)
        self.assertEqual(len(log.entries), 1)
        self.assertIn("KeyError", output.getvalue())

    def test_http_line_is_parsed_without_the_query_string(self):
        entry = parse_line(HTTP)
        self.assertEqual(entry["host"], "shop.example.com")
        self.assertEqual((entry["status"], entry["ms"], entry["bytes"]), (200, 13, 5120))
        self.assertEqual(entry["path"], "/cart")
        self.assertTrue(entry["tls"])
        self.assertNotIn("secret", str(entry))

    def test_tcp_and_foreign_lines(self):
        self.assertEqual(parse_line(TCP)["type"], "tcp")
        self.assertIsNone(parse_line("Server shop/web1 is DOWN"))

    def test_search_and_summary(self):
        log = AccessLog()
        log.feed(HTTP)
        log.feed(HTTP.replace(" 200 ", " 502 "))
        self.assertEqual(len(log.search(status="5xx")), 1)
        self.assertEqual(len(log.search(q="CART")), 2)
        self.assertEqual(log.search(backend="other"), [])
        self.assertEqual(log.summary()["errors"], [("502 shop.example.com/cart", 1)])
        first, second = (entry["id"] for entry in log.entries)
        self.assertEqual([entry["id"] for entry in log.since(first)], [second])
        # An open page keeps old requests while the manager restarts.
        self.assertGreater(first, 1_700_000_000_000)


    def test_texts_chosen_by_visitors_are_cut(self):
        long = "\U0001f600" * 30_000
        nginx = parse_line(json.dumps({
            "type": "http", "ip": "192.0.2.1", "fe": "web", "be": "", "to": "", "tls": "", "status": "200", "bytes": "1",
            "time": "0", "wait": "", "host": long, "ua": long, "method": long, "path": f"/{long}?a",
        }))
        caddy = parse_line(json.dumps({"logger": "http.log.access.web", "status": 200, "request": {
            "remote_ip": "192.0.2.1", "host": long, "method": "GET", "uri": "/", "headers": {"User-Agent": [long]},
        }}))
        computer = parse_line(json.dumps({
            "type": "rdp", "ip": "192.0.2.1", "fe": "a", "be": "a", "srv": "", "host": long, "user": long, "why": "",
            "bytes": 1, "in": 1, "ms": 1,
        }))
        for entry in (nginx, caddy, computer):
            self.assertLessEqual(sum(len(value) for value in entry.values() if isinstance(value, str)), 1000)

    def test_long_foreign_lines_do_not_hold_the_thread(self):
        started = time.monotonic()
        self.assertIsNone(parse_line("a" * 60_000))
        self.assertLess(time.monotonic() - started, 1)

    def test_connections_of_caddy_find_their_entry(self):
        server = {"port": 2525, "enabled": 1}
        tables = {
            "frontends": [
                {"id": index, "name": f"in-{index}", "bind_address": address, "bind_port": 25, "enabled": 1, "mode": "tcp", "default_backend_id": index}
                for index, address in ((1, "192.0.2.1"), (2, "192.0.2.2"), (3, "2001:DB8:0::1"))
            ],
            "backends": [{"id": index, "name": f"mail-{index}"} for index in (1, 2, 3)],
            "servers": [{**server, "backend_id": index, "name": "one", "address": f"10.0.0.{index}"} for index in (1, 2, 3)],
            "passthrough_routes": [{"id": 7, "frontend_id": 1, "target_address": "2001:db8::5", "target_port": 443}],
        }

        def seen(local, upstream):
            caddy = logs.Caddy()
            caddy.parse({"msg": "dial upstream", "remote": "203.0.113.9:5000", "upstream": upstream})
            entry = caddy.parse({"msg": "connection stats", "remote": "203.0.113.9:5000", "local": local, "network": "tcp"})
            return entry["fe"], entry["be"], entry["srv"]

        with patch.object(logs.applied, "tables", return_value=tables):
            self.assertEqual(seen("192.0.2.2:25", "10.0.0.2:2525"), ("in-2", "mail-2", "one"))
            self.assertEqual(seen("[2001:db8::1]:25", "10.0.0.3:2525"), ("in-3", "mail-3", "one"))
            self.assertEqual(seen("", "[2001:db8::5]:443"), ("in-1", "rpm_pt_tls_7", "passthrough_target"))


class DeliveryTests(unittest.TestCase):
    def test_text_is_compressed_and_fonts_are_not(self):
        client = TestClient(main.app)
        script = client.get("/static/js/ru.js")
        self.assertEqual(script.headers["content-encoding"], "gzip")
        self.assertEqual(client.get(
            "/static/js/ru.js", headers={"If-None-Match": script.headers["etag"]},
        ).status_code, 304)
        font = client.get("/static/fonts/onest-latin.woff2")
        self.assertNotIn("content-encoding", font.headers)

    def test_open_stream_ends_when_the_service_stops(self):
        class Request:
            async def is_disconnected(self):
                return False

        async def read():
            response = await observability.live_stream(Request())
            parts = []
            async for part in response.body_iterator:
                parts.append(part)
                observability.closing.set()
            return parts

        self.addCleanup(observability.closing.clear)
        parts = asyncio.run(asyncio.wait_for(read(), 5))
        self.assertTrue(parts[0].startswith("event: live"))

    def test_requests_arriving_meanwhile_are_not_lost(self):
        log = AccessLog()
        read = log.since

        def since(last_id):
            entries = read(last_id)
            if len(log.entries) == 1:
                log.feed(HTTP)
            return entries

        class Request:
            async def is_disconnected(self):
                return False

        async def collect():
            response = await observability.live_stream(Request(), requests=True)
            sent = []
            async for part in response.body_iterator:
                if part.startswith("event: live") and not log.entries:
                    log.feed(HTTP)
                if part.startswith("event: requests"):
                    sent += [entry["id"] for entry in json.loads(part.split("data: ", 1)[1])]
                if len(sent) == 2:
                    return sent

        with patch.object(observability, "access_log", log), patch.object(log, "since", since):
            sent = asyncio.run(asyncio.wait_for(collect(), 5))
        self.assertEqual(sent, [entry["id"] for entry in log.entries])

    def test_live_figures_start_no_program(self):
        with (
            patch.object(observability.engines, "live", return_value="haproxy"),
            patch.object(observability.engines, "supports_http3", return_value=False),
            patch.object(observability.engines.subprocess, "run", side_effect=AssertionError),
        ):
            observability._live_payload()


class JournalFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        for name, value in vars(journal).items():
            if isinstance(value, Path):
                patcher = patch.object(journal, name, Path(temporary.name) / value.name)
                patcher.start()
                self.addCleanup(patcher.stop)

    @staticmethod
    def row(**values):
        return {"req": 0, "e4": 0, "e5": 0, "bin": 0, "bout": 0, "ms": 0, "conn": 0, "up": None, **values}


class JournalTests(JournalFixture):
    def test_file_deleted_while_running_is_created_again(self):
        journal.add_event("applied", "good", "configuration")
        for path in journal.DB_PATH.parent.iterdir():
            path.unlink()
        self.assertEqual(journal.list_events(), [])
        journal.add_event("applied", "good", "configuration")
        self.assertEqual(len(journal.list_events()), 1)

    def test_partly_observed_bucket_keeps_its_rate(self):
        now = int(time.time()) // 60 * 60
        for index in range(1, 40):
            journal.store_minute(now - index * 60, {"shop": self.row(req=60, up=1.0)})
        result = journal.history("shop", 86400)
        self.assertGreater(result["step"], 60)
        rates = {value / (result["step"] / 60) for value in result["req"] if value is not None}
        self.assertEqual(rates, {60})
        self.assertIn(None, result["req"])

    def test_timeline_gives_rates_and_leaves_gaps_empty(self):
        moment = int(time.time()) // 300 * 300 - 3000
        for index in range(5):
            journal.store_minute(moment + index * 60, {
                "shop": self.row(req=120, e5=60, up=float(index < 2)), "in:web": self.row(req=9),
            })
        result = journal.timeline(86400)
        index = result["t"].index(moment)
        self.assertEqual(set(result["proxies"]), {"shop"})
        shop = result["proxies"]["shop"]
        self.assertEqual((shop["req"][index], shop["e5"][index], shop["up"][index]), (2.0, 1.0, 0.4))
        self.assertIsNone(shop["req"][index + 1])

    def test_old_minutes_are_folded_and_count_for_availability(self):
        now = int(time.time())
        start = now // 900 * 900 - 1800
        for index in range(15):
            journal.store_minute(start + index * 60, {"shop": self.row(req=2, up=float(index < 12))})
        journal.compact(now)
        known = [value for value in journal.availability(3)["shop"] if value is not None]
        self.assertEqual(known, [0.8])


    def test_today_is_weighed_by_time(self):
        noon = int(time.time()) // 86400 * 86400 + 43200
        for index in range(720):
            journal.store_minute(noon - 43200 + index * 60, {"shop": self.row(up=1.0)})
        journal.compact(noon, journal.MINUTE_RETENTION)
        for index in range(14):
            journal.store_minute(noon + index * 60, {"shop": self.row(up=float(index >= 5))})
        with patch.object(journal.time, "time", return_value=noon + 840):
            self.assertAlmostEqual(journal.availability(1)["shop"][0], 729 / 734, 4)

    def test_a_restart_keeps_the_oldest_quarter(self):
        now = int(time.time()) // 900 * 900
        oldest = now - journal.MINUTE_RETENTION
        for index in range(15):
            journal.store_minute(oldest + index * 60, {"shop": self.row(req=60)})
        for later in (0, 600, 840):
            journal.compact(now + later, journal.MINUTE_RETENTION)
        with sqlite3.connect(journal.DB_PATH) as connection:
            stored = connection.execute("SELECT req FROM quarter WHERE ts = ?", (oldest,)).fetchone()[0]
        connection.close()
        self.assertEqual(stored, 900)


class StateTests(JournalFixture):
    ROW = {
        "status": "OPEN", "sessions": 1, "queue": 0, "since": 0, "check": "", "check_code": "", "weight": 1,
        "active": 1, "address": "", "bin": 0, "bout": 0, "s2": 0, "s3": 0, "s4": 0, "s5": 0, "latency": 0,
        "proxy": "web", "server": "FRONTEND", "kind": "frontend", "mode": "http",
    }

    def samples(self, collector, *steps, tables=None):
        """Each step: the clock, the monotonic clock, the source, and requests or None for a failure."""
        for wall, moment, source, requests in steps:
            with (
                patch.object(metrics.time, "time", return_value=wall), patch.object(metrics.time, "monotonic", return_value=moment),
                patch.object(metrics.applied, "tables", return_value=tables or {}),
                patch.object(
                    collector, "_fetch", side_effect=OSError("refused") if requests is None else None,
                    return_value=(source, [{**self.ROW, "req": requests, "conn": requests}]),
                ),
            ):
                collector.sample()

    @staticmethod
    def kinds():
        return [event["kind"] for event in reversed(journal.list_events())]

    def test_a_failed_write_does_not_stop_the_live_figures(self):
        collector = metrics.Collector()
        with patch.object(journal, "store_minute", side_effect=[sqlite3.OperationalError("full"), None]) as store, \
                contextlib.redirect_stdout(io.StringIO()):
            self.samples(collector, *((6000 + step, step, "socket", step) for step in (0, 60, 70, 120)))
        self.assertEqual(collector.snapshot["ts"], 6120)
        self.assertEqual([call.args[0] for call in store.call_args_list], [6000, 6060])
        self.assertEqual(store.call_args.args[1]["*"]["req"], 70)

    def test_rates_survive_a_clock_set_back_and_another_server(self):
        collector = metrics.Collector()
        self.samples(collector, (6000, 0, "socket", 0), (5000, 10, "socket", 100))
        self.assertEqual(collector.snapshot["total"]["rps"], 10)
        self.samples(collector, (5010, 20, "log", 500_000))
        self.assertEqual(collector.snapshot["total"]["rps"], 0)

    def test_a_short_silence_is_no_outage_and_a_long_one_is_told_once(self):
        collector = metrics.Collector()
        self.samples(collector, (0, 0, "socket", 1), (2, 2, "", None), (4, 4, "", None), (6, 6, "socket", 1))
        self.assertEqual(self.kinds(), [])
        self.samples(collector, (10, 10, "", None), (20, 20, "", None), (30, 30, "", None))
        self.assertEqual(self.kinds(), ["proxy_down"])

    def test_a_server_that_never_came_up_is_told_once(self):
        silent = [(step, step, "", None) for step in (0, 10, 20)]
        self.samples(metrics.Collector(), *silent)
        self.assertEqual(self.kinds(), [])  # nothing was applied yet
        for _restart in range(2):
            self.samples(metrics.Collector(), *silent, tables={"frontends": []})
        self.assertEqual(self.kinds(), ["proxy_down"])
        for _restart in range(2):
            self.samples(metrics.Collector(), (30, 30, "socket", 1))
        self.assertEqual(self.kinds(), ["proxy_down", "proxy_up"])

    def test_a_dead_server_is_told_once_over_restarts(self):
        for _restart in range(2):
            collector = metrics.Collector()
            for since in (5, 40, 50):
                collector._track_states([{**self.server("DOWN", "L4CON"), "since": since}])
                if since == 5 and not _restart:
                    self.assertEqual(self.kinds(), [])  # it may just be starting
        self.assertEqual(self.kinds(), ["server_down"])
        for _restart in range(2):
            metrics.Collector()._track_states([{**self.server("UP", "L4OK"), "since": 5}])
        self.assertEqual(self.kinds(), ["server_down", "server_up"])

    def test_long_requests_are_not_slow_ones(self):
        rows = metrics.parse_csv(
            "# pxname,svname,mode,rtime,ttime\nshop,BACKEND,http,20,3600000\ndesk,BACKEND,tcp,0,900\n"
        )
        self.assertEqual([row["latency"] for row in rows], [20, 900])
        traffic = stats.Traffic()
        entry = {"term": "", "type": "http", "fe": "web", "be": "shop", "srv": "one", "bytes": 5, "status": 200, "ms": 20, "wait": 20}
        for changed in ({}, {"ms": 3_600_000, "wait": 5}, {"ms": 3_600_000, "wait": 0, "status": 101}):
            traffic.observe({**entry, **changed})
        self.assertLessEqual(traffic._latency["shop", "BACKEND"], 20)
        self.assertGreater(traffic._latency["shop", "BACKEND"], 19)

    @staticmethod
    def server(status, code):
        return {
            "kind": "server", "proxy": "shop", "server": "web", "status": status,
            "check_code": code, "check": "", "address": "",
        }

    def test_reload_does_not_report_a_dead_server_as_recovered(self):
        collector = metrics.Collector()
        with patch.object(metrics.journal, "add_event") as add_event:
            for status, code in [
                ("UP", "L4OK"), ("DOWN", "L4CON"),          # it stops
                ("UP", "INI"), ("UP 1/3", "L4CON"), ("DOWN", "L4CON"),  # reload
                ("UP", "L4OK"),                              # it returns
            ]:
                collector._track_states([self.server(status, code)])
        self.assertEqual([call.args[0] for call in add_event.call_args_list], ["server_down", "server_up"])


    def test_total_counts_requests_once_and_knows_the_response_time(self):
        def rows(requests, connections):
            common = {
                "status": "OPEN", "sessions": 1, "queue": 0, "since": 0, "check": "", "check_code": "",
                "weight": 1, "active": 1, "address": "", "bin": 0, "bout": 0,
                "s2": 0, "s3": 0, "s4": 0, "s5": 0, "conn": connections,
            }
            return [
                {**common, "proxy": "web", "server": "FRONTEND", "kind": "frontend", "mode": "tcp", "req": 0, "latency": 90},
                {**common, "proxy": "rpm_terminated_1", "server": "FRONTEND", "kind": "frontend", "mode": "http", "req": requests, "latency": 0},
                {**common, "proxy": "shop", "server": "BACKEND", "kind": "backend", "mode": "http", "req": requests, "latency": 40},
            ]

        collector = metrics.Collector()
        stored = {}
        with (
            patch.object(metrics.journal, "store_minute", side_effect=lambda _ts, data: stored.update(data)),
            patch.object(metrics.time, "time", side_effect=[6000, 6010, 6070]),
        ):
            for sample in (rows(0, 0), rows(30, 9), rows(30, 9)):
                with patch.object(collector, "_fetch", return_value=("socket", sample)):
                    collector.sample()
        self.assertEqual((stored["*"]["req"], stored["*"]["ms"]), (30, 40))
        self.assertEqual(stored["in:web"]["req"], 9)


class SiteWatchTests(JournalFixture):
    SERVERS = [
        {"backend_id": 1, "name": name, "address": address, "port": 80, "enabled": 1, "ssl": 0}
        for name, address in (("one", "10.0.0.1"), ("two", "10.0.0.2"), ("three", "10.0.0.3"))
    ]

    def setUp(self):
        super().setUp()
        self.engine = create_engine("sqlite://", poolclass=StaticPool)
        self.addCleanup(self.engine.dispose)
        models.Base.metadata.create_all(self.engine)
        self.watch = watch.SiteWatch()
        self.tables = {
            "routing_rules": [{"match_value": "a.example.com", "match_host": ""}],
            "frontends": [{"bind_port": port, "enabled": 1} for port in (80, 443)],
        }

    def check(self, *statuses, ok=True, up=True, ports=(443,)):
        """Statuses by port for each check; returns the events so far."""
        snapshot = {"ok": ok, "ts": 1, "proxies": {"shop": {"servers": {"one": {"up": up}}}} if ok else {}}
        items = [
            {"host": "a.example.com", "port": port, "address": "127.0.0.1", "tls": True, "backend": "shop", "backend_id": None}
            for port in ports
        ]
        for status in statuses:
            values = status if isinstance(status, tuple) else (status,) * len(ports)
            results = {
                f"a.example.com:{port}": {"status": value, "ms": 5, "error": None if value else "refused"}
                for port, value in zip(ports, values)
            }
            with (
                patch.object(watch, "SessionLocal", lambda: Session(self.engine)),
                patch.object(watch.collector, "snapshot", snapshot), patch.object(watch.applied, "tables", return_value=self.tables),
                patch.object(watch.sitecheck, "targets", return_value=items), patch.object(watch.sitecheck, "check_all", return_value=results),
            ):
                self.watch.check()
        return [event["kind"] for event in reversed(journal.list_events())]

    def test_a_site_still_broken_after_its_server_returned_is_reported(self):
        self.assertEqual(self.check(0, 0, 0, up=False), [])
        self.assertEqual(self.check(502), [])  # it may still be starting
        self.assertEqual(self.check(502, 502, 502), ["site_down"])

    def test_nothing_is_said_when_all_is_explained_by_the_server(self):
        self.check(0, 0, 0, up=False)
        self.assertEqual(self.check(200), [])

    def test_a_silent_web_server_counts_and_marks_the_sites(self):
        self.assertEqual(self.check(0, 0, ok=False), [])
        self.assertEqual(journal.availability(1)["site:a.example.com"], [0])
        self.assertEqual(self.watch.trouble["shop"]["kind"], "site")
        self.assertEqual(self.check(502), [])
        self.assertEqual(self.check(200), [])

    def test_nothing_is_checked_before_the_first_apply(self):
        self.tables = {}
        self.check(0, 0, ok=False)
        self.assertEqual(self.watch.sites, {})

    def test_a_service_without_checks_is_left_alone(self):
        self.tables["backends"] = [{"id": 1, "name": "shop"}]
        self.tables["servers"] = [{**server, "check": index == 0} for index, server in enumerate(self.SERVERS)]
        self.assertEqual(self.check(0, 0), ["site_down"])  # one server is still checked
        self.tables["servers"][0]["enabled"] = 0
        with patch.object(watch.journal, "store_minute") as store:
            self.assertEqual(self.check(0, 0, 200, 0, 0), ["site_down"])
        store.assert_not_called()
        self.assertEqual((self.watch.sites, self.watch.trouble), ({}, {}))
        self.tables["servers"] = []  # they may be in the extra directives
        self.assertEqual(self.check(200), ["site_down", "site_up"])

    def test_a_passthrough_route_without_checks_is_left_alone(self):
        for check, expected in ((False, {"rpm_pt_tls_3"}), (True, set())):
            route = {"id": 3, "domains": ["a.example.com"], "health_check": check}
            with patch.object(watch.applied, "tables", return_value={"passthrough_routes": [route]}):
                self.assertEqual(watch._unchecked(), expected)

    def test_a_restart_does_not_repeat_the_message(self):
        self.check((0, 301), (0, 301), ports=(443, 80))
        self.watch = watch.SiteWatch()
        self.assertEqual(self.check((0, 301), (0, 301), (0, 301), ports=(443, 80)), ["site_down"])
        self.watch = watch.SiteWatch()
        self.assertEqual(self.check((200, 301), ports=(443, 80)), ["site_down", "site_up"])
        self.assertEqual(journal.list_events()[0]["data"]["port"], 443)

    def test_the_worse_port_counts(self):
        for ports in ((443, 80), (80, 443)):
            with patch.object(watch.journal, "store_minute") as store:
                self.check((0, 301), ports=ports)
            self.assertEqual(store.call_args.args[1]["site:a.example.com"]["up"], 0)

    def test_names_of_passthrough_routes_in_both_forms(self):
        items = [{"host": "mail.example.com", "port": 443}, {"host": "new.example.com", "port": 443}]
        for domains in ('["Mail.example.com"]', ["mail.example.com"]):
            tables = {"frontends": self.tables["frontends"], "passthrough_routes": [{"domains": domains}]}
            with patch.object(watch.applied, "tables", return_value=tables):
                self.assertEqual(watch._only_applied(items), items[:1])

    def test_one_working_server_behind_a_gate_is_enough(self):
        tables = {"servers": self.SERVERS, "backends": [
            {"id": 1, "name": "shop", "sso": 1, "auth_users": "[]", "allow_networks": "", "ssl_to_backend": 0},
        ]}
        snapshot = {"proxies": {"shop": {"servers": {"three": {"status": "MAINT", "up": None}}}}}
        asked = []

        def probe(address, _port, **_options):
            asked.append(address)
            return {"status": 200 if address == "10.0.0.2" else 0}

        item = {"host": "a.example.com", "backend_id": 1}
        with (
            patch.object(watch.applied, "tables", return_value=tables), patch.object(watch.collector, "snapshot", snapshot),
            patch.object(watch.sitecheck, "probe", side_effect=probe),
        ):
            self.assertEqual(watch._behind_a_gate(item, {"status": 401}), {"status": 200})
            tables["servers"] = [self.SERVERS[0], self.SERVERS[2]]
            self.assertEqual(watch._behind_a_gate(item, {"status": 401}), {"status": 0})
        self.assertEqual(asked, ["10.0.0.1", "10.0.0.2", "10.0.0.1"])


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        self.addCleanup(self.engine.dispose)
        models.Base.metadata.create_all(self.engine)
        for owner, name, value in (
            (runtime, "CHOSEN_PATH", Path(folder.name) / "servers.json"), (runtime, "_chosen", {}),
            (runtime, "SessionLocal", lambda: Session(self.engine)), (guard, "SessionLocal", lambda: Session(self.engine)),
        ):
            patcher = patch.object(owner, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_refused_choice_does_not_happen_later(self):
        runtime._choose("shop/two", "drain")
        with patch.object(runtime.engines, "live", return_value="nginx"), \
                patch.object(runtime, "_push", side_effect=PrivilegedOperationError("busy")):
            for name, state in (("one", "maint"), ("two", "ready")):
                with self.assertRaises(PrivilegedOperationError):
                    runtime.set_server("shop", name, state)
        self.assertEqual(json.loads(runtime.CHOSEN_PATH.read_text()), {"shop/two": "drain"})
        self.assertEqual((runtime.server_state("shop", "one"), runtime.server_state("shop", "two")), ("ready", "drain"))

    def test_preparing_a_configuration_forgets_nothing(self):
        runtime._choose("shop/one", "maint")
        with patch.object(runtime.engines, "activate", return_value="active") as activate:
            runtime.active_config("nginx", "new", fresh=True)
        self.assertEqual(activate.call_args.args[3], set())
        self.assertEqual(runtime.server_state("shop", "one"), "maint")

    def test_a_configuration_applied_meanwhile_is_not_replaced_by_the_old_one(self):
        config, installed = ["old"], []

        def helper(_command, json_input, timeout):
            installed.append(json_input["active"])
            config[0] = "new"

        with (
            patch.object(runtime.engines, "live", return_value="nginx"), patch.object(runtime.engines, "read_live", lambda: config[0]),
            patch.object(runtime, "active_config", side_effect=lambda _name, text: f"active {text}"),
            patch.dict(runtime.engines.ACTIVE, {"nginx": Path("/nonexistent")}), patch.object(runtime, "run_helper", side_effect=helper),
        ):
            self.assertTrue(runtime._push("nginx"))
        self.assertEqual(installed, ["active old", "active new"])

    def test_tables_are_filled_after_a_restart_by_hand(self):
        with patch.object(control.engines, "control", return_value=(True, "")), patch.object(control.runtime, "sync") as sync:
            control.control("stop")
            sync.assert_not_called()
            control.control("restart")
            sync.assert_called_once_with(force=True)

    def test_old_sessions_and_events_go(self):
        now = auth.utcnow()
        with Session(self.engine) as db:
            for days in (1, 200):
                moment = now - timedelta(days=days)
                db.add(models.SecurityEvent(event_type="login_failed", created_at=moment))
                db.add(models.UserSession(
                    user_id=1, token_hash=str(days), csrf_token_hash="", created_at=moment, last_seen_at=moment, expires_at=moment,
                ))
            db.commit()
            runtime.forget_old(db)
            self.assertEqual([row.token_hash for row in db.query(models.UserSession)], ["1"])
            self.assertEqual(db.query(models.SecurityEvent).count(), 1)

    def test_visitors_who_signed_out_are_not_blocked(self):
        with Session(self.engine) as db:
            for days, address in ((31, "8.8.8.8"), (70, "8.8.4.4")):
                db.add(models.SecurityEvent(
                    event_type="portal_login", ip_address=address, created_at=auth.utcnow() - timedelta(days=days),
                ))
            db.add(models.SecurityEvent(event_type="portal_login_failed", ip_address="9.9.9.9", created_at=auth.utcnow()))
            db.commit()
            reasons = [guard.exempt_reason(db, address) for address in ("8.8.8.8", "8.8.4.4", "9.9.9.9")]
        self.assertEqual(reasons, ["signed_in", None, None])


class DiscoveryTests(unittest.TestCase):
    def serve(self, answer):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def loop():
            with contextlib.suppress(OSError):
                while True:
                    connection = listener.accept()[0]
                    with connection, contextlib.suppress(OSError):
                        connection.recv(4096)
                        answer(connection)

        threading.Thread(target=loop, daemon=True).start()
        return listener.getsockname()[1]

    def test_a_server_that_sends_a_byte_now_and_then_holds_nobody_up(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            def drip():
                connection, _ = listener.accept()
                with connection, contextlib.suppress(OSError):
                    connection.sendall(b"HTTP/1.1 200 OK\r\nX: ")
                    for _ in range(60):
                        connection.sendall(b"a")
                        time.sleep(0.1)
            threading.Thread(target=drip, daemon=True).start()
            started = time.monotonic()
            result = sitecheck.probe("127.0.0.1", listener.getsockname()[1], tls=False, host="a.example.com", timeout=0.4)
        self.assertEqual(result["error"], "timeout")
        self.assertLess(time.monotonic() - started, 2)

    def test_a_page_is_recognised(self):
        port = self.serve(lambda connection: connection.sendall(
            b"HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 61\r\n\r\n<html><TITLE lang=en>\n My &amp; home </Title></html>".ljust(110)
        ))
        found = discovery.identify("127.0.0.1", port)
        self.assertEqual((found["title"], found["status"], found["server"], found["scheme"]), ("My & home", 200, "x", "http"))

    def test_a_dripping_device_does_not_hold_the_search(self):
        def drip(connection):
            connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            while True:
                connection.sendall(b"a")
                time.sleep(0.1)

        port = self.serve(drip)
        started = time.monotonic()
        with patch.object(discovery, "PAGE_SECONDS", 0.5):
            self.assertEqual(discovery.identify("127.0.0.1", port)["status"], 200)
        self.assertLess(time.monotonic() - started, 3)

    def test_titles(self):
        started = time.monotonic()
        self.assertEqual(discovery._title(b"<title>" * 8000), "")
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertEqual(discovery._title(b"none"), "")
        self.assertEqual(discovery._title(b"<title"), "")

    def test_the_search_ends_with_the_service(self):
        self.addCleanup(observability.closing.clear)
        observability.closing.set()
        with patch.object(discovery.socket, "create_connection", side_effect=AssertionError):
            self.assertFalse(discovery._is_open(("192.0.2.1", 80)))
            self.assertIsNone(discovery.identify("192.0.2.1", 80))


class RuleTests(unittest.TestCase):
    def test_a_wildcard_hides_a_later_name_of_tls_rules_too(self):
        def rule(value, kind="sni"):
            return models.RoutingRule(rule_type=kind, match_value=value, match_host="")

        self.assertTrue(insights._hides(rule("*.example.com"), rule("app.example.com")))
        self.assertFalse(insights._hides(rule("app.example.com"), rule("*.example.com")))
        self.assertFalse(insights._hides(rule("*.example.com"), rule("app.example.com", "host")))


class SiteCheckTests(unittest.TestCase):
    def test_only_working_sites_can_break_and_closed_ones_do_not_count(self):
        good, bad = {"status": 200}, {"status": 503}
        result = sitecheck.compare(
            {"a": good, "b": good, "c": bad, "d": good},
            {"a": good, "b": bad, "c": bad, "d": bad},
            closed={"d"},
        )
        self.assertEqual([item["site"] for item in result if item["broken"]], ["b"])


if __name__ == "__main__":
    unittest.main()
