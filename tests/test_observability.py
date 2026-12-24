import contextlib
import io
import asyncio
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import journal, main, metrics, sitecheck
from app.accesslog import AccessLog, parse_line
from app.routes import observability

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
        self.assertEqual(log.hosts(), {"shop|shop.example.com": 2})
        self.assertEqual(log.summary()["errors"], [("502 shop.example.com/cart", 1)])
        first, second = (entry["id"] for entry in log.entries)
        self.assertEqual([entry["id"] for entry in log.since(first)], [second])
        # An open page keeps old requests while the manager restarts.
        self.assertGreater(first, 1_700_000_000_000)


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
        self.assertTrue(parts[0].startswith("event: history"))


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


class StateTests(JournalFixture):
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
                {**common, "proxy": "web", "server": "FRONTEND", "kind": "frontend", "mode": "tcp", "req": 0, "latency": 0},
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
