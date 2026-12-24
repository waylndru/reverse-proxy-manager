"""The route check has to say the same as the web server, or that it cannot know."""

from app import changes, models, trace
from tests.test_services import ServiceFixture


class RouteCheckTests(ServiceFixture):
    def check(self, url="http://shop.example.com/", source=""):
        result = trace.trace(self.db, url, source, live=False)
        return result["outcome"], (result["backend"] or {}).get("name")

    def extra(self, text, item=None):
        (item or self.web).extra_config = text
        self.db.commit()

    def test_extra_directives_that_choose_a_service(self):
        self.web.default_backend_id = self.shop.id
        self.extra("use_backend api if { path_beg /x }")
        self.assertEqual(self.check("http://h.example.com/x"), ("backend", "api"))
        self.assertEqual(self.check("http://h.example.com/"), ("backend", "shop"))
        self.extra("use_backend api if { method POST }")
        self.assertEqual(self.check(), ("unknown", None))
        self.extra("use_backend shop if { method POST }")
        self.assertEqual(self.check(), ("backend", "shop"))
        self.extra("default_backend api")
        self.assertEqual(self.check(), ("backend", "api"))
        self.extra("use_backend %[path,map(/etc/haproxy/x.map)]")
        self.assertEqual(self.check(), ("unknown", None))
        self.rule(self.shop, "shop.example.com")
        self.assertEqual(self.check(), ("backend", "shop"))

    def test_an_undecided_way_is_not_closed_on_purpose(self):
        item = {"host": "h.example.com", "port": 80, "tls": False, "frontend_id": self.web.id}
        self.shop.maintenance = True
        self.web.default_backend_id = self.shop.id
        self.db.commit()
        self.assertEqual(changes._closed_on_purpose(self.db, [item]), {"h.example.com:80"})
        self.extra("use_backend api if { method GET }")
        self.assertEqual(changes._closed_on_purpose(self.db, [item]), set())

    def test_refusals_of_a_tcp_entry(self):
        self.web.mode = self.shop.mode = "tcp"
        self.web.default_backend_id = self.shop.id
        self.extra("tcp-request content reject if { src 192.0.2.4 }")
        self.assertEqual(self.check("tcp://h.example.com:80", "192.0.2.4"), ("refused", None))
        self.assertEqual(self.check("tcp://h.example.com:80", "192.0.2.5"), ("backend", "shop"))

    def test_order_of_the_extra_directives(self):
        self.rule(self.shop, "shop.example.com")
        for text, source, expected in (
            ("http-request return status 418\ntcp-request connection reject", "", "refused"),
            ("http-request deny if { method POST }\nhttp-request return status 418", "", "unknown"),
            ("http-request return status 418\nhttp-request deny if { method POST }", "", "418"),
            ("http-request deny if { method POST }\nhttp-request deny", "", "403"),
            ("http-request allow if { src 10.0.0.0/8 }\nhttp-request deny", "10.0.0.1", "backend"),
            ("http-request allow if { src 10.0.0.0/8 }\nhttp-request deny", "192.0.2.1", "403"),
            ("http-request allow if { src 10.0.0.0/8 }\nhttp-request deny", "", "unknown"),
            ("http-request set-header X-A 1 if { method POST }\nhttp-request deny", "", "403"),
            ("http-request auth", "", "401"),
        ):
            with self.subTest(text=text, source=source):
                self.extra(text)
                self.assertEqual(self.check(source=source)[0], expected)

    def test_refusals_come_before_the_validation_of_certificates(self):
        url = "http://shop.example.com/.well-known/acme-challenge/x"
        self.web.http_to_https = True
        self.db.commit()
        self.assertEqual(self.check(url)[0], "acme")
        self.assertEqual(self.check()[0], "301")
        self.web.http_to_https = False
        self.extra("http-request deny if { path_beg /.well-known }")
        self.assertEqual(self.check(url)[0], "403")
        self.extra("http-request deny unless { src 10.0.0.0/8 }")
        self.assertEqual(self.check(url, "192.0.2.1")[0], "403")
        self.assertEqual(self.check(url, "10.0.0.1")[0], "acme")

    def test_undecided_lines_of_a_service_are_shown(self):
        self.rule(self.shop, "shop.example.com")
        self.extra("http-request deny unless { src 10.0.0.0/8 }", self.shop)
        steps = trace.trace(self.db, "http://shop.example.com/", live=False)["steps"]
        self.assertEqual([step["state"] for step in steps if step["code"] == "extra_config"], ["warn"])
        self.assertEqual(self.check(source="192.0.2.1")[0], "403")

    def test_international_names(self):
        self.rule(self.shop, "xn--e1afmkfd.example.com")
        self.assertEqual(self.check("http://пример.example.com/"), ("backend", "shop"))
        with self.assertRaisesRegex(ValueError, "Enter an address"):
            self.check(f"http://{'п' * 70}.example.com/")

    def test_servers_without_weight_get_nobody(self):
        self.rule(self.shop, "shop.example.com")
        self.shop.servers[0].weight = 0
        self.db.commit()
        self.assertEqual(self.check()[0], "503")
        self.extra("server spare 10.0.0.9:80 backup", self.shop)
        self.assertEqual(self.check()[0], "backend")
