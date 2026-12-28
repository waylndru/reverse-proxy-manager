"""Reading the web servers of others, and moving their sites here."""

import datetime
import importlib.machinery
import importlib.util
import io
import json
import tarfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from app import models, moving
from app.engines.extras import translate
from app.moving import caddy, nginx, renewal
from app.moving.build import Around, build
from tests.test_services import ServiceFixture

_path = Path(__file__).resolve().parent.parent / "scripts" / "reverse-proxy-manager-privileged"
_spec = importlib.util.spec_from_loader("moving_helper", importlib.machinery.SourceFileLoader("moving_helper", str(_path)))
helper = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(helper)


def container(name, address, ports=(), **changes):
    return {
        "name": name, "image": "x", "running": True, "project": "home", "service": name, "one_off": False, "host_network": False,
        "labels": {}, "networks": {"home": address},
        "ports": [{"port": inner, "kind": kind, "host_port": outer, "host_address": ""} for inner, outer, kind in ports], **changes,
    }


PROXY = container("proxy", "172.18.0.2", [(80, 80, "tcp"), (443, 443, "tcp"), (443, 443, "udp"), (8080, 0, "tcp")])
AROUND = [PROXY, container("photos", "172.18.0.3"), container("api", "172.18.0.4", [(3000, 3100, "tcp")])]


def of_nginx(text, files=None, includes=None):
    return {"id": "container:proxy", "kind": "nginx", "main": "/n", "files": {"/n": text, **(files or {})}, "includes": includes or {}}


def of_caddy(routes, listen=(":443",), **more):
    text = json.dumps({"http": {"servers": {"srv0": {"listen": list(listen), "routes": routes, **more}}}})
    return {"id": "container:proxy", "kind": "caddy", "main": "/c", "files": {"/c": text}, "includes": {}}


class ReadingTests(TestCase):
    def read(self, server, name="proxy"):
        reader = {"nginx": nginx, "caddy": caddy}[server["kind"]]
        parsed, rows = build(reader.read(server), Around(AROUND, name))
        self.entries = {item["bind_port"]: item for item in parsed["frontends"]}
        self.services = {item["name"]: item for item in parsed["backends"]}
        self.rows = {(row.host, row.port): row for row in rows}

    def http(self, text, name="proxy", **more):
        self.read(of_nginx(f"events {{}} http {{ {text} }}", **more), name)

    def rules(self, port):
        return [(rule["match_host"], rule["match_value"], rule["backend_name"]) for rule in self.entries[port]["routing_rules"]]

    def test_includes_variables_and_upstreams(self):
        self.http(
            "include sites/*.conf; upstream app { least_conn; server photos:2283 weight=3; server 10.0.0.9:80 weight=1 max_conns=5; }",
            files={
                "/a": 'server { set $scheme_up http; set $to "api"; listen 80; server_name A.example.com;\n'
                      "include px; } # server { listen 81; }",
                "/b": "server { listen 80; server_name b.example.com; location / { proxy_pass http://app; } }",
                "/px": "location / { proxy_pass $scheme_up://$to:3000$request_uri; }",
            }, includes={"sites/*.conf": ["/a", "/b"], "px": ["/px"]},
        )
        self.assertEqual(self.rules(80), [("", "a.example.com", "api"), ("", "b.example.com", "photos")])
        # Published by Docker: this address survives a new container.
        self.assertEqual([self.services["api"]["servers"][0][key] for key in ("address", "port", "container")], ["127.0.0.1", 3100, "api:3000"])
        servers = self.services["photos"]["servers"]
        self.assertEqual([(item["address"], item["container"], item["weight"], item["max_connections"]) for item in servers],
                         [("172.18.0.3", "photos:2283", 3, 0), ("10.0.0.9", "", 1, 5)])
        self.assertEqual(self.services["photos"]["balance"], "leastconn")
        self.assertNotIn(81, self.entries)

    def test_the_longest_path_wins_as_in_nginx(self):
        self.http("""server { listen 80; server_name a.example.com;
            location / { proxy_pass http://photos:1; } location /api { proxy_pass http://api:3000; }
            location /api/v2/ { proxy_pass http://photos:2/new/; } location = /api/x { proxy_pass http://photos:3; }
            location /away/ { return 302 https://b.example.com$request_uri; } location /away/not { proxy_pass http://api:3000; } }""")
        self.assertEqual([value for _host, value, _name in self.rules(80)][:5], ["/api/x", "/away/not", "/api/v2/", "/api", "a.example.com"])
        self.assertTrue(all(host == "a.example.com" for host, value, _name in self.rules(80)[:5] if value.startswith("/")))
        moved = next(item for item in self.services.values() if item["servers"][0]["port"] == 2)
        self.assertEqual(translate(moved["extra_config"], tls=False).paths, [("/api/v2/", "/new/")])
        self.assertIn("{ path_beg /away/ } !{ path_beg /away/not }", self.entries[80]["extra_config"])

    def test_every_way_to_https(self):
        secure = "server { listen 443 ssl; server_name a.example.com b.example.com; location / { proxy_pass http://photos:1; } }"
        for plain in (
            "server { listen 80 default_server; server_name _; return 301 https://$host$request_uri; }",
            "server { listen 80; server_name a.example.com b.example.com; location / { return 301 https://$host$request_uri; } }",
            "server { listen 80; server_name a.example.com b.example.com; rewrite ^ https://$host$request_uri? permanent; }",
        ):
            with self.subTest(plain):
                self.http(plain + secure)
                self.assertTrue(self.entries[80]["http_to_https"])
                self.assertEqual(self.entries[80]["extra_config"], "")
        # Certbot writes it for every name, and other names stay without.
        self.http("""server { if ($host = a.example.com) { return 301 https://$host$request_uri; } listen 80; server_name a.example.com; return 404; }
            server { listen 80; server_name c.example.com; location / { proxy_pass http://photos:1; } }""")
        self.assertFalse(self.entries[80]["http_to_https"])
        self.assertIn("redirect scheme https code 301 if { hdr(host),host_only -i a.example.com }", self.entries[80]["extra_config"])
        self.assertIn("!{ path_beg /.well-known/acme-challenge/ }", self.entries[80]["extra_config"])

    def test_the_switch_of_nginx_proxy_manager(self):
        force = """set $test ""; if ($scheme = "http") { set $test "H"; } if ($request_uri = /.well-known/acme-challenge/test-challenge) { set $test "${test}T"; }
            if ($http_x_forwarded_proto = "https") { set $test "${test}S"; } if ($test = H) { return 301 https://$host$request_uri; }"""
        exploits = 'set $block 0; if ($query_string ~ "a{2}") { set $block 1; } if ($block = 1) { return 403; }'
        self.http(f"""server {{ listen 80; listen 443 ssl; server_name a.example.com; {force} {exploits}
            location ~* ^.*\\.(css|js)$ {{ proxy_cache x; proxy_pass http://photos:1; }} location / {{ proxy_pass http://photos:1; }} }}
            server {{ listen 81; server_name nginxproxymanager; location / {{ proxy_pass http://127.0.0.1:3000; }} }}""")
        self.assertEqual(self.rows["a.example.com", 80].to, ["https"])
        self.assertEqual(self.rows["a.example.com", 443].to, ["photos:1"])
        self.assertEqual({row.state for row in self.rows.values()}, {"ok"})

    def test_what_was_closed_never_opens(self):
        def state(inside, location="/"):
            self.http(f"server {{ listen 80; server_name a.example.com; {inside} location {location} {{ proxy_pass http://photos:1; }} }}")
            return next(iter(self.services.values()))

        for inside in (
            'auth_basic "x"; auth_basic_user_file pw;', "auth_request /auth;", "ssl_verify_client on;", "allow 10.0.0.1; deny 10.0.0.2; deny all;",
            "satisfy any; allow 10.0.0.1; deny all;", "if ($remote_addr != 10.0.0.1) { return 403; }", "if ($geoip_country_code = XX) { return 444; }",
            "set $ok 0; if ($remote_addr = 10.0.0.1) { set $ok 1; } if ($ok = 0) { return 403; }", "access_by_lua_file guard.lua;",
        ):
            with self.subTest(inside):
                self.assertTrue(state(inside)["maintenance"])
                self.assertEqual(self.rows["a.example.com", 80].state, "closed")
        self.assertEqual(state("allow 10.0.0.0/8; allow 192.168.1.1; deny all;")["allow_networks"], "10.0.0.0/8\n192.168.1.1")
        self.assertFalse(state("auth_basic off;")["maintenance"])
        state("deny 10.0.0.2;")
        self.assertIn("http-request deny if { hdr(host),host_only -i a.example.com } { src 10.0.0.2 }", self.entries[80]["extra_config"])
        # A pattern with a password that has no counterpart: nobody gets in there.
        self.http("""server { listen 80; server_name a.example.com; location / { proxy_pass http://photos:1; }
            location ~ ^/(x|y)+/admin { auth_basic "x"; proxy_pass http://photos:1; } location /in { internal; proxy_pass http://photos:1; } }""")
        self.assertIn("http-request deny if { hdr(host),host_only -i a.example.com } { path_reg", self.entries[80]["extra_config"])

    def test_what_cannot_come_along_is_named(self):
        for inside, code in (
            ("root /srv/a;", "files"), ("root /srv/a; location / { try_files $uri =404; } location /api { proxy_pass http://api:3000; }", "files"),
            ("location / { fastcgi_pass php:9000; }", "program"), ("location / { proxy_pass http://unix:/run/a.sock; }", "socket"),
            ("location / { proxy_pass http://127.0.0.1:3000; }", "inside"), ("location / { proxy_pass http://unknown:80; }", "name"),
            ("location / { proxy_pass http://$arg_to; }", "address"), ("location / { return 302 https://$arg_to/; }", "redirect"),
        ):
            with self.subTest(inside):
                self.http(f"server {{ listen 80; server_name a.example.com; {inside} }}")
                self.assertEqual(self.rows["a.example.com", 80].state, "lost")
                self.assertIn(code, [item.code for item in self.rows["a.example.com", 80].troubles])
                self.assertEqual(self.entries, {})
        self.http("server { listen 80 default_server; root /var/www/html; server_name _; location / { try_files $uri =404; } }")
        self.assertEqual(self.rows, {})  # "Welcome to nginx!" is nobody's site

    def test_a_lost_site_is_not_answered_by_another(self):
        self.http("""server { listen 80 default_server; server_name a.example.com; location / { proxy_pass http://photos:1; } }
            server { listen 80; server_name b.example.com; root /srv/b; }""")
        self.assertEqual(self.entries[80]["default_backend_name"], "photos")
        self.assertIn("return status 503 if { hdr(host),host_only -i b.example.com }", self.entries[80]["extra_config"])

    def test_headers_follow_the_rules_of_nginx(self):
        self.http("""proxy_set_header X-Outer 1; add_header X-Page outer; server { listen 80; server_name a.example.com;
            location / { proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Me "a $remote_addr 5%";
              proxy_hide_header X-Powered-By; proxy_read_timeout 10m; proxy_pass http://photos:1; }
            location /out { proxy_pass https://site.example.org; } }""")
        inner = next(item for item in self.services.values() if item["servers"][0]["port"] == 1)
        self.assertEqual(inner["extra_config"].splitlines(), [
            'http-request set-header X-Me "a %[src] 5%%"', "http-response del-header X-Powered-By", "http-response set-header X-Page outer",
            "timeout server 10m",
        ])
        self.assertTrue(inner["forward_headers"])
        outside = next(item for item in self.services.values() if item is not inner)
        self.assertIn("http-request set-header Host site.example.org", outside["extra_config"])
        self.assertIn("X-Outer 1", outside["extra_config"])
        self.assertTrue(outside["ssl_to_backend"])
        for item in self.services.values():
            self.assertEqual(translate(item["extra_config"], tls=False).blocking, [])

    def test_ports_that_docker_does_not_publish(self):
        self.http("server { listen 8080; server_name a.example.com; location / { proxy_pass http://photos:1; } }")
        self.assertEqual((self.entries, self.rows), ({}, {}))

    def test_streams(self):
        self.read(of_nginx("""stream { map $ssl_preread_server_name $to { a.example.com photos:443; default api:443; }
            server { listen 443; ssl_preread on; proxy_pass $to; } server { listen 443 udp; proxy_pass photos:53; } }"""))
        self.assertEqual(self.entries[443]["mode"], "udp")  # the later one of both
        self.assertEqual({(row.host, row.protocol) for row in self.rows.values()}, {("a.example.com", "tcp"), ("", "tcp")})

    def test_nginx_of_the_system(self):
        self.http("server { listen 127.0.0.1:80; server_name a.example.com; location / { proxy_pass http://localhost:3100; } }", name="")
        self.assertEqual(self.entries[80]["bind_address"], "127.0.0.1")
        self.assertEqual(self.services["api"]["servers"][0]["container"], "api:3000")

    # --- Caddy ---

    @staticmethod
    def proxy(dial="photos:1", **more):
        return {"handler": "reverse_proxy", "upstreams": [{"dial": dial}], **more}

    def test_caddy(self):
        inner = [
            {"handle": [{"handler": "encode"}, self.proxy()]},
        ]
        api = {"match": [{"path": ["/api/*"]}], "handle": [{"handler": "subroute", "routes": [
            {"handle": [{"handler": "rewrite", "strip_path_prefix": "/api"}]}, {"handle": [self.proxy("api:3000")]}]}]}
        self.read(of_caddy([{"match": [{"host": ["a.example.com"]}], "handle": [{"handler": "subroute", "routes": [api, *inner]}], "terminal": True}]))
        self.assertEqual(self.rules(443), [("a.example.com", "/api/", "api"), ("", "a.example.com", "photos")])
        self.assertEqual(translate(self.services["api"]["extra_config"], tls=True).paths, [("/api/", "/")])
        self.assertTrue(self.services["photos"]["compression"] and self.services["photos"]["forward_headers"])
        self.assertTrue(self.entries[443]["http3"])
        self.assertTrue(self.entries[80]["http_to_https"])
        self.assertIsNone(self.entries[443]["default_backend_name"])
        self.assertEqual(self.entries[443]["certificates"], {"a.example.com": ("a.example.com",)})

    def test_caddy_keeps_doors_closed(self):
        def site(*routes):
            self.read(of_caddy([{"match": [{"host": ["a.example.com"]}], "handle": [{"handler": "subroute", "routes": list(routes)}]}]))
            return self.services["photos"]

        everybody = {"handle": [self.proxy()]}
        password = {"handler": "authentication", "providers": {"http_basic": {}}}
        self.assertTrue(site({"handle": [password, self.proxy()]})["maintenance"])
        self.assertTrue(site({"handle": [password]}, everybody)["maintenance"])
        self.assertTrue(site({"match": [{"header": {"X-A": ["1"]}}], "handle": [{"handler": "static_response", "abort": True}]}, everybody)["maintenance"])
        self.assertEqual(
            site({"match": [{"not": [{"remote_ip": {"ranges": ["10.0.0.0/8"]}}]}], "handle": [{"handler": "static_response", "status_code": 403}]},
                 everybody)["allow_networks"], "10.0.0.0/8")
        site({"match": [{"path": ["/admin/*"]}], "handle": [password]}, everybody)
        self.assertIn("http-request deny if { hdr(host),host_only -i a.example.com } { path_beg /admin/ }", self.entries[443]["extra_config"])

    def test_a_wildcard_leaves_closer_names_alone(self):
        self.read(of_caddy([
            {"match": [{"host": ["a.example.com"]}], "handle": [self.proxy()]},
            {"match": [{"host": ["*.example.com"]}], "handle": [{"handler": "static_response", "status_code": 404}]},
        ]))
        self.assertIn("{ hdr(host),host_only -m end -i .example.com } !{ hdr(host),host_only -i a.example.com }", self.entries[443]["extra_config"])


class MovingTests(ServiceFixture):
    """All of the way into the saved configuration, with certificates that are not real."""

    def setUp(self):
        super().setUp()
        self.db.query(models.RoutingRule).delete()
        self.db.query(models.Frontend).delete()
        self.db.commit()
        self.names = {"A": ["a.example.com"], "W": ["*.example.org"], "B": ["b.example.com", "x.example.org"]}
        self.saved = []

        def save(domain, pem, key):
            self.saved.append(domain)
            return {"cert_path": "/dev/null", "key_path": "/dev/null", "combined_path": "/dev/null",
                    "expires_at": datetime.datetime(2030, 1, 1)}

        for item in (
            patch.object(moving.containers, "listed", return_value=AROUND), patch.object(moving, "_names", side_effect=lambda pem: self.names[pem]),
            patch.object(moving, "_fits", return_value=""), patch.object(moving.ssl_manager, "save_uploaded_cert", side_effect=save),
            patch.object(moving.ssl_manager, "delete_cert_files"),
            patch.object(moving, "_certificates", side_effect=lambda _server, wanted: {
                item: [(item[0], "key")] for item in wanted if item[0] in self.names}),
        ):
            item.start()
            self.addCleanup(item.stop)

    def move(self, text, agreed=False):
        with patch.object(moving, "_fetch", return_value=[of_nginx(f"events {{}} http {{ {text} }}")]):
            return moving.move(self.db, "container:proxy", agreed)

    @staticmethod
    def site(host, certificate, to="photos:1"):
        return f"server {{ listen 443 ssl; server_name {host}; ssl_certificate {certificate}; ssl_certificate_key k; location / {{ proxy_pass http://{to}; }} }}"

    def test_sites_with_certificates(self):
        result = self.move(self.site("a.example.com", "A") + self.site("app.*", "W", "api:3000"))
        entry = self.db.query(models.Frontend).filter_by(bind_port=443).one()
        self.assertEqual([rule.match_value for rule in entry.routing_rules], ["a.example.com", "app.example.org"])
        self.assertEqual([link.certificate.domain for link in entry.certificate_set.certificate_links], ["a.example.com", "*.example.org"])
        self.assertEqual((result["surprises"], result["certificates"], entry.enabled), ([], 2, True))
        self.assertFalse(result["alone"])  # the services of the fixture were never applied
        # A service with the name of one that was here gets another.
        self.assertIn("api-2", {name for name, in self.db.query(models.Backend.name)})

    def test_a_site_without_its_certificate_is_not_forgotten(self):
        result = self.move(self.site("a.example.com", "A") + self.site("c.example.com", "missing"))
        self.assertEqual([(item["host"], item["troubles"][0]["code"]) for item in result["surprises"]], [("c.example.com", "certificate")])
        entry = self.db.query(models.Frontend).filter_by(bind_port=443).one()
        self.assertEqual([rule.match_value for rule in entry.routing_rules], ["a.example.com"])

    def test_nothing_is_lost_without_agreement(self):
        text = self.site("a.example.com", "A") + "server { listen 80; server_name f.example.com; root /srv; }"
        with self.assertRaisesRegex(ValueError, "confirmed"):
            self.move(text)
        self.assertEqual(self.db.query(models.Frontend).count(), 0)
        self.assertTrue(self.move(text, agreed=True)["ok"])

    def test_a_configuration_that_does_not_work_leaves_nothing_behind(self):
        with patch.object(moving, "_fits", return_value="bad"), self.assertRaisesRegex(ValueError, "bad"):
            self.move(self.site("a.example.com", "A"))
        self.assertEqual(self.db.query(models.Frontend).count(), 0)
        self.assertEqual(self.db.query(models.Certificate).filter_by(domain="a.example.com").count(), 0)
        self.assertTrue(moving.ssl_manager.delete_cert_files.called)

    def test_new_names_join_the_entry_point_that_is_here(self):
        plain = "server {{ listen 80; server_name {}; location / {{ proxy_pass http://photos:1; }} }}"
        self.move(plain.format("a.example.com"))
        self.move(plain.format("a.example.com b.example.com"))
        entry = self.db.query(models.Frontend).filter_by(bind_port=80).one()
        self.assertEqual([rule.match_value for rule in sorted(entry.routing_rules, key=lambda rule: rule.priority)], ["a.example.com", "b.example.com"])

    def test_haproxy_in_a_container(self):
        text = """defaults
 mode http
resolvers docker
 nameserver d 127.0.0.11:53

frontend web
 bind *:80
 default_backend web
backend web
 server a photos:2283 check resolvers docker init-addr libc,none
"""
        server = {"id": "container:proxy", "kind": "haproxy", "main": "/h", "files": {"/h": text}, "includes": {}}
        with patch.object(moving, "_fetch", return_value=[server]):
            moving.move(self.db, "container:proxy")
        service = self.db.query(models.Frontend).filter_by(bind_port=80).one().default_backend
        self.assertEqual([(item.address, item.port, item.container) for item in service.servers], [("172.18.0.3", 2283, "photos:2283")])

    def test_only_a_new_manager_moves_by_itself(self):
        with patch.object(moving, "look") as look:
            self.assertIsNone(moving.first_look(self.db))  # the fixture has services
            look.assert_not_called()
        self.assertEqual(moving.containers.setting(self.db, moving.LOOKED), "true")


class HelperTests(TestCase):
    def test_files_of_a_container(self):
        def archive(folder):
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode="w") as tar:
                for path, text in {
                    "nginx/nginx.conf": b"include conf.d/*.conf; # include no.conf;", "nginx/conf.d/a.conf": b"a", "nginx/conf.d/.b.conf": b"b",
                }.items():
                    info = tarfile.TarInfo(path)
                    info.size = len(text)
                    tar.addfile(info, io.BytesIO(text))
                link = tarfile.TarInfo("nginx/conf.d/c.conf")
                link.type, link.linkname = tarfile.SYMTYPE, "../../../../etc/shadow"
                tar.addfile(link)
            return data.getvalue() if folder.startswith("/etc/nginx") else None

        class Client:
            def __init__(self, *_args, **_options):
                pass

            def request(self, _method, path):
                self.data = archive(path.split("path=")[1])

            def getresponse(self):
                answer = io.BytesIO(self.data or b"")
                answer.status = 200 if self.data else 404
                return answer

            def close(self):
                pass

        with patch.object(helper, "Docker", Client):
            found = helper.nginx_files(helper.InContainer("x"), ["nginx"])
        self.assertEqual(set(found["files"]), {"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/a.conf"})  # never a file of this machine
        self.assertEqual(found["includes"]["conf.d/*.conf"][0], "/etc/nginx/conf.d/a.conf")

    def test_only_certificates_that_the_configuration_names(self):
        server = {"id": "nginx.service", "kind": "nginx", "place": helper.OnMachine(), "command": [], "environment": {}, "folder": "/"}
        files = {"main": "/n", "files": {"/n": "ssl_certificate /a.crt; ssl_certificate_key /a.key; # /etc/shadow"}, "includes": {}}
        with patch.object(helper, "server_on_machine", return_value=server), patch.object(helper, "server_files", return_value=files), \
                patch.object(helper, "read_json", return_value={"id": "nginx.service", "files": [["/etc/shadow", "/a.key"]]}):
            with self.assertRaisesRegex(helper.HelperError, "does not name"):
                helper.foreign_certificates()

    def test_only_web_servers_may_be_stopped(self):
        lines = {"proxy": ["nginx: worker process", "nginx: master process nginx -g daemon off;"], "db": ["postgres -D /data"],
                 "sly": ["sh -c nginx"], "edge": ["/usr/bin/caddy run --config /etc/caddy/Caddyfile"]}
        with patch.object(helper, "container_processes", side_effect=lines.__getitem__):
            self.assertEqual([name for name in lines if helper.may_stop(f"container:{name}")], ["proxy", "edge"])
            self.assertEqual(helper.server_command("proxy")[:2], ["nginx", "nginx"])
        self.assertFalse(helper.may_stop("ssh.service"))
        self.assertFalse(helper.may_stop("container:../x"))

    def test_a_container_gets_its_old_way_of_starting_back(self):
        calls = []
        details = {"HostConfig": {"RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 3}}}
        with patch.object(helper, "docker", side_effect=lambda method, path, body=None, **_: calls.append((method, path, body)) or details), \
                patch.dict(helper.policies, {}, clear=True):
            self.assertTrue(helper.is_enabled("container:web"))
            helper.start_with_machine("disable", ["container:web"])
            helper.stop_servers(["container:web"])
            helper.start_with_machine("enable", ["container:web"])
        self.assertEqual([call[2]["RestartPolicy"]["Name"] for call in calls if call[2]], ["no", "on-failure"])
        self.assertIn(("POST", "/containers/web/stop?t=5", None), calls)


class RenewalTests(ServiceFixture):
    def certificate(self, days, domain="a.example.com", san="b.example.com"):
        row = models.Certificate(
            domain=domain, san_domains=san, cert_type="upload", cert_path="/old", key_path="/old", combined_path="/old",
            expires_at=datetime.datetime.now() + datetime.timedelta(days=days),
        )
        self.db.add(row)
        self.db.commit()
        with patch.object(renewal.ssl_manager, "is_lets_encrypt", return_value=True):
            renewal.remember(self.db, [row])
        return row

    def run_with(self, **issue):
        fresh = {"cert_path": "/new", "key_path": "/new", "combined_path": "/new", "lineage_name": "x",
                 "expires_at": datetime.datetime.now() + datetime.timedelta(days=90)}
        with patch.object(renewal.ssl_manager, "request_letsencrypt", **(issue or {"return_value": fresh})) as asked, \
                patch.object(renewal.changes, "apply") as applied, patch.object(renewal.ssl_manager, "delete_cert_files"), \
                patch("app.container_labels._not_now", return_value=""), patch.dict(renewal._failed, {}):
            renewal.renew(self.db)
            renewal.renew(self.db)
        return asked, applied

    def test_shortly_before_the_end(self):
        early, late = self.certificate(60), self.certificate(10)
        asked, applied = self.run_with()
        self.assertEqual((asked.call_count, applied.call_count), (1, 1))
        self.assertEqual((early.cert_type, late.cert_type, late.cert_path, late.auto_renew), ("upload", "letsencrypt", "/new", True))

    def test_a_refusal_is_not_repeated_at_once(self):
        row = self.certificate(10)
        asked, applied = self.run_with(side_effect=RuntimeError("no"))
        self.assertEqual((asked.call_count, applied.call_count, row.cert_type), (1, 0, "upload"))

    def test_an_asterisk_needs_the_dns(self):
        self.certificate(10, "*.example.com", "")
        self.assertEqual(self.run_with()[0].call_count, 0)
        provider = models.DNSProvider(name="friend", provider="hostinger", credential_ref="a" * 32)
        provider.zones = ["example.com"]
        self.db.add(provider)
        self.db.commit()
        asked, _applied = self.run_with()
        self.assertEqual({key: asked.call_args.kwargs[key] for key in ("credential_ref", "dns_provider")}, {
            "credential_ref": "a" * 32, "dns_provider": "hostinger",
        })
