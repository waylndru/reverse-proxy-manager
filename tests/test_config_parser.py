import unittest

from app import protection
from app.config_parser import parse_haproxy_config


from app.engines.haproxy import TLS_DEFAULTS


class ConfigParserTests(unittest.TestCase):
    def test_own_protection_lines_are_recognised(self):
        parsed = parse_haproxy_config(f"""
frontend web
    bind *:80
    mode http
    {protection.BLOCKED_CONNECTION}
    {protection.BLOCKED_REQUEST}
{chr(10).join(protection.misdirected_lines(["mail.example.com", "*.nas.example.com"]))}
    use_backend rpm_portal if {{ hdr(host),host_only -i login.example.com }}
    default_backend app
backend app
    mode http
    http-request set-var(txn.rpm_pass) req.cook(rpm_pass)
    http-request deny deny_status 401 if !{{ var(txn.rpm_ok) -m bool }}
    http-request del-header Remote-User
    {protection.CLAIMS_LINE}
    http-request set-header X-Kept 1
    server one 10.0.0.1:80
""")
        self.assertEqual(parsed["frontends"][0]["extra_config"].strip(), "")
        self.assertEqual(parsed["backends"][0]["extra_config"].strip(), "http-request set-header X-Kept 1")
        self.assertTrue(any("sign-in" in item for item in parsed["warnings"]))

    def test_own_path_rules_stay_rules(self):
        parsed = parse_haproxy_config(f"""
frontend web
    bind *:80
    mode http
{chr(10).join(protection.path_lines(["/admin"]))}
    acl pathpfx_app path_beg -i /admin
    acl pathpfx_app {protection.CLEAN_PATH} -m beg -i /admin
    use_backend app if pathpfx_app
backend app
    mode http
    server one 10.0.0.1:80
""")
        entry = parsed["frontends"][0]
        self.assertEqual(entry["extra_config"].strip(), "")
        self.assertEqual([(rule["rule_type"], rule["match_value"]) for rule in entry["routing_rules"]], [("path_prefix", "/admin")])

    def test_parses_basic_frontend_and_backend(self):
        parsed = parse_haproxy_config(
            """
global
    maxconn 1000
defaults
    timeout connect 5s
    timeout client 50s
    timeout server 50s
frontend public
    bind *:8080
    mode http
    default_backend app
backend app
    mode http
    server app-1 127.0.0.1:9000 check
"""
        )
        self.assertEqual(parsed["frontends"][0]["name"], "public")
        self.assertEqual(parsed["backends"][0]["servers"][0]["port"], 9000)

    def test_rejects_unsupported_top_level_section(self):
        with self.assertRaisesRegex(ValueError, "Unsupported top-level section"):
            parse_haproxy_config(
                """
global
    maxconn 1000
resolvers dns
    nameserver local 127.0.0.53:53
"""
            )

    def test_duplicate_acl_names_and_use_backend_keep_all_host_rules(self):
        parsed = parse_haproxy_config(
            """
frontend web
    bind 127.0.0.1:18002 ssl crt-list /tmp/list.txt strict-sni
    mode http
    acl host_site hdr(host) -i site.example.com
    use_backend site if host_site
    acl host_site hdr(host) -i www.example.com
    use_backend site if host_site
backend site
    mode http
    server site 127.0.0.1:9000
"""
        )
        rules = parsed["frontends"][0]["routing_rules"]
        self.assertEqual(
            [(rule["rule_type"], rule["match_value"], rule["backend_name"]) for rule in rules],
            [
                ("host", "site.example.com", "site"),
                ("host", "www.example.com", "site"),
            ],
        )

    def test_ssl_fc_sni_rules_are_parsed_for_tls_tcp_frontends(self):
        parsed = parse_haproxy_config(
            """
frontend rdp
    bind *:3389 ssl crt /tmp/cert.pem
    mode tcp
    acl sni_rdp ssl_fc_sni -i pc.example.com
    use_backend rdp if sni_rdp
    default_backend rdp
backend rdp
    mode tcp
    server waylnd 10.0.0.5:3389
"""
        )
        rules = parsed["frontends"][0]["routing_rules"]
        self.assertEqual(
            [(rule["rule_type"], rule["match_value"], rule["backend_name"]) for rule in rules],
            [("sni", "pc.example.com", "rdp")],
        )

    def test_manager_acme_backend_is_not_imported(self):
        parsed = parse_haproxy_config(
            """
frontend web
    bind *:80
    mode http
    acl is_acme path_beg /.well-known/acme-challenge/
    use_backend acme_challenge if is_acme
    acl docs path_beg /docs
    use_backend app if docs
backend acme_challenge
    mode http
    server acme 127.0.0.1:8402
backend app
    mode http
    server a 10.0.0.1:80
"""
        )
        rules = parsed["frontends"][0]["routing_rules"]
        self.assertEqual(
            [(rule["rule_type"], rule["match_value"]) for rule in rules],
            [("path_prefix", "/docs")],
        )
        self.assertEqual([item["name"] for item in parsed["backends"]], ["app"])

    def test_acl_with_several_values_creates_one_rule_per_value(self):
        parsed = parse_haproxy_config(
            """
frontend web
    bind *:80
    mode http
    acl pt_acme hdr(host) -i mail.example.com autodiscover.example.com
    use_backend pt_acme if pt_acme
backend pt_acme
    mode http
    server exchange 10.0.0.6:80
"""
        )
        rules = parsed["frontends"][0]["routing_rules"]
        self.assertEqual(
            [(rule["rule_type"], rule["match_value"]) for rule in rules],
            [("host", "mail.example.com"), ("host", "autodiscover.example.com")],
        )

    def test_and_condition_is_kept_verbatim_with_its_order(self):
        [frontend] = parse_haproxy_config(
            """
frontend web
    bind *:80
    mode http
    acl api path_beg /api
    acl host_mail hdr(host) -i mail.example.com
    use_backend first if host_mail
    use_backend both if api host_mail
    use_backend last if api
    tcp-request connection reject if { src 10.0.0.9 }
"""
        )["frontends"]
        self.assertEqual(
            [rule["backend_name"] for rule in frontend["routing_rules"]], ["first"]
        )
        self.assertEqual(frontend["extra_config"].splitlines(), [
            "acl api path_beg /api",
            "acl host_mail hdr(host) -i mail.example.com",
            "use_backend both if api host_mail",
            "use_backend last if api",
            "tcp-request connection reject if { src 10.0.0.9 }",
        ])

    def test_every_bind_becomes_a_frontend(self):
        parsed = parse_haproxy_config(
            """
defaults
    mode http
    timeout connect 5000
frontend web
    bind :80,10.0.0.1:81
    bind *:443 ssl crt /etc/ssl/site.pem  # comment
    http-request redirect scheme https if !{ ssl_fc }
"""
        )
        self.assertEqual(parsed["defaults"]["timeout_connect"], "5000ms")
        self.assertEqual(
            [(f["name"], f["bind_address"], f["bind_port"], f["ssl_enabled"], f["http_to_https"])
             for f in parsed["frontends"]],
            [
                ("web", "*", 80, False, True),
                ("web_2", "10.0.0.1", 81, False, True),
                ("web_3", "*", 443, True, False),
            ],
        )

    def test_servers_with_unsupported_options_are_kept(self):
        [backend] = parse_haproxy_config(
            """
backend app
    mode http
    server a 10.0.0.1:80 check
    server b 10.0.0.2:80 check backup
    server c 10.0.0.3:443 ssl verify required ca-file /etc/my-ca.pem
"""
        )["backends"]
        self.assertEqual([server["name"] for server in backend["servers"]], ["a"])
        self.assertFalse(backend["ssl_to_backend"])
        self.assertFalse(backend["health_check"])
        self.assertEqual(backend["servers"][0]["weight"], 1)
        self.assertIn("server b 10.0.0.2:80 check backup", backend["extra_config"])
        self.assertIn("ca-file /etc/my-ca.pem", backend["extra_config"])

    def test_passthrough_split_is_undone_and_reported(self):
        parsed = parse_haproxy_config(
            """
frontend web
    bind 10.0.0.1:443
    mode tcp
    default_backend rpm_tls_terminate_2
frontend rpm_terminated_2
    bind 127.0.0.1:18002 accept-proxy ssl crt /x.pem alpn h2,http/1.1
    mode http
    default_backend app
backend rpm_tls_terminate_2
    mode tcp
    server local_tls 127.0.0.1:18002 send-proxy-v2
backend rpm_pt_tls_1
    mode tcp
    server passthrough_target 10.0.0.2:443
backend app
    mode http
    server a 10.0.0.3:80
"""
        )
        [frontend] = parsed["frontends"]
        self.assertEqual((frontend["name"], frontend["bind_address"], frontend["bind_port"]), ("web", "10.0.0.1", 443))
        self.assertTrue(frontend["ssl_enabled"])
        self.assertEqual([item["name"] for item in parsed["backends"]], ["app"])
        self.assertTrue(any("passthrough" in item for item in parsed["warnings"]))

    def test_built_in_tls_defaults_are_not_repeated(self):
        config = "global\n" + "".join(f"    {line}\n" for line in TLS_DEFAULTS) + "    nbthread 2\n"
        parsed = parse_haproxy_config(config)
        self.assertEqual(parsed["global"]["global_extra"], "nbthread 2")

    def test_udp_entries_are_reported(self):
        parsed = parse_haproxy_config(
            "backend app\n    server a 10.0.0.1:80\n#udp stream {\n#udp     server {\n#udp         listen 53 udp reuseport;\n#udp     }\n#udp }\n"
        )
        self.assertTrue(any("UDP" in item and "53" in item for item in parsed["warnings"]))
        self.assertEqual(parse_haproxy_config("#udp is done elsewhere\nglobal\n    nbthread 2\n")["warnings"], [])

    def test_values_of_defaults_reach_the_services(self):
        parsed = parse_haproxy_config("""
defaults
    mode http
    balance leastconn
    default-server inter 10s fall 5 weight 50
backend usual
    server a 10.0.0.1:80 check
backend own
    balance source
    default-server inter 3s
    server a 10.0.0.1:80 check
    server b 10.0.0.2:80 check weight 7
""")
        usual, own = parsed["backends"]
        self.assertEqual((usual["balance"], usual["health_check_interval"]), ("leastconn", "10s"))
        self.assertEqual((own["balance"], own["health_check_interval"]), ("source", "3s"))
        self.assertEqual([server["weight"] for server in own["servers"]], [50, 7])
        [other] = parse_haproxy_config("defaults\n    balance hdr(host)\nbackend a\n    server a 10.0.0.1:80\n")["backends"]
        self.assertEqual(other["extra_config"], "balance hdr(host)")

    def test_a_table_stays_with_the_lines_that_count(self):
        limits = """
    bind *:80
    mode http
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src{table}
    http-request deny if {{ sc_http_req_rate(0) gt 20 }}
"""
        parsed = parse_haproxy_config("listen app" + limits.format(table="") + "    server a 10.0.0.1:80\n")
        self.assertIn("stick-table", parsed["frontends"][0]["extra_config"])
        self.assertNotIn("stick-table", parsed["backends"][0]["extra_config"])
        parsed = parse_haproxy_config("listen app" + limits.format(table=" table app") + "    server a 10.0.0.1:80\n")
        self.assertIn("track-sc0 src table bk_app", parsed["frontends"][0]["extra_config"])
        self.assertIn("stick-table", parsed["backends"][0]["extra_config"])
        parsed = parse_haproxy_config("listen app" + limits.format(table="") + "    timeout server 5s\n")
        self.assertIn("stick-table", parsed["frontends"][0]["extra_config"])
        self.assertTrue(any("timeout server 5s" in item for item in parsed["warnings"]))

    def test_a_section_without_an_address_is_a_service(self):
        parsed = parse_haproxy_config(
            "frontend web\n    bind *:80\n    mode http\n    default_backend app\n"
            "listen app\n    mode http\n    http-request set-header X-A 1\n    server a 10.0.0.1:80\n"
        )
        self.assertEqual(parsed["frontends"][0]["default_backend_name"], "bk_app")
        self.assertIn("X-A", parsed["backends"][0]["extra_config"])
        self.assertEqual(parsed["warnings"], [])

    def test_small_changes_of_meaning_are_reported(self):
        parsed = parse_haproxy_config("""
frontend web
    bind *:80
    mode http
    redirect scheme https if !{ ssl_fc }
    use_backend app if { path_beg /API } || { path_beg -i /Other } || { path /1 }
    use_backend app if { hdr(host) -i a.example.com:8080 }
""")
        [frontend] = parsed["frontends"]
        self.assertEqual([rule["match_value"] for rule in frontend["routing_rules"]], ["/API", "/Other", "/1"])
        self.assertNotIn("exact", frontend["routing_rules"][0])
        self.assertIn("a.example.com:8080", frontend["extra_config"])
        [case] = [item for item in parsed["warnings"] if "case" in item]
        self.assertTrue(case.endswith("/API"))
        self.assertTrue(any("302" in item for item in parsed["warnings"]))

    def test_the_limit_of_an_entry_is_that_of_the_server(self):
        for text, expected in (("global\n maxconn 90000\n", 90000), ("defaults\n maxconn 70\n", 70), ("", 50000)):
            [frontend] = parse_haproxy_config(f"{text}frontend web\n bind *:80\n")["frontends"]
            self.assertEqual(frontend["maxconn"], expected)

    def test_tabs_after_keywords(self):
        parsed = parse_haproxy_config('frontend\tweb\n\tbind\t*:80\n\tacl\tb\tpath "/b"\n\tdefault_backend\tb\nbackend\tb\n\tserver\ta\t10.0.0.1:80\n')
        self.assertEqual([item["name"] for item in parsed["backends"]], ["b"])
        self.assertEqual(len(parsed["backends"][0]["servers"]), 1)

    def test_only_sections_of_the_manager_are_left_out(self):
        parsed = parse_haproxy_config(
            "frontend stats\n    bind *:81\n    default_backend rpm_shop\nbackend rpm_shop\n    server a 10.0.0.1:80\n"
            "backend rpm_blocked\n    stick-table type ipv6 size 100k expire 24d store gpc0\n"
        )
        self.assertEqual([item["name"] for item in parsed["frontends"] + parsed["backends"]], ["stats", "rpm_shop"])

    def test_addresses_without_a_field_do_not_stop_the_import(self):
        parsed = parse_haproxy_config(
            "frontend web\n    bind ${IP}:80\n    bind *:81\nbackend b\n    server a ${HOST}:80\n"
        )
        self.assertEqual([item["bind_port"] for item in parsed["frontends"]], [81])
        self.assertTrue(any("${IP}:80" in item for item in parsed["warnings"]))
        self.assertIn("server a ${HOST}:80", parsed["backends"][0]["extra_config"])

    def test_quoted_health_check_path(self):
        for value, field, extra in (('"/up"', "/up", ""), ('"/a b"', "/", 'option httpchk GET "/a b"')):
            [backend] = parse_haproxy_config(f"backend a\n    mode http\n    option httpchk GET {value}\n")["backends"]
            self.assertEqual((backend["health_check_uri"], backend["extra_config"]), (field, extra))


if __name__ == "__main__":
    unittest.main()
