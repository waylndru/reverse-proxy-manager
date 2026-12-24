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
    http-request set-header X-Kept 1
    server one 10.0.0.1:80
""")
        self.assertEqual(parsed["frontends"][0]["extra_config"].strip(), "")
        self.assertEqual(parsed["backends"][0]["extra_config"].strip(), "http-request set-header X-Kept 1")
        self.assertTrue(any("sign-in" in item for item in parsed["warnings"]))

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


if __name__ == "__main__":
    unittest.main()
