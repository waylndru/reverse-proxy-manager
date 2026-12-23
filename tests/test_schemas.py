import unittest

from pydantic import ValidationError

from app import schemas


class SchemaValidationTests(unittest.TestCase):
    def test_rejects_config_injection_in_name(self):
        with self.assertRaises(ValidationError):
            schemas.BackendCreate(name="good\nbackend injected", servers=[])

    def test_rejects_path_traversal_domain(self):
        with self.assertRaises(ValidationError):
            schemas.CertificateCreate(domain="../../etc", cert_type="self-signed")

    def test_rejects_top_level_section_in_extra_config(self):
        with self.assertRaises(ValidationError):
            schemas.BackendCreate(
                name="backend-1",
                extra_config="program worker\n  command /bin/false",
                servers=[],
            )

    def test_frontend_ssl_requires_certificate_source(self):
        with self.assertRaises(ValidationError):
            schemas.FrontendCreate(
                name="https",
                bind_port=443,
                ssl_enabled=True,
            )

    def test_tcp_frontend_ssl_requires_certificate_source(self):
        with self.assertRaises(ValidationError):
            schemas.FrontendCreate(
                name="tls-tcp",
                bind_port=443,
                mode="tcp",
                ssl_enabled=True,
            )

    def test_frontend_certificate_set_requires_selected_certificates(self):
        with self.assertRaises(ValidationError):
            schemas.FrontendCreate(
                name="https",
                bind_port=443,
                ssl_enabled=True,
                ssl_crt_list=True,
            )

    def test_frontend_certificate_set_defaults_to_first_certificate(self):
        frontend = schemas.FrontendCreate(
            name="https",
            bind_port=443,
            ssl_enabled=True,
            ssl_crt_list=True,
            ssl_certificate_ids=[3, 7],
            ssl_strict_sni=True,
        )
        self.assertEqual(frontend.ssl_default_certificate_id, 3)
        self.assertTrue(frontend.ssl_strict_sni)
        self.assertIsNone(frontend.ssl_cert_id)

    def test_frontend_certificate_set_rejects_unselected_default(self):
        with self.assertRaises(ValidationError):
            schemas.FrontendCreate(
                name="https",
                bind_port=443,
                ssl_enabled=True,
                ssl_crt_list=True,
                ssl_certificate_ids=[3, 7],
                ssl_default_certificate_id=9,
            )

    def test_frontend_accepts_named_certificate_set(self):
        frontend = schemas.FrontendCreate(
            name="https",
            bind_port=443,
            ssl_enabled=True,
            ssl_crt_list=True,
            ssl_certificate_set_id=12,
            ssl_strict_sni=True,
        )
        self.assertEqual(frontend.ssl_certificate_set_id, 12)
        self.assertEqual(frontend.ssl_certificate_ids, [])
        self.assertIsNone(frontend.ssl_default_certificate_id)

    def test_frontend_rejects_named_and_inline_set_together(self):
        with self.assertRaises(ValidationError):
            schemas.FrontendCreate(
                name="https",
                bind_port=443,
                ssl_enabled=True,
                ssl_crt_list=True,
                ssl_certificate_set_id=12,
                ssl_certificate_ids=[3],
                ssl_default_certificate_id=3,
            )

    def test_named_certificate_set_requires_selected_default(self):
        with self.assertRaises(ValidationError):
            schemas.CertificateSetCreate(
                name="Public services",
                certificate_ids=[3, 7],
                default_certificate_id=9,
            )

    def test_valid_backend(self):
        backend = schemas.BackendCreate(
            name="backend-1",
            mode="http",
            health_check_interval="5s",
            servers=[
                schemas.ServerCreate(
                    name="server-1",
                    address="127.0.0.1",
                    port=8080,
                )
            ],
        )
        self.assertEqual(backend.servers[0].port, 8080)

    def test_passthrough_rejects_local_target(self):
        with self.assertRaises(ValidationError):
            schemas.PassthroughRouteCreate(
                name="loop",
                frontend_id=1,
                domains=["mail.example.com"],
                target_address="127.0.0.1",
            )

    def test_passthrough_http01_rejects_wildcard_domain(self):
        with self.assertRaises(ValidationError):
            schemas.PassthroughRouteCreate(
                name="wildcard",
                frontend_id=1,
                domains=["*.example.com"],
                target_address="10.0.0.5",
                forward_acme=True,
            )

    def test_http01_certificate_rejects_wildcard(self):
        with self.assertRaises(ValidationError):
            schemas.CertificateCreate(
                domain="example.com",
                san_domains="*.example.com",
                cert_type="letsencrypt",
                challenge_type="http-01",
            )

    def test_dns01_certificate_accepts_wildcard_and_forces_renewal(self):
        certificate = schemas.CertificateCreate(
            domain="example.com",
            san_domains="*.example.com",
            cert_type="letsencrypt",
            challenge_type="dns-01",
            dns_provider_id=7,
            auto_renew=False,
        )
        self.assertEqual(certificate.san_domains, "*.example.com")
        self.assertTrue(certificate.auto_renew)

    def test_dns01_certificate_requires_provider(self):
        with self.assertRaises(ValidationError):
            schemas.CertificateCreate(
                domain="example.com",
                cert_type="letsencrypt",
                challenge_type="dns-01",
            )

    def test_extra_config_rejects_code_loading_variants(self):
        for line in (
            "lua-load-per-thread /x.lua", "lua-prepend-path /x", "insecure-fork-wanted",
            "no lua-load /x", '"lua-load" /x', "stats socket ipv4@*:9 level admin",
            "option external-check", "user root", ".if 1",
        ):
            with self.subTest(line=line), self.assertRaises(ValueError):
                schemas._extra_config(line)
        self.assertEqual(schemas._extra_config("# note\noption forwardfor"), "# note\noption forwardfor")


class RoundTripTests(unittest.TestCase):
    def test_everything_that_can_be_saved_is_also_returned(self):
        for saved, returned in ((schemas.BackendCreate, schemas.BackendOut), (schemas.FrontendCreate, schemas.FrontendOut)):
            self.assertEqual(set(saved.model_fields) - set(returned.model_fields), set())


if __name__ == "__main__":
    unittest.main()
