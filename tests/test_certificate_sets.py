import unittest
from types import SimpleNamespace

from app import certificate_sets


def certificate(certificate_id, domain, san_domains=""):
    return SimpleNamespace(
        id=certificate_id,
        domain=domain,
        san_domains=san_domains,
        combined_path="/tmp/test.pem",
    )


class CertificateSetTests(unittest.TestCase):
    def test_wildcard_matches_exactly_one_label(self):
        self.assertTrue(
            certificate_sets.dns_name_matches("*.example.com", "app.example.com")
        )
        self.assertFalse(
            certificate_sets.dns_name_matches("*.example.com", "example.com")
        )
        self.assertFalse(
            certificate_sets.dns_name_matches("*.example.com", "a.b.example.com")
        )

    def test_detects_exact_name_covered_by_wildcard(self):
        with self.assertRaisesRegex(ValueError, "overlap"):
            certificate_sets.validate_certificate_set(
                [
                    certificate(1, "*.example.com"),
                    certificate(2, "app.example.com"),
                ],
                1,
                [],
                require_files=False,
            )

    def test_rejects_uncovered_host_rule(self):
        with self.assertRaisesRegex(ValueError, "not covered"):
            certificate_sets.validate_certificate_set(
                [certificate(1, "app.example.com")],
                1,
                ["other.example.com"],
                require_files=False,
            )

    def test_accepts_non_overlapping_certificates_and_san_coverage(self):
        result = certificate_sets.validate_certificate_set(
            [
                certificate(1, "app.example.com", "www.example.com"),
                certificate(2, "mail.example.net"),
            ],
            2,
            ["www.example.com", "mail.example.net"],
            require_files=False,
        )
        self.assertEqual(result["hostname_coverage"]["www.example.com"], 1)
        self.assertEqual(result["hostname_coverage"]["mail.example.net"], 2)

    def test_default_certificate_is_first_and_rest_are_deterministic(self):
        first = certificate(1, "z.example.com")
        second = certificate(2, "b.example.com")
        default = certificate(3, "default.example.com")
        links = [
            SimpleNamespace(
                certificate_id=first.id,
                certificate=first,
                is_default=False,
            ),
            SimpleNamespace(
                certificate_id=default.id,
                certificate=default,
                is_default=True,
            ),
            SimpleNamespace(
                certificate_id=second.id,
                certificate=second,
                is_default=False,
            ),
        ]
        ordered = certificate_sets.ordered_certificates(links)
        self.assertEqual([item.id for item in ordered], [3, 2, 1])


if __name__ == "__main__":
    unittest.main()
