import unittest
from unittest.mock import patch

from app import safety


class SafetyTests(unittest.TestCase):
    def test_wildcard_bind_conflicts_with_specific_address(self):
        self.assertTrue(safety.bind_addresses_overlap("*", "127.0.0.1"))
        self.assertTrue(safety.bind_addresses_overlap("0.0.0.0", "10.0.0.2"))
        self.assertFalse(safety.bind_addresses_overlap("10.0.0.1", "10.0.0.2"))

    def test_wildcard_tls_domain_conflicts_with_child_only(self):
        self.assertTrue(safety.tls_domains_overlap("*.example.com", "mail.example.com"))
        self.assertTrue(safety.tls_domains_overlap("mail.example.com", "mail.example.com"))
        self.assertFalse(safety.tls_domains_overlap("*.example.com", "example.com"))
        self.assertFalse(safety.tls_domains_overlap("mail.example.com", "api.example.com"))

    def test_delete_token_round_trip(self):
        with patch.object(safety.time, "time", return_value=1000):
            token, phrase = safety.create_delete_token(
                "frontends",
                [{"id": 2, "name": "second"}, {"id": 1, "name": "first"}],
            )
            payload = safety.verify_delete_token(token, "frontends")
        self.assertEqual(phrase, "DELETE 2 FRONTENDS")
        self.assertEqual([item["id"] for item in payload["items"]], [1, 2])

    def test_delete_token_expires(self):
        with patch.object(safety.time, "time", return_value=1000):
            token, _ = safety.create_delete_token("backends", [{"id": 1, "name": "app"}])
        with patch.object(
            safety.time,
            "time",
            return_value=1000 + safety.DELETE_TOKEN_TTL_SECONDS + 1,
        ):
            with self.assertRaises(safety.DeleteTokenError):
                safety.verify_delete_token(token, "backends")


if __name__ == "__main__":
    unittest.main()
