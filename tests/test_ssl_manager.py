import subprocess
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from app import ssl_manager


class CertificatePathTests(unittest.TestCase):
    def test_safe_cert_dir_stays_under_certificate_root(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            cert_root = Path(temp_dir) / "certs"
            cert_root.mkdir()
            with patch.object(ssl_manager, "CERT_DIR", cert_root):
                destination = ssl_manager._safe_cert_dir("example.com")
                self.assertEqual(destination.parent, cert_root.resolve())

    def test_safe_cert_dir_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            cert_root = Path(temp_dir) / "certs"
            cert_root.mkdir()
            with patch.object(ssl_manager, "CERT_DIR", cert_root):
                with self.assertRaises(ValueError):
                    ssl_manager._safe_cert_dir("../outside")

    def test_safe_cert_dir_allocates_unique_directory_per_certificate(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            cert_root = Path(temp_dir) / "certs"
            cert_root.mkdir()
            with patch.object(ssl_manager, "CERT_DIR", cert_root):
                first = ssl_manager._safe_cert_dir("example.com")
                second = ssl_manager._safe_cert_dir("example.com")
            self.assertEqual(first.parent, cert_root.resolve())
            self.assertEqual(second.parent, cert_root.resolve())
            self.assertNotEqual(first, second)
            self.assertNotEqual(first.name, "example.com")

    def test_cert_expiry_is_naive_utc(self):
        result = subprocess.CompletedProcess(
            args=["openssl"],
            returncode=0,
            stdout="notAfter=Feb 26 01:04:06 2027 GMT\n",
            stderr="",
        )
        with patch.object(ssl_manager, "_openssl", return_value=result):
            expiry = ssl_manager.get_cert_expiry("/tmp/cert.pem")
        self.assertIsNone(expiry.tzinfo)
        self.assertEqual(expiry, datetime(2027, 2, 26, 1, 4, 6))


if __name__ == "__main__":
    unittest.main()
