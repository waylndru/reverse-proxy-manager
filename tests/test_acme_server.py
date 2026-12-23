import http.client
import http.server
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from app import acme_server



class ACMEChallengeServerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.challenge_dir = Path(self.temp_dir.name) / ".well-known" / "acme-challenge"
        self.challenge_dir.mkdir(parents=True)
        self.path_patch = patch.object(
            acme_server,
            "ACME_CHALLENGE_DIR",
            self.challenge_dir,
        )
        self.path_patch.start()
        self.server = http.server.HTTPServer(
            ("127.0.0.1", 0),
            acme_server.ACMEChallengeRequestHandler,
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            daemon=True,
        )
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.path_patch.stop()
        self.temp_dir.cleanup()

    def request(self, method, path):
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.server.server_port,
            timeout=2,
        )
        connection.request(method, path)
        response = connection.getresponse()
        result = (
            response.status,
            response.read(),
            dict(response.getheaders()),
        )
        connection.close()
        return result

    def test_serves_only_an_exact_challenge_token(self):
        token = "Abc_123-valid-token"
        content = b"Abc_123-valid-token.thumbprint"
        (self.challenge_dir / token).write_bytes(content)

        status, body, headers = self.request(
            "GET",
            f"/.well-known/acme-challenge/{token}",
        )

        self.assertEqual(status, 200)
        self.assertEqual(body, content)
        self.assertEqual(headers["Content-Type"], "text/plain")
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_head_returns_headers_without_body(self):
        token = "head-token"
        content = b"head-token.thumbprint"
        (self.challenge_dir / token).write_bytes(content)

        status, body, headers = self.request(
            "HEAD",
            f"/.well-known/acme-challenge/{token}",
        )

        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["Content-Length"], str(len(content)))

    def test_directories_and_unrelated_paths_are_not_listed(self):
        for path in (
            "/",
            "/.well-known/",
            "/.well-known/acme-challenge",
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge/extra/token",
            "/.well-known/acme-challenge/%2e%2e",
        ):
            with self.subTest(path=path):
                status, body, _ = self.request("GET", path)
                self.assertEqual(status, 404)
                self.assertEqual(body, b"")

    def test_missing_symlink_and_oversized_files_are_rejected(self):
        outside = Path(self.temp_dir.name) / "outside"
        outside.write_text("secret", encoding="utf-8")
        symlink = self.challenge_dir / "linked-token"
        try:
            symlink.symlink_to(outside)
        except OSError:
            symlink = None
        (self.challenge_dir / "large-token").write_bytes(b"x" * 8193)

        rejected = ["missing-token", "large-token"]
        if symlink is not None:
            rejected.append("linked-token")
        for token in rejected:
            with self.subTest(token=token):
                status, body, _ = self.request(
                    "GET",
                    f"/.well-known/acme-challenge/{token}",
                )
                self.assertEqual(status, 404)
                self.assertEqual(body, b"")


if __name__ == "__main__":
    unittest.main()
