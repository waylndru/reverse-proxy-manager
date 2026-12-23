import http.server
import re
from pathlib import Path

ACME_WEBROOT = Path("/var/www/acme")
ACME_CHALLENGE_DIR = ACME_WEBROOT / ".well-known" / "acme-challenge"
ACME_CHALLENGE_PREFIX = "/.well-known/acme-challenge/"
ACME_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,256}$")


class ACMEChallengeRequestHandler(http.server.BaseHTTPRequestHandler):
    """Serve only individual RFC 8555 HTTP-01 challenge token files."""

    def _send_empty(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def _serve_challenge(self, include_body: bool) -> None:
        request_path = self.path.split("?", 1)[0]
        if not request_path.startswith(ACME_CHALLENGE_PREFIX):
            self._send_empty(404)
            return
        token = request_path[len(ACME_CHALLENGE_PREFIX):]
        if not ACME_TOKEN_RE.fullmatch(token):
            self._send_empty(404)
            return

        challenge_path = ACME_CHALLENGE_DIR / token
        try:
            if challenge_path.is_symlink() or not challenge_path.is_file():
                self._send_empty(404)
                return
            size = challenge_path.stat().st_size
            if size > 8192:
                self._send_empty(404)
                return
            content = challenge_path.read_bytes()
        except OSError:
            self._send_empty(404)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if include_body:
            self.wfile.write(content)

    def do_GET(self) -> None:
        self._serve_challenge(include_body=True)

    def do_HEAD(self) -> None:
        self._serve_challenge(include_body=False)

    def do_POST(self) -> None:
        self._send_empty(405)


def start_acme_server():
    ACME_WEBROOT.mkdir(parents=True, exist_ok=True)
    ACME_CHALLENGE_DIR.mkdir(parents=True, exist_ok=True)
    server = http.server.HTTPServer(
        ("127.0.0.1", 8402),
        ACMEChallengeRequestHandler,
    )
    server.serve_forever()
