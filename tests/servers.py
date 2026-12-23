"""Hands a running installation from HAProxy to nginx, to Caddy and back.

Only for a machine that is thrown away afterwards; started by tests/install.sh:
    python3 tests/servers.py USERNAME PASSWORD
"""

import http.cookiejar
import json
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = "https://127.0.0.1:8888"
UNITS = {
    "haproxy": "haproxy.service", "nginx": "reverse-proxy-nginx.service", "caddy": "reverse-proxy-caddy.service",
}
jar = http.cookiejar.CookieJar()
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
    urllib.request.HTTPCookieProcessor(jar),
)


def call(method: str, path: str, body=None, expect: int = 200):
    token = next((cookie.value for cookie in jar if cookie.name == "hpm_csrf"), "")
    request = urllib.request.Request(
        BASE + path, method=method, data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-CSRF-Token": token},
    )
    try:
        with opener.open(request, timeout=200) as response:
            status, text = response.status, response.read()
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read()
    assert status in {expect, 201 if expect == 200 else expect}, f"{method} {path}: {status} {text[:900]}"
    return json.loads(text or b"null")


class Site(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "from": self.headers.get("X-Forwarded-For")}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_arguments):
        pass


def echo() -> None:
    listener = socket.create_server(("127.0.0.1", 9001))
    while True:
        connection, _address = listener.accept()
        connection.sendall(b"tcp says " + connection.recv(100))
        connection.close()


def page(host: str = "app.example.com", address: str = "127.0.0.1") -> tuple[int, str]:
    request = urllib.request.Request(f"http://{address}:8080/hello", headers={"Host": host})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except OSError as exc:
        return 0, str(exc)


def working(name: str) -> None:
    status, text = page()
    assert status == 200 and '"path": "/hello"' in text, (name, status, text)
    with socket.create_connection(("127.0.0.1", 9100), 5) as connection:
        connection.sendall(b"hi")
        assert connection.recv(100) == b"tcp says hi", name
    state = {
        server: [
            subprocess.run(["systemctl", question, unit], capture_output=True, text=True).stdout.strip()
            for question in ("is-active", "is-enabled")
        ] for server, unit in UNITS.items()
    }
    for server, (active, enabled) in state.items():
        assert (active == "active") == (server == name) and (enabled == "enabled") == (server == name), state
    # The service of the nginx package itself would fight for the ports.
    for question in ("is-active", "is-enabled"):
        assert subprocess.run(["systemctl", question, "--quiet", "nginx.service"]).returncode, (name, question)
    assert call("GET", "/api/status")["engine"] == name
    print(f"   {name} {call('GET', '/api/status')['version']} serves HTTP and TCP", flush=True)


def job() -> dict:
    for _ in range(400):
        value = call("GET", "/api/engines")
        if not value["job"].get("running"):
            assert value["job"]["ok"], value["job"]
            return value
        time.sleep(1)
    raise AssertionError("the installation takes too long")


def install(name: str, channel: str) -> None:
    offered = {
        item["id"]: item["version"] for server in call("GET", "/api/engines")["servers"]
        if server["name"] == name for item in server["channels"]
    }
    call("POST", f"/api/engines/{name}/install", {"channel": channel})
    found = next(server["version"] for server in job()["servers"] if server["name"] == name)
    assert found == offered[channel], f"{name}: {found} instead of {offered[channel]}"


def switch(name: str, **options) -> None:
    preview = call("GET", f"/api/engines/{name}/preview")
    assert not preview["error"] and not [note for note in preview["notes"] if note["kind"] == "blocking"], preview
    call("POST", "/api/engine", {"engine": name})
    assert call("GET", "/api/changes")["dirty"]
    result = call("POST", "/api/changes/apply", options)
    assert result["ok"], result


def manage(name: str) -> None:
    """Everyday work on the server that is in use."""
    extra = call("POST", "/api/backends", {
        "name": f"extra-{name}", "mode": "http", "balance": "roundrobin",
        "servers": [{"name": "one", "address": "127.0.0.1", "port": 9000}],
    })
    frontend = next(item for item in call("GET", "/api/frontends") if item["name"] == "web")
    call("POST", "/api/routes", {
        "frontend_id": frontend["id"], "rule_type": "host", "match_value": f"{name}.example.com",
        "backend_id": extra["id"],
    })
    assert page(host=f"{name}.example.com")[0] != 200
    assert call("POST", "/api/changes/apply", {})["ok"]
    assert page(host=f"{name}.example.com")[0] == 200, name
    assert not call("GET", "/api/changes")["dirty"]
    for _ in range(5):
        page()
    time.sleep(3)
    live = call("GET", "/api/live")
    assert live["ok"] and live["proxies"]["app"]["servers"]["one"]["up"] is not False, live
    entries = call("GET", "/api/requests")
    assert any(entry["be"] == "app" and entry["srv"] == "one" for entry in entries), entries[:3]
    own = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()[0]
    assert page(address=own)[0] == 200
    call("POST", "/api/guard/blocks", {"address": own})
    time.sleep(1)
    assert page(address=own)[0] in {0, 403}, f"{name} lets a blocked client in"
    call("DELETE", f"/api/guard/blocks/{own}")
    time.sleep(1)
    assert page(address=own)[0] == 200, f"{name} keeps the client out"
    working(name)


def main() -> None:
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 9000), Site).serve_forever, daemon=True).start()
    threading.Thread(target=echo, daemon=True).start()
    call("POST", "/api/auth/login", {"username": sys.argv[1], "password": sys.argv[2]})
    app = call("POST", "/api/backends", {
        "name": "app", "mode": "http", "balance": "roundrobin",
        "servers": [{"name": "one", "address": "127.0.0.1", "port": 9000, "check": True}],
    })
    raw = call("POST", "/api/backends", {
        "name": "raw", "mode": "tcp", "balance": "roundrobin",
        "servers": [{"name": "one", "address": "127.0.0.1", "port": 9001}],
    })
    call("POST", "/api/frontends", {
        "name": "web", "bind_address": "*", "bind_port": 8080, "mode": "http",
        "routing_rules": [
            {"rule_type": "host", "match_value": "app.example.com", "backend_id": app["id"], "priority": 10},
        ],
    })
    call("POST", "/api/frontends", {
        "name": "stream", "bind_address": "*", "bind_port": 9100, "mode": "tcp", "default_backend_id": raw["id"],
    })
    assert call("POST", "/api/changes/apply", {})["ok"]
    working("haproxy")
    manage("haproxy")

    print("versions", flush=True)
    call("POST", "/api/engines/refresh")
    value = job()
    print("  ", {item["name"]: [channel["version"] for channel in item["channels"]] for item in value["servers"]})
    assert all(item["channels"][-1]["version"] for item in value["servers"]), value
    call("POST", "/api/engine", {"engine": "caddy"}, expect=409)

    for name, channel in (("nginx", "distribution"), ("caddy", "project")):
        print(f"install {name}", flush=True)
        install(name, channel)
        working("haproxy" if name == "nginx" else "nginx")
        switch(name)
        working(name)
        manage(name)
        print(f"update {name} while it is in use", flush=True)
        install(name, "project")
        working(name)

    print("a switch that nobody confirms is undone", flush=True)
    switch("nginx", confirm_seconds=10)
    working("nginx")
    time.sleep(14)
    working("caddy")
    call("POST", "/api/changes/discard", {})
    assert not call("GET", "/api/changes")["dirty"]

    print("a foreign program on the port stops a change", flush=True)
    frontend = next(item for item in call("GET", "/api/frontends") if item["name"] == "stream")
    with socket.create_server(("0.0.0.0", 9200)):
        call("PUT", f"/api/frontends/{frontend['id']}", {
            "name": "stream", "bind_address": "*", "bind_port": 9200, "mode": "tcp",
            "default_backend_id": frontend["default_backend_id"],
        })
        call("POST", "/api/changes/apply", {}, expect=400)
        working("caddy")
    call("POST", "/api/changes/discard", {})

    print("back to HAProxy and its own update", flush=True)
    switch("haproxy")
    working("haproxy")
    install("haproxy", "project")
    working("haproxy")
    manage_again = call("POST", "/api/changes/apply", {})
    assert manage_again["ok"], manage_again
    working("haproxy")


main()
print("All three servers work")
