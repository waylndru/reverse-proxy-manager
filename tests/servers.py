"""Hands a running installation from HAProxy to nginx, to Caddy and back.

Only for a machine that is thrown away afterwards; started by tests/install.sh:
    python3 tests/servers.py USERNAME PASSWORD
"""

import http.client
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
from pathlib import Path

BASE = "https://127.0.0.1:8888"
UNITS = {
    "haproxy": "haproxy.service", "nginx": "reverse-proxy-nginx.service", "caddy": "reverse-proxy-caddy.service",
}
COMPANION = "reverse-proxy-udp.service"  # the nginx that carries UDP for HAProxy
carries_udp = False
jar = http.cookiejar.CookieJar()
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
    urllib.request.HTTPCookieProcessor(jar),
)


def call(method: str, path: str, body=None, expect: int = 200):
    token = next((cookie.value for cookie in jar if cookie.name == "rpm_csrf"), "")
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


class Web(ThreadingHTTPServer):
    def handle_error(self, *_arguments):
        pass  # health checks hang up without reading the answer


def echo() -> None:
    listener = socket.create_server(("127.0.0.1", 9001))
    while True:
        connection, _address = listener.accept()
        connection.sendall(b"tcp says " + connection.recv(100))
        connection.close()


def packets() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 9002))
        while True:
            data, client = server.recvfrom(1000)
            if data:
                server.sendto(b"udp says " + data, client)


def computer(port: int, name: str, certificate: str) -> None:
    """Remote Desktop up to the encrypted part, where it repeats everything after its name."""
    listener = socket.create_server(("127.0.0.1", port))

    def session(connection: socket.socket) -> None:
        try:
            if len(connection.recv(100)) < 19:
                return  # a health check
            connection.sendall(bytes.fromhex("030000130ed000001234000200080008000000"))
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(certificate)
            with server.wrap_socket(connection, server_side=True) as inside:
                while data := inside.recv(100):
                    inside.sendall(f"{name} says ".encode() + data)
        except OSError:
            pass

    while True:
        threading.Thread(target=session, args=(listener.accept()[0],), daemon=True).start()


def desktop(name: str, address: str = "127.0.0.1") -> ssl.SSLSocket:
    """Connect like the Remote Desktop program: the name comes after the first answer."""
    connection = socket.create_connection((address, 3389), 5)
    connection.settimeout(8)
    connection.sendall(bytes.fromhex("030000130ee00000000000010008000b000000"))
    answer = connection.recv(100)
    assert answer[11:12] == b"\x02" and answer[15] == 8, answer.hex()
    return context.wrap_socket(connection, server_hostname=name)


def said(session: ssl.SSLSocket) -> bytes:
    session.sendall(b"hi")
    return session.recv(100)


def ask_udp(address: str = "127.0.0.1", port: int = 9300) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.connect((address, port))
        try:
            client.send(b"hi")
            return client.recv(100)
        except OSError:
            return b""


def is_running(unit: str) -> bool:
    return not subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode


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
    for computer_name in ("one", "two"):
        with desktop(f"{computer_name}.example.com") as session:
            assert said(session) == f"{computer_name} says hi".encode(), (name, computer_name)
    try:
        with desktop("three.example.com") as session:
            raise AssertionError(f"{name} knows a computer that is not there: {said(session)}")
    except OSError:
        pass
    if carries_udp:
        assert ask_udp() == b"udp says hi", f"{name} does not carry UDP"
    assert is_running(COMPANION) == (carries_udp and name == "haproxy"), name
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
    print(f"   {name} {call('GET', '/api/status')['version']} serves HTTP, TCP, RDP{' and UDP' if carries_udp else ''}", flush=True)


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


def manage(name: str, server: str = "") -> None:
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
    assert not ask_udp(own), f"{name} answers packets of a blocked client"
    # HAProxy forgets its tables on a reload; the manager has to fill them again.
    assert call("POST", "/api/changes/apply", {})["ok"]
    time.sleep(1)
    assert page(address=own)[0] in {0, 403}, f"{name} lets a blocked client in after a reload"
    assert not ask_udp(own), f"{name} answers packets of a blocked client after a reload"
    call("DELETE", f"/api/guard/blocks/{own}")
    time.sleep(1)
    assert page(address=own)[0] == 200, f"{name} keeps the client out"
    assert bool(ask_udp(own)) == carries_udp, f"{name} still ignores packets of the client"
    if carries_udp:
        live = call("GET", "/api/live")["proxies"]
        assert live["packets"]["servers"]["main"]["up"] is not False, live["packets"]
        call("POST", "/api/runtime/server", {"backend": "packets", "server": "main", "state": "maint"})
        time.sleep(1)
        assert not ask_udp(), f"{name} uses a server that was stopped by hand"
        call("POST", "/api/runtime/server", {"backend": "packets", "server": "main", "state": "ready"})
        time.sleep(1)
        assert ask_udp(), f"{name} does not use the server again"
    assistants(server or name)
    visitors(server or name)
    wildcard(server or name)
    working(server or name)


assistant_key = ""


def ask_assistant(tool: str, address: str = BASE, host: str = "", key: str = "", **arguments):
    """One question by the Model Context Protocol, without a browser session."""
    request = urllib.request.Request(f"{address}/mcp", data=json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments},
    }).encode(), headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {key or assistant_key}",
        "X-Real-IP": "8.8.8.8", **({"Host": host} if host else {}),
    })
    handler = urllib.request.HTTPSHandler(context=context)
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), handler).open(request, timeout=90) as response:
            result = json.load(response)["result"]
    except urllib.error.HTTPError as exc:
        return exc.code
    text = result["content"][0]["text"]
    return text if result["isError"] else json.loads(text)


def assistants(name: str) -> None:
    """An assistant comes to its public address, prepares a site and applies it on trial."""
    global assistant_key
    public, host = "https://127.0.0.1:8443", "mcp.example.com"
    if not assistant_key:
        assistant_key = call("POST", "/api/assistants/keys", {"name": "Test", "level": "apply"})["token"]
        certificate = call("POST", "/api/certificates", {"domain": host, "cert_type": "self-signed"})
        call("POST", "/api/frontends", {
            "name": "secure", "bind_address": "*", "bind_port": 8443, "mode": "http", "ssl_enabled": True,
            "ssl_cert_id": certificate["id"],
        })
        call("PUT", "/api/assistants", {"host": host})
        assert call("POST", "/api/changes/apply", {})["ok"]
    # The address in the header is written by the web server, not by the visitor.
    seen = ask_assistant("overview", public, host)
    assert isinstance(seen, dict) and seen["web_server"]["answers"], (name, seen)
    assert ask_assistant("overview", public, host, key="rpm_wrong") == 401
    assert ask_assistant("overview", public, "other.example.com") != 200
    for path in ("/", "/api/status", "/static/js/app.js", "/login"):
        request = urllib.request.Request(public + path, headers={"Host": host})
        try:
            urllib.request.urlopen(request, context=context, timeout=5)
            raise AssertionError(f"{name} shows {path} of the manager to everybody")
        except urllib.error.HTTPError as exc:
            assert exc.code == 404, (path, exc.code)
    new = f"by-assistant-{name}.example.com"
    made = ask_assistant("publish_site", public, host, hostname=new, target="http://127.0.0.1:9000", entry="web")
    assert made["prepared"] and not made["problem"], made
    assert page(host=new)[0] != 200
    review = ask_assistant("review_changes", public, host)
    assert review["waiting_to_be_applied"] and review["changes"], review
    result = ask_assistant("apply_changes", public, host, version=review["version"], minutes=2)
    assert isinstance(result, dict) and result["applied"] and result["owner_must_confirm_within_minutes"] == 2, result
    assert page(host=new)[0] == 200, f"{name}: the site of the assistant does not open"
    assert not result["you_may_keep_it"] and "owner" in ask_assistant("keep_changes", public, host)
    assert ask_assistant("undo_changes", public, host) == {"undone": True}
    time.sleep(1)
    assert page(host=new)[0] != 200, f"{name}: the trial was not undone"
    version = ask_assistant("review_changes", public, host)["version"]
    assert ask_assistant("discard_changes", public, host, version=version) == {"discarded": True, "changes_waiting": False}
    assert not call("GET", "/api/changes")["dirty"]
    # Unknown names go to a default service only as long as there is one.
    for default in ("app", ""):
        made = ask_assistant("change_entry_point", public, host, entry="web", default_service=default)
        assert made["prepared"] and not made["problem"], made
        call("PUT", "/api/assistants/keep", {"allowed": True})
        version = ask_assistant("review_changes", public, host)["version"]
        assert ask_assistant("apply_changes", public, host, version=version)["you_may_keep_it"]
        kept = ask_assistant("keep_changes", public, host)
        assert isinstance(kept, dict) and kept["kept"], kept
        call("PUT", "/api/assistants/keep", {"allowed": False})
        assert call("GET", "/api/changes")["pending"] is None
        assert (page(host="unknown.example.com")[0] == 200) == bool(default), (name, default)
    print("   an assistant prepares, applies and undoes a change", flush=True)


def visitors(name: str) -> None:
    """The sign-in page: a closed site, a wrong password, the right one and leaving."""
    site, portal, password = "closed.example.com", "login.example.com", "Visitor-test-1!"
    if not any(item["name"] == "closed" for item in call("GET", "/api/backends")):
        call("POST", "/api/portal/users", {"username": "anna", "display_name": "Anna", "password": password})
        call("PUT", "/api/portal", {"host": portal})
        entry = next(item for item in call("GET", "/api/frontends") if item["name"] == "secure")
        call("POST", "/api/services/publish", {
            "hostname": site, "target": "http://127.0.0.1:9000", "name": "closed", "frontend_id": entry["id"], "sso": True,
        })
        # The helper checks this inside the unit of the manager, where a hardening option once broke the pattern.
        assert call("POST", "/api/changes/apply", {})["ok"]

    def ask(host: str, path: str, cookie: str = "", form: str = "") -> tuple[int, str, str]:
        connection = http.client.HTTPSConnection("127.0.0.1", 8443, context=context, timeout=10)
        connection.request("POST" if form or path == "/logout" else "GET", path, form or None, {
            "Host": host, "Accept": "text/html", "Cookie": cookie, "Origin": f"https://{portal}",
            "Content-Type": "application/x-www-form-urlencoded",
        })
        answer = connection.getresponse()
        answer.read()
        cookies = [value.partition(";")[0] for key, value in answer.getheaders() if key.lower() == "set-cookie"]
        connection.close()
        return answer.status, answer.getheader("Location") or "", next((item for item in cookies if item.startswith("rpm_pass=")), "")

    status, location, _cookie = ask(site, "/hello")
    assert status == 302 and location.startswith(f"https://{portal}/"), (name, status, location)
    assert ask(portal, "/login", form="username=anna&password=wrong")[0] == 401, name
    status, _location, cookie = ask(portal, "/login", form=f"username=anna&password={password}")
    assert status == 303 and cookie, (name, status)
    assert ask(site, "/hello", cookie)[0] == 200, f"{name} does not let a visitor in"
    assert ask(portal, "/logout", cookie)[0] == 303, name
    time.sleep(1)
    assert ask(site, "/hello", cookie)[0] != 200, f"{name} lets a visitor in after leaving"
    print("   visitors sign in and out", flush=True)


def wildcard(name: str) -> None:
    """A rule for every name under a domain, behind the rules for single names."""
    entry = next(item for item in call("GET", "/api/frontends") if item["name"] == "web")
    if not any(rule["match_value"] == "*.wild.example.com" for rule in entry["routing_rules"]):
        service = next(item for item in call("GET", "/api/backends") if item["name"] == "app")
        call("POST", "/api/routes", {
            "frontend_id": entry["id"], "rule_type": "host", "match_value": "*.wild.example.com", "backend_id": service["id"],
        })
        assert call("POST", "/api/changes/apply", {})["ok"]
    assert [page(host=f"{host}wild.example.com")[0] == 200 for host in ("a.", "a.b.", "")] == [True, True, False], name


def sessions_stay() -> None:
    """Nobody's session ends because of the manager or of another change."""
    print("an open RDP session outlives the manager and a change", flush=True)
    with desktop("one.example.com") as session:
        assert said(session) == b"one says hi"
        subprocess.run(["systemctl", "restart", "reverse-proxy-manager.service"], check=True)
        for _ in range(60):
            time.sleep(1)
            try:
                if call("GET", "/api/status"):
                    break
            except OSError:
                continue
        backend = call("POST", "/api/services/rdp", {"hostname": "four.example.com", "address": "127.0.0.1", "target_port": 9012})
        assert call("POST", "/api/changes/apply", {})["ok"]
        with desktop("four.example.com") as other:
            assert said(other) == b"two says hi"
        assert said(session) == b"one says hi", "the session was cut"
        assert backend["name"] == "rdp-four"
    time.sleep(1)
    entries = [item for item in call("GET", "/api/requests") if item["type"] == "rdp"]
    assert any((item["host"], item["be"], item["srv"]) == ("one.example.com", "rdp-one", "main") for item in entries), entries
    live = call("POST", "/api/trace", {"url": "rdp://one.example.com"})
    assert live["outcome"] == "backend" and live["live"]["computer"], live


def open_udp() -> None:
    call("POST", "/api/services/port", {
        "name": "packets", "protocol": "udp", "port": 9300, "address": "127.0.0.1", "target_port": 9002,
    })


def udp_beside_haproxy() -> None:
    """HAProxy has no UDP, so an nginx of its own comes and goes with it."""
    global carries_udp
    print("UDP next to HAProxy", flush=True)
    open_udp()
    assert call("POST", "/api/changes/apply", {})["ok"]
    carries_udp = True
    working("haproxy")
    manage("haproxy-udp", "haproxy")
    for action, expected in (("restart", True), ("stop", False), ("start", True)):
        subprocess.run(["systemctl", action, "haproxy.service"], check=True)
        time.sleep(1)
        assert is_running(COMPANION) == expected, action
        assert bool(ask_udp()) == expected, action
    # Without the entry point the second nginx is not needed any more.
    entry = next(item for item in call("GET", "/api/frontends") if item["name"] == "front-packets")
    call("PATCH", f"/api/frontends/{entry['id']}/enabled", {"enabled": False})
    assert call("POST", "/api/changes/apply", {})["ok"]
    assert not is_running(COMPANION) and not ask_udp()
    call("PATCH", f"/api/frontends/{entry['id']}/enabled", {"enabled": True})
    assert call("POST", "/api/changes/apply", {})["ok"]
    working("haproxy")


def taken_udp_port(name: str) -> None:
    """A reload says nothing about a UDP port of another program, so it is looked up before."""
    entry = next(item for item in call("GET", "/api/frontends") if item["name"] == "front-packets")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as foreign:
        foreign.bind(("0.0.0.0", 9400))
        call("PUT", f"/api/frontends/{entry['id']}", {
            "name": "front-packets", "bind_address": "*", "bind_port": 9400, "mode": "udp",
            "default_backend_id": entry["default_backend_id"],
        })
        call("POST", "/api/changes/apply", {}, expect=400)
        working(name)
    call("POST", "/api/changes/discard", {})


def main() -> None:
    threading.Thread(target=Web(("127.0.0.1", 9000), Site).serve_forever, daemon=True).start()
    threading.Thread(target=echo, daemon=True).start()
    threading.Thread(target=packets, daemon=True).start()
    pair = "/tmp/computers.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=computer",
        "-keyout", pair, "-out", f"{pair}.crt",
    ], check=True, capture_output=True)
    with open(pair, "a") as file:
        file.write(Path(f"{pair}.crt").read_text())
    for port, name in ((9011, "one"), (9012, "two")):
        threading.Thread(target=computer, args=(port, name, pair), daemon=True).start()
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
    for name, port in (("one", 9011), ("two", 9012)):
        call("POST", "/api/services/rdp", {"hostname": f"{name}.example.com", "address": "127.0.0.1", "target_port": port})
    assert call("POST", "/api/changes/apply", {})["ok"]
    working("haproxy")
    manage("haproxy")
    sessions_stay()

    print("UDP needs nginx", flush=True)
    open_udp()
    call("POST", "/api/changes/apply", {}, expect=400)
    working("haproxy")
    call("POST", "/api/changes/discard", {})

    print("versions", flush=True)
    call("POST", "/api/engines/refresh")
    value = job()
    print("  ", {item["name"]: [channel["version"] for channel in item["channels"]] for item in value["servers"]})
    assert all(item["channels"][-1]["version"] for item in value["servers"]), value
    call("POST", "/api/engine", {"engine": "caddy"}, expect=409)

    # Both ways of updating nginx, each on some of the systems.
    beside = "ID=debian" in Path("/etc/os-release").read_text()
    for name, channel in (("nginx", "distribution"), ("caddy", "project")):
        print(f"install {name}", flush=True)
        install(name, channel)
        working("haproxy" if name == "nginx" else "nginx")
        if name == "nginx":
            udp_beside_haproxy()
            if beside:
                print("update nginx while it runs next to HAProxy", flush=True)
                install(name, "project")
                working("haproxy")
        switch(name)
        working(name)
        manage(name)
        if name != "nginx" or not beside:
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
    taken_udp_port("caddy")

    print("back to HAProxy and its own update", flush=True)
    switch("haproxy")
    working("haproxy")
    taken_udp_port("haproxy")
    install("haproxy", "project")
    working("haproxy")
    manage_again = call("POST", "/api/changes/apply", {})
    assert manage_again["ok"], manage_again
    working("haproxy")


main()
print("All three servers work")
