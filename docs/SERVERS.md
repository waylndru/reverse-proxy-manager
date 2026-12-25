# HAProxy, nginx and Caddy

Services, entry points, certificates and protection belong to the manager. The
web server behind them is a setting: the same saved state is written as
`haproxy.cfg`, as an nginx configuration or as Caddy JSON.

A server that was here before the manager can hand over its sites:
[Moving in](MOVING.md).

## Changing the server

1. **Settings, Web server**: install the server you want. This does not touch
   the one that serves your sites.
2. **Switch to …** shows what would work differently or be left out, and which
   programs hold the ports.
3. **Changes** shows the new configuration. **Apply** starts the new server in
   place of the old one and opens every site before and after. If the new server
   does not start or a site stops answering, the previous one is back at once.
   With a confirmation time set, it also returns unless you confirm.

The same from a shell, for example on a machine without a browser:

```bash
sudo reverse-proxy-managerctl server status
sudo reverse-proxy-managerctl server use nginx
```

Open connections are cut when one server hands the ports to another. Later
changes on the same server are reloads and do not interrupt anything. On Caddy a
reload may end WebSocket connections.

Restore points remember their server: going back to one from the time of HAProxy
brings HAProxy back as well.

## Installing and updating

| Server | Sources |
| --- | --- |
| HAProxy | The system, or the newest long-term branch from [haproxy.debian.net](https://haproxy.debian.net) and its Ubuntu archive |
| nginx | The system with `libnginx-mod-stream`, or the stable branch from [nginx.org](https://nginx.org/en/linux_packages.html) |
| Caddy | The [build service of the project](https://caddyserver.com/download) with [caddy-l4](https://github.com/mholt/caddy-l4) and [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit) |

The signing keys of the package sources come with the manager and are not
downloaded. After an update of the server in use the manager checks that it runs
with your configuration, and installs the previous version again if it does not.
For HAProxy and nginx this needs the old package to be available still.

Only versions with lasting support are offered. For HAProxy these are the LTS
branches, the even ones such as 3.2 and 3.4: the manager takes the newest that
is packaged for your system and says when a newer one is not yet. nginx and
Caddy have no LTS; nginx comes from its stable branch, Caddy from its regular
releases, never from previews.

Versions are looked up when you open the page and the last look is older than a
day. Nothing is updated by itself.

## Files and services

| | Service | Configuration |
| --- | --- | --- |
| HAProxy | `haproxy` | `/etc/haproxy/haproxy.cfg` |
| nginx | `reverse-proxy-nginx` | `/etc/reverse-proxy-manager/nginx/` |
| Caddy | `reverse-proxy-caddy` | `/etc/reverse-proxy-manager/caddy/` |
| nginx for UDP beside HAProxy | `reverse-proxy-udp` | `/etc/reverse-proxy-manager/udp/` |

nginx and Caddy get services and files of their own. A configuration you wrote
by hand in `/etc/nginx` or `/etc/caddy` is neither read nor changed. If such a
server holds the ports, the manager offers to stop it and does so only when you
agree.

Each of them has two files: `nginx.conf` or `caddy.json` is what you applied,
`active.*` is the same with the clients that are blocked right now and without
the servers that do not answer. The manager writes the second one again when
that changes.

```bash
journalctl -u reverse-proxy-nginx -n 50
journalctl -u reverse-proxy-caddy -n 50
```

## What works on which server

| | HAProxy | nginx | Caddy |
| --- | --- | --- | --- |
| HTTP and HTTPS sites, WebSocket, rules by host and path | yes | yes | yes |
| Plain TCP, routing by SNI, TLS passthrough on a shared port | yes | `stream` | `caddy-l4` |
| Remote desktops (RDP) by name | yes | yes | yes |
| UDP | by an nginx beside it | `stream` | `caddy-l4` |
| HTTP/3 | builds with QUIC | builds with `http_v3`, 1.25 and later | yes |
| Sign-in page, passwords, networks, request limits | yes | yes | `caddy-ratelimit` |
| Blocking clients | without a reload | with a reload | with a reload |
| Draining and stopping one server | without a reload | with a reload | with a reload |
| Checking passes of the sign-in page and passwords | its own | by the manager | by the manager |
| Health checks | its own | by the manager | by the manager |
| Keeping a visitor on one server | cookie | address | cookie, address for TCP |
| Different weights together with another way of sharing | both count | both count | only the weights count |
| Rules such as `*.example.com` | any depth | any depth | up to several levels |
| Requests, figures, history | yes | from the access log | from the access log |
| Built-in statistics page | yes | no | no |
| TCP entry with names and a last line, for programs whose server speaks first (SMTP, MySQL, FTP) | after 5 seconds | after 30 seconds | not at all: give them a port of their own |

Because the manager checks servers for nginx and Caddy, a stopped manager means
that a server that fails is not taken out by a check. Both still try the next
server when a connection fails. Services behind a sign-in or a password do not
open there while the manager is stopped; HAProxy keeps serving people who have
signed in.

Rules by path compare the decoded path, so `/%61dmin` and `//admin` fall under a
rule for `/admin`. nginx and Caddy resolve `/x/../admin` before they compare.
HAProxy answers 400 to such an address when it contains the last part of one of
the rules; browsers never send one. What applications receive is not changed.

A TCP entry can lead to a website, but it only passes the connection on. On
nginx and Caddy a service with a sign-in, a password, a request limit or a
maintenance page is refused there, because nobody would check its visitors.

## UDP

**Services, Open a port** creates a service and its entry point in one step:
VPN, DNS, games and other programs that are not websites. TCP and UDP may use
the same port number. UDP packets carry no host name, so one port leads to one
service. Several servers share its clients, and each client stays with one of
them until it has been silent for the time set in the service.

HAProxy has no UDP. When there are such entries, the manager runs an nginx next
to it for them alone: service `reverse-proxy-udp`, files in
`/etc/reverse-proxy-manager/udp/`. It needs nginx to be installed (**Settings,
Web server**), starts and stops together with HAProxy and leaves your websites
alone. Its configuration is part of `haproxy.cfg`, in the lines that begin with
`#udp`, so reviews, restore points and rollbacks include it.

Good to know:

- The program behind sees the address of the proxy, not of the client. This
  holds for its own access rules too; use **Only these networks may enter**
  instead.
- A check finds a closed port or a missing machine. Most UDP programs do not
  answer strangers, so silence counts as working.
- Caddy forgets a silent client after 30 seconds whatever is set, and answers
  from the main address of the machine. If clients use another one, enter it in
  the entry point.
- A port that another program holds is named before anything changes. On Ubuntu
  this is often `systemd-resolved` on port 53: enter the address of the machine
  in the entry point instead of `*`.

## Remote desktops by name

Several Windows computers share one port, and the name entered in the Remote
Desktop program decides which one opens. **Services, Open a port, Remote
desktop** adds a computer in one step; all of its names have to lead to the
proxy in DNS. When an ordinary TCP entry already holds the port, it starts to
choose by name, and visitors without a name still get to the service it had. A
button on the page of the service saves a ready `.rdp` file.

Ordinary routing by SNI cannot do this. An RDP client first sends an unencrypted
packet and waits for the answer of the computer; only then does it start TLS,
which carries the name. So a small program of the manager, `reverse-proxy-rdp`,
answers that packet, reads the name, connects to the computer and repeats the
conversation there:

```
visitor -> web server :3389 -> reverse-proxy-rdp -> web server, 127.0.0.1 -> computer
```

Nothing is decrypted. The computer keeps its certificate, and signing in with
NLA works, which it does not when a proxy ends TLS. Blocked addresses, allowed
networks, balancing and stopping a server work as for any other service. systemd
starts the program with the first visitor and it leaves after five quiet
minutes. Updating or restarting the manager does not end open sessions, and
applying a change does not with HAProxy and nginx.

Good to know:

- A client that connects by IP address names nobody. It gets the computer in the
  last line of the entry point, or is turned away when there is none.
- Programs that send no name in TLS are treated the same way. The page
  **Requests** shows the name each visitor asked for and why somebody was turned
  away.
- The promise about the kind of sign-in is made before the name is known, so
  computers behind one port should offer the same one. Any Windows with NLA
  does. When `xrdp` or a computer without NLA is mixed in, the first attempt
  after a change of computer may fail, the next one works.
- Everything goes over TCP. The faster UDP channel of RDP is not offered;
  clients do without it by themselves.
- The certificate warning comes from the computer. To get rid of it, give the
  computer a certificate for its public name.
- Open remote desktops are attacked around the clock. Name the networks that may
  enter, or put a VPN in front.

```bash
journalctl -u reverse-proxy-rdp -n 50
```

## HTTP/3

A switch in every HTTPS entry point, on for new ones. The server then also
listens on the same port over UDP and tells browsers about it. They come with
HTTP/2 first and move over by themselves; when UDP does not get through they
stay with HTTP/2. **Open the port for UDP on your router and firewall as well.**

If the installed build cannot do it, the switch is left out and the review says
so. The page **Requests** shows which version each visitor used. Names that are
passed through without decrypting keep the protocols of their own server.

## Extra directives

Directives for HAProxy that you added by hand are translated when they have an
exact counterpart: `acl`, `http-request` and `http-response` with `return`,
`deny`, `redirect`, `set-header`, `add-header`, `del-header`, timeouts and a few
more. Everything else is named before you switch. A directive that decides who
gets what, such as a condition that cannot be translated, stands in the way of
the switch instead of being dropped silently.

Every service and entry point has a field of its own for the server in use. When
it is filled, it replaces the translation. nginx accepts directives of the
`server` or `location` block, Caddy accepts Caddyfile directives. Directives
that load code or name files are refused, because nginx reads its configuration
as root.
