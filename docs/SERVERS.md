# HAProxy, nginx and Caddy

Services, entry points, certificates and protection belong to the manager. The
web server behind them is a setting: the same saved state is written as
`haproxy.cfg`, as an nginx configuration or as Caddy JSON.

## Changing the server

1. **Settings, Web server**: install the server you want. This does not touch the
   one that serves your sites.
2. **Switch to …** shows what would work differently or be left out, and which
   programs hold the ports.
3. **Changes** shows the new configuration. **Apply** starts the new server in
   place of the old one and opens every site before and after. If the new server
   does not start or a site stops answering, the previous one is back at once.
   With a confirmation time set, it also returns unless you confirm.

The same from a shell, for example on a machine without a browser:

```bash
sudo haproxy-managerctl server status
sudo haproxy-managerctl server use nginx
```

Open connections are cut when one server hands the ports to another. Later
changes on the same server are reloads and do not interrupt anything. On Caddy a
reload may end WebSocket connections.

Restore points remember their server: going back to one from the time of HAProxy
brings HAProxy back as well.

## Installing and updating

| Server | Sources |
| --- | --- |
| HAProxy | The system, or the 3.2 branch from [haproxy.debian.net](https://haproxy.debian.net) and its Ubuntu archive |
| nginx | The system with `libnginx-mod-stream`, or the stable branch from [nginx.org](https://nginx.org/en/linux_packages.html) |
| Caddy | The [build service of the project](https://caddyserver.com/download) with [caddy-l4](https://github.com/mholt/caddy-l4) and [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit) |

The signing keys of the package sources come with the manager and are not
downloaded. After an update of the server in use the manager checks that it runs
with your configuration, and installs the previous version again if it does not.
For HAProxy and nginx this needs the old package to be available still.

Versions are looked up when you open the page and the last look is older than a
day. Nothing is updated by itself.

## Files and services

| | Service | Configuration |
| --- | --- | --- |
| HAProxy | `haproxy` | `/etc/haproxy/haproxy.cfg` |
| nginx | `reverse-proxy-nginx` | `/etc/reverse-proxy-manager/nginx/` |
| Caddy | `reverse-proxy-caddy` | `/etc/reverse-proxy-manager/caddy/` |

nginx and Caddy get services and files of their own. A configuration you wrote by
hand in `/etc/nginx` or `/etc/caddy` is neither read nor changed. If such a server
holds the ports, the manager offers to stop it and does so only when you agree.

There are two files: `nginx.conf` or `caddy.json` is what you applied, `active.*`
is the same with the clients that are blocked right now and without the servers
that do not answer. The manager writes the second one again when that changes.

```bash
journalctl -u reverse-proxy-nginx -n 50
journalctl -u reverse-proxy-caddy -n 50
```

## What works on which server

| | HAProxy | nginx | Caddy |
| --- | --- | --- | --- |
| HTTP and HTTPS sites, WebSocket, rules by host and path | yes | yes | yes |
| Plain TCP, routing by SNI, TLS passthrough on a shared port | yes | `stream` | `caddy-l4` |
| Sign-in page, passwords, networks, request limits | yes | yes | `caddy-ratelimit` |
| Blocking clients | without a reload | with a reload | with a reload |
| Draining and stopping one server | without a reload | with a reload | with a reload |
| Health checks | its own | by the manager | by the manager |
| Keeping a visitor on one server | cookie | address | address |
| Requests, figures, history | yes | from the access log | from the access log |
| Built-in statistics page | yes | no | no |

Because the manager checks servers for nginx and Caddy, a stopped manager means
that a server that fails is not taken out by a check. Both still try the next
server when a connection fails.

## Extra directives

Directives for HAProxy that you added by hand are translated when they have an
exact counterpart: `acl`, `http-request` and `http-response` with `return`,
`deny`, `redirect`, `set-header`, `add-header`, `del-header`, timeouts and a few
more. Everything else is named before you switch. A directive that decides who
gets what, such as a condition that cannot be translated, stands in the way of
the switch instead of being dropped silently.

Every service and entry point has a field of its own for the server in use. When
it is filled, it replaces the translation. nginx accepts directives of the
`server` or `location` block, Caddy accepts Caddyfile directives. Directives that
load code or name files are refused, because nginx reads its configuration as
root.
