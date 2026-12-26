# AI assistants

Claude, or any program that speaks the
[Model Context Protocol](https://modelcontextprotocol.io) over HTTP, can look
after this server with you: "why does photos.example.com not open?", "publish
the wiki that runs on 10.0.0.5:8080", "who filled the log with errors tonight?"

## Connecting

1. Open **Assistants** and make a key. It is shown once; make one per program.
2. Connect the program. The page shows the exact command or address.

**Claude Code** in the same network:

```bash
claude mcp add --transport http reverse-proxy https://mcp.example.com/mcp \
  --header "Authorization: Bearer rpm_…"
```

**Claude on the web and on the phone** connects from the internet, so it needs a
public address:

1. Point a name such as `mcp.example.com` at this server. It needs a certificate
   and an entry point with HTTPS on port 443.
2. Enter it under **Assistants, Public address** and apply the changes.
3. On claude.ai open **Settings, Connectors**, add a custom connector with the
   address `https://mcp.example.com/mcp`, choose an API key for signing in and
   send it as `Authorization: Bearer`.

The manager answers at `https://SERVER:8888/mcp` too. Its own certificate is not
trusted by other programs, so the public address is easier inside the network as
well.

## What a key may do

| Level | Can |
| --- | --- |
| Look | See services, addresses, [containers](CONTAINERS.md) of Docker on this server, requests, events, certificates, blocked clients and waiting changes, and follow an address through the web server |
| Prepare changes | Also publish, change and delete services, addresses and ports, choose which service of an entry point gets unknown names, test an application in your network, and discard what is prepared. Nothing reaches visitors: the changes wait on the **Changes** page. The title of a service cannot be changed, because the sign-in and status pages show it at once |
| Apply changes | Also apply what was reviewed, undo it, create DNS records and delete those the manager created, block and unblock clients, and pause a server |

Changes applied by an assistant are always on trial. All sites are checked before
and after, and the previous configuration returns unless you press **Keep it** in
the manager or in Telegram within the given time (10 minutes by default). An
assistant cannot press it, unless you switch on **May keep changes without you**
next to the keys: useful when you can only reach the assistant, but then nothing
returns by itself after a mistake that the check of the sites does not see.
Blocking clients, pausing servers, titles and DNS records work at once.

If somebody changed the configuration file by hand, an assistant does not
overwrite it: the owner applies on the **Changes** page, which shows the
difference.

"Publish the wiki on 10.0.0.5:8080 as wiki.example.com" is enough when a
certificate covers the name and the manager may
[create DNS records](CERTIFICATES.md#dns-records).

## Other servers

If this manager looks after other servers too, an assistant connected here can
use them as well: "why is the shop on beta slow?" It needs no key there.

- `list_servers` names this and the other servers and tells how each one does.
  Every other tool takes the name as `server` (`set_server` as `on_server`);
  without it the tool works on this server.
- The level of the key counts on all servers. Give **Apply changes** only if the
  assistant may do that everywhere.
- Every server has waiting changes and a trial of its own. Press **Keep it**
  for the server where the changes were applied. Whether an assistant may keep
  them is decided by the switch on that server.
- What an assistant did there is listed on both servers.
- Programs read the list of tools when they connect. Connect again after adding
  the first server or removing the last one.

Both managers need a version that knows this.

## Safety

- The public address leads to a small separate program. Neither the pages nor the
  API of the manager open there, and a key opens nothing except `/mcp`.
- By default only the
  [addresses of Claude's cloud](https://platform.claude.com/docs/en/api/ip-addresses)
  and private networks may connect to it. Everybody who uses Claude shares those
  addresses, so the key is always needed. **Let in from any network** is for
  programs elsewhere.
- Only a digest of a key is stored. A deleted key stops working at once.
- Never shown: passwords, private keys, DNS tokens, access keys and the text of
  your own directives. An error message of the web server may quote the line it
  complains about.
- Not possible at all: publishing the manager's own ports (for their numbers an
  application has to be given by its IP address, not by a name), changing the web server itself, certificates, users,
  settings, keys and copies.
- Requests contain text written by strangers, who may try to talk an assistant
  into something. The assistant is told so, but that is no guarantee. Give the
  level **Apply changes** only if you read what waits before keeping it.
- What an assistant reads goes to the company that runs it, including addresses
  of your visitors.
- Everything an assistant prepares or applies is listed on the page and among the
  events. A key may ask 120 times a minute.

## Protocol

`POST /mcp`, one JSON-RPC message at a time, without sessions. Protocol versions
2026-07-28, 2025-11-25, 2025-06-18 and 2025-03-26; tools only. The key goes into
`Authorization: Bearer …` or `X-Api-Key`.
