# Protection, sign-in page and status page

## Blocking scanners

**Protection** turns away programs that look for weak spots. The web server
closes their connection at the entrance, so services never see them. Blocking
and unblocking act at once. HAProxy does it without a reload, nginx and Caddy
with one.

A client is blocked automatically when, within ten minutes, it

- asked for three different things only an attacker wants (`/.env`,
  `/wp-login.php`, `/.git/config` and similar) and most of its requests were
  refused, or
- was refused on 25 different pages, at least 80% of all it asked for, or
- received 60 answers with code 401, at least 90% of all.

The first block lasts an hour, the second a day, later ones a week. An IPv6
client is blocked together with its /64 network.

Never blocked automatically: private addresses, the networks listed under
**Never block**, and addresses from which somebody signed in to this manager or
to the sign-in page during the last 60 days. Once assistants have a public
address, this also goes for the addresses of Claude's cloud.

To block by hand, open a request on the **Requests** page, or type the address
into the search (`Ctrl K`). Blocks survive a reload and a restart: the manager
puts them back.

Protection starts working after the first **Apply**. It counts connections by
their source address, so behind another proxy or a CDN everybody looks like one
client: add the addresses of that proxy to **Never block**.

## One sign-in for all services

Visitors sign in once and open every service you allowed them. The services
themselves need no changes.

1. Point a name such as `login.example.com` at this server. It needs a
   certificate, like any site.
2. Enter it in **People, Public pages** and add people.
3. Switch **Only after signing in** on for a service and tick who may open it.
4. Apply the changes.

How it works: after a correct password the page issues a pass, a cookie signed
with an RSA key and valid for up to 30 days inside the chosen domain. The pass
and the list of allowed people are checked on every request. Who does it depends
on the web server:

- HAProxy verifies passes by itself and needs the manager only when somebody
  signs in. If the manager stops, people who are already in keep working.
- nginx and Caddy ask the manager about every request. While it is stopped,
  protected services do not open. The same holds for a password at the door.

Good to know:

- All protected services must be inside one domain, for example
  `photos.example.com` and `wiki.example.com` inside `example.com`.
- Browsers send the pass to **every** name inside this domain. The web server
  takes it away before it passes a request on, but it cannot do so for names it
  does not decrypt (passthrough) or that lead to other machines. Whoever runs
  those could use the pass. Keep names you do not trust outside this domain; the
  overview warns about passthrough names inside it.
- Signing out, deleting a person, changing their password or pressing
  **Sign out** next to their name cancels passes at once.
- Taking a service away from a person is a configuration change, so it works
  after **Apply**.
- Applications receive the user name in the `Remote-User` header. The web server
  removes this header, also spelled `Remote_User`, when a visitor sends it. Trust
  it only if the application cannot be reached past the web server, and tell the
  application to stop trusting it before you switch the sign-in page off.
- Phone applications and webhooks cannot use a sign-in page. List their paths
  under **Open without signing in**, and let the application protect them
  itself.
- Wrong passwords are counted per address and lock it for a while, as on the
  manager's own login page.

The signing key is kept in `data/portal/`. It is part of encrypted copies.

## Status page

Give the page a name such as `status.example.com` in **People, Public pages**
and tick the services to show in the last column of the table. Everybody can
open it without signing in. It shows the names for people, the current state
and availability by day, and never addresses, servers or figures. A title and
the tick act at once; everything else is shown once it is applied.

Both pages are served by the manager on `127.0.0.1:8405` and published by the
web server. If the whole server is down, so is the status page.
