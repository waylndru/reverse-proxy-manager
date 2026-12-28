# Certificates

Reverse Proxy Manager supports self-signed and uploaded certificates plus Let's
Encrypt issuance through HTTP-01 or DNS-01 (Cloudflare, Hostinger). Certificate operations do
not attach a certificate to a frontend and do not apply the generated
configuration. Frontend changes still take effect only through **Apply** on the
**Changes** page.

## HTTP-01

HTTP-01 keeps the existing webroot flow. The web server routes
`/.well-known/acme-challenge/` to the manager's local ACME webroot server. The
local server returns only an individual valid challenge-token file. It does not
expose directory indexes for the ACME webroot, `.well-known`, or the challenge
directory.

Before issuing:

1. Create an enabled HTTP frontend on port 80.
2. Apply that configuration.
3. Ensure the requested domain reaches this server on port 80.
4. Open **Certificates**, **New certificate**, leave **Let’s Encrypt** and
   **Over port 80 (HTTP-01)** selected, enter the names and press **Issue**.

HTTP-01 does not support wildcard names.

## DNS accounts

DNS-01 proves a name through a TXT record. The manager creates it at Cloudflare or
Hostinger; the zone has to be served by the name servers of that provider.

### Cloudflare

DNS-01 can issue normal and wildcard certificates. Port 80 and A/AAAA records
are not required for issuance. Cloudflare's proxied/unproxied switch does not
affect the TXT challenge.

Create a least-privilege token:

1. Open Cloudflare **My Profile → API Tokens → Create Token**.
2. Choose the **Edit zone DNS** template.
3. Check that the permissions include Zone / DNS / Edit and Zone / Zone / Read.
4. Under Zone Resources choose **Include → Specific zone**.
5. Select only the zones this manager must use.
6. Create and copy the token.

In Reverse Proxy Manager open **Certificates**, **DNS accounts**. Add an
account, enter the exact zone names and paste the token. The manager verifies
the token, finds each exact active zone, creates a unique harmless verification
TXT record and removes it immediately.

The token is never stored in SQLite and is never returned to the browser. It is
stored by a root-only helper in:

```text
/etc/letsencrypt/reverse-proxy-manager/cloudflare/<credential-ref>.ini
```

The directory is mode `0700`; credential files are root-owned mode `0600`.
The database stores only the provider type, zone names, opaque credential
reference, verification time and a short SHA-256 fingerprint.

### Hostinger

1. Open **hPanel → Account → API** (https://hpanel.hostinger.com/profile/api).
2. Create a token and note when it expires: after that day certificates stop
   renewing until you enter a new one.
3. Add an account under **Certificates, DNS accounts**, choose **Hostinger**, enter
   the zones and paste the token. The check creates a TXT record and removes it.

What is different from Cloudflare:

- Hostinger has no tokens for DNS only. This one can do everything the account can,
  including purchases and servers. The manager uses it for the DNS of the zones you
  entered and nothing else. It is kept, with these zones, in
  `/etc/letsencrypt/reverse-proxy-manager/hostinger/<credential-ref>.json`, which only
  root can read, and the web part of the manager never gets it back.
- Its records have no comments. The root helper therefore writes down which ones it
  made in `/etc/reverse-proxy-manager/dns-records.json`. If this file is lost, for
  example on a new server, the records stay and you delete them at Hostinger.
- Hostinger refuses requests from some addresses, for example of a VPN or tunnel. The
  manager then says that this server is not let in; another token does not help.
  Check which way this server takes to `developers.hostinger.com`.
- Certbot has no part for Hostinger. It calls the root helper instead, also for
  automatic renewals.

## DNS records

With **Create missing DNS records** under **Certificates, DNS accounts** the
manager also creates the record of a newly published name:

- It happens when the changes are applied, for names in the zones of the DNS
  accounts. A record that exists is never changed, wherever it leads.
- The record is an `A` record (`AAAA` for an IPv6 address) without Cloudflare's
  proxy. At Cloudflare its comment is `Reverse Proxy Manager` and a number of this installation,
  so that two managers can share a zone.
- When the name is deleted or the change is undone, the record goes too, but only
  if this manager made it and it still leads to this server. While a change is on
  trial no record is deleted.
- The address is the one that most published names in the zone already lead to,
  otherwise the address this server has on the internet. If the two differ and
  neither is confirmed, the manager creates nothing and asks you to enter the
  address. Enter it yourself if visitors arrive at another one.
- Up to 50 names are handled at once; the others are reported.
- If the provider does not answer, the sites work all the same. The journal says so,
  and **Check the records of the published names** creates what is missing.

The token for certificates has the needed rights already.

## Wildcards

`*.example.com` covers names such as `app.example.com`, but it does not cover
the apex `example.com`. When a wildcard is the first name you enter, the manager
therefore makes `example.com` the primary name and adds `*.example.com` as a
SAN.

Choose **Through DNS (DNS-01)**, select a DNS account, enter the
names and press **Issue**. Before Certbot starts, the manager checks that:

- every requested name belongs to one of the configured zones;
- the token can still read the exact active zones;
- no conflicting `_acme-challenge` CNAME exists.

Certbot creates and removes the ACME TXT records automatically.

## Issuance progress

The web interface starts certificate issuance as a background server job and
polls its authenticated status endpoint. The dialog remains open and shows a
progress bar with the current step:

- check of the DNS zone;
- Certbot validation and DNS propagation waiting;
- certificate metadata storage;
- completion or the exact safe error returned by the server.

Only one issuance job runs at a time, preventing competing Certbot processes.
Closing or reloading the browser does not cancel a job already running on the
server, although its in-memory progress history is cleared by a manager service
restart.

## Certificate sets (multiple certificates on one frontend)

One HTTPS frontend can serve several independent certificates on the same bind
address and port. Open **Certificates**, **Sets**, create a named set, select
its certificates and mark exactly one as **default**. Then select that set in
one or more frontend editors. A set is reusable: several frontends may
deliberately reference the same membership and default certificate.

For HAProxy the manager writes a content-addressed `crt-list` for each effective
set:

```text
/opt/reverse-proxy-manager/data/certs/crt-lists/set-<set-id>-<content-hash>.txt
```

Changing the set creates a new file instead of rewriting the old one. This keeps
an older configuration backup tied to the exact certificate list it originally
used. Unreferenced list versions are removed only after they are no longer
referenced by the live configuration, the generated candidate, or any retained
configuration backup. nginx and Caddy need no such file: the certificates of the
set are named in their configuration. See [Storage and backups](STORAGE.md).

The web server selects a certificate from the TLS SNI hostname and the actual
CN/SAN names stored in each certificate. This means, for example, that
`app.example.com` and `other.example.net` may have separate certificates while
sharing port 443. A wildcard such as `*.example.com` matches exactly one label
and does not cover `example.com` or `a.b.example.com`.

Certificate termination is supported for both HTTP and TCP frontends. With
**Encrypted (TLS)**, the web server decrypts the connections of a TCP frontend,
and its SNI rules use the name from that TLS session. In HAProxy the generated
`bind` then contains either `ssl crt <combined.pem>` or `ssl crt-list <list>`. A
TCP frontend without **Encrypted (TLS)** remains a raw TCP listener and its SNI
rules inspect the incoming TLS ClientHello without terminating TLS.

The manager prevents ambiguous or broken sets:

- the default certificate must be one of the selected certificates;
- every selected certificate must have a readable combined PEM file;
- two selected certificates may not cover the same exact or wildcard name;
- every `host` routing rule in every consuming frontend must be covered by a
  selected certificate;
- deletion is blocked while a certificate is used by a single-certificate
  frontend or a certificate set;
- deletion of a set is blocked while any frontend references it.

Editing a shared set affects every frontend that uses it after the next Apply.
The manager validates all of those frontends before accepting the edit. Cloning
a frontend keeps the named-set reference instead of creating a private copy.

The default certificate is served to clients without SNI and, normally, to
unknown SNI names. Switch on **Refuse unknown host names** in the entry point,
shown when a set is selected, to have those handshakes rejected instead
(`strict-sni` in HAProxy). Keep it disabled if older non-SNI clients must work.

Certificate sets work with the existing Passthrough architecture. The public TCP
listener still sends configured passthrough domains to their external TLS
servers; all other connections are decrypted on this server, with a certificate
of the set selected by SNI.

Creating or editing a certificate set and saving, cloning, enabling or disabling
a frontend changes only the manager database. It does **not** rewrite the live
configuration. The selected set and generated configuration become effective
only after **Apply** on the **Changes** page.

## Renewal

All Let's Encrypt certificates are automatically renewable. Each Certbot
lineage retains its own authenticator:

- existing HTTP-01 lineages renew through webroot;
- DNS-01 lineages renew with the stored token of their DNS account.

The manager invokes plain `certbot renew --non-interactive`, only without its
random delay; it never forces one authenticator across all lineages. The deploy hook copies the renewed lineage
once to the manager certificate directory and reloads the web server in use so
an already attached certificate is refreshed. It does not generate or apply a
new configuration.

Useful commands:

```bash
sudo certbot certificates
sudo certbot renew --dry-run
systemctl status certbot.timer
journalctl -u certbot.service --since today
journalctl -u reverse-proxy-manager --since today
```

## Token rotation and deletion

Open the account under **Certificates**, **DNS accounts**, enter the new token
and press **Check and save**. The replacement token is fully verified before the
credentials file is atomically replaced.

A DNS account cannot be deleted while any certificate references it. Deleting a
Let's Encrypt certificate removes both the manager copy and its Certbot
lineage/renewal configuration. Deletion is blocked while a frontend uses the
certificate, and while the running configuration still loads it: apply the
configuration first.

## Troubleshooting certificate sets

A successful TLS handshake only confirms that the web server selected and served
a certificate. It does not select an application backend. Each hostname still
needs its own frontend routing rule, and the selected backend must have an
available server.

When a hostname returns `503`, or `502` with nginx and Caddy:

1. Check that its `host` routing rule still exists and points to the intended
   backend. Adding a new hostname should normally create another rule, not
   replace an existing hostname that must remain available.
2. Check the backend target directly from this machine. When it refuses
   connections or no server is available, HAProxy answers `503`, nginx and Caddy
   usually `502`, even when SNI and the certificate set are correct.
3. Remember that an unknown hostname returns `503` when the frontend has no
   default backend. The same is true for a port 80 frontend without a redirect
   or default backend.
4. Separate TLS selection from HTTP routing while diagnosing:

   ```bash
   openssl s_client -connect 127.0.0.1:443 -servername app.example.com </dev/null
   curl -k --resolve app.example.com:443:127.0.0.1 https://app.example.com/
   ```

   Then look at the log of the web server in use:

   ```bash
   journalctl -u haproxy --since "10 minutes ago"              # HAProxy
   tail -n 100 /var/log/haproxy.log                            # its requests
   journalctl -u reverse-proxy-nginx --since "10 minutes ago"  # nginx
   journalctl -u reverse-proxy-caddy --since "10 minutes ago"  # Caddy
   ```

The **Requests** page shows for every server which service and server a request
went to. In HAProxy access logs, `backend/<NOSRV>` means the request matched a
backend with no available server. `frontend/<NOSRV>` normally means no routing
rule or default backend selected a destination.
