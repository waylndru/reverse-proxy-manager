# Certificates

HAProxy Manager supports self-signed and uploaded certificates plus Let's
Encrypt issuance through HTTP-01 or Cloudflare DNS-01. Certificate operations
do not attach a certificate to a frontend and do not apply the generated
HAProxy configuration. Frontend changes still take effect only through
Configuration → Apply or Apply and Reload.

## HTTP-01

HTTP-01 keeps the existing webroot flow. HAProxy routes
`/.well-known/acme-challenge/` to the manager's local ACME webroot server.
The local server returns only an individual valid challenge-token file. It
does not expose directory indexes for the ACME webroot, `.well-known`, or the
challenge directory.
Before issuing:

1. Create an enabled HTTP frontend on port 80.
2. Apply that HAProxy configuration.
3. Ensure the requested domain reaches this HAProxy instance on port 80.
4. In SSL Certificates choose Let's Encrypt and leave HTTP-01 selected.

HTTP-01 does not support wildcard names.

## Cloudflare DNS-01

DNS-01 can issue normal and wildcard certificates. Port 80 and A/AAAA records
are not required for issuance. Cloudflare's proxied/unproxied switch does not
affect the TXT challenge.

Create a least-privilege token:

1. Open Cloudflare **My Profile → API Tokens → Create Token**.
2. Choose the **Edit zone DNS** template.
3. Under Zone Resources choose **Include → Specific zone**.
4. Select only the zones this manager must use.
5. Create and copy the token.

In HAProxy Manager open **SSL Certificates → DNS Providers**. Add a connection,
enter the exact zone names and paste the token. The manager verifies the token,
finds each exact active zone, creates a unique harmless verification TXT record
and removes it immediately.

The token is never stored in SQLite and is never returned to the browser. It is
stored by a root-only helper in:

```text
/etc/letsencrypt/haproxy-manager/cloudflare/<credential-ref>.ini
```

The directory is mode `0700`; credential files are root-owned mode `0600`.
The database stores only the provider type, zone names, opaque credential
reference, verification time and a short SHA-256 fingerprint.

## Wildcards

`*.example.com` covers names such as `app.example.com`, but it does not cover
the apex `example.com`. The wizard therefore keeps `example.com` as the primary
name and adds `*.example.com` as a SAN.

Choose DNS-01, select a verified Cloudflare connection, optionally enable the
wildcard, and run **Check DNS**. Preflight checks:

- every requested name belongs to one of the configured zones;
- the token can still read the exact active zones;
- no conflicting `_acme-challenge` CNAME exists.

Certbot creates and removes the ACME TXT records automatically.

## Issuance progress

The web interface starts certificate issuance as a background server job and
polls its authenticated status endpoint. The modal remains open and shows:

- Cloudflare/ACME preflight;
- Certbot validation and DNS propagation waiting;
- certificate metadata storage;
- completion or the exact safe error returned by the server;
- elapsed time and an animated progress indicator.

Only one issuance job runs at a time, preventing competing Certbot processes.
Closing or reloading the browser does not cancel a job already running on the
server, although its in-memory progress history is cleared by a manager service
restart.

## Certificate sets (multiple certificates on one frontend)

One HTTPS frontend can serve several independent certificates on the same bind
address and port. Open **SSL Certificates → Certificate Sets**, create a named
set, select its certificates and mark exactly one as **Default**. Then select
that set in one or more frontend editors. A set is reusable: several frontends
may deliberately reference the same membership and default certificate.

HAProxy Manager writes a content-addressed `crt-list` for each effective set:

```text
/opt/haproxy-manager/data/certs/crt-lists/set-<set-id>-<content-hash>.txt
```

Changing the set creates a new file instead of rewriting the old one. This
keeps an older configuration backup tied to the exact certificate list it
originally used. Unreferenced list versions are removed only after they are no
longer referenced by the live configuration, the generated candidate, or any
retained configuration backup. See [Storage and backups](STORAGE.md).

HAProxy selects a certificate from the TLS SNI hostname and the actual CN/SAN
names stored in each certificate. This means, for example, that
`app.example.com` and `other.example.net` may have separate certificates while
sharing port 443. A wildcard such as `*.example.com` matches exactly one label
and does not cover `example.com` or `a.b.example.com`.

Certificate termination is supported for both HTTP and TCP frontends. With
**SSL Enabled**, a TCP frontend's generated `bind` contains either
`ssl crt <combined.pem>` or `ssl crt-list <list>`. SNI routing on such a
terminated TCP frontend uses HAProxy's decrypted-connection SNI. A TCP frontend
without **SSL Enabled** remains a raw TCP listener and its SNI rules inspect the
incoming TLS ClientHello without terminating TLS.

The manager prevents ambiguous or broken sets:

- the default certificate must be one of the selected certificates;
- every selected certificate must have a readable combined PEM file;
- two selected certificates may not cover the same exact or wildcard name;
- every `host` routing rule in every consuming frontend must be covered by a
  selected certificate;
- deletion is blocked while a certificate is used by a single-certificate
  frontend or a certificate set;
- deletion of a set is blocked while any frontend references it.

Editing a shared set affects every frontend named in its **Used by** list after
the next Apply. The manager validates all of those frontends before accepting
the edit. Cloning a frontend keeps the named-set reference instead of creating
a private copy.

The default certificate is served to clients without SNI and, normally, to
unknown SNI names. Enable **Reject unknown SNI** to add HAProxy `strict-sni`;
those handshakes are then rejected instead of receiving the default
certificate. Keep it disabled if older non-SNI clients must work.

Certificate sets work with the existing Passthrough architecture. The public
TCP listener still sends configured passthrough domains to their external TLS
servers; all other connections go to the generated local TLS-termination
frontend, where the certificate set is selected by SNI.

Creating or editing a certificate set and saving, cloning, enabling or
disabling a frontend changes only the manager database. It does **not** rewrite
the live HAProxy configuration. The selected set and generated configuration
become effective only after the usual explicit **Configuration → Apply** or
**Apply and Reload** action.

## Renewal

All Let's Encrypt certificates are automatically renewable. Each Certbot
lineage retains its own authenticator:

- existing HTTP-01 lineages renew through webroot;
- DNS-01 lineages renew through their stored Cloudflare credential file.

The manager invokes plain `certbot renew --non-interactive`; it never forces one
authenticator across all lineages. The deploy hook copies the renewed lineage
once to the manager certificate directory and reloads HAProxy so an already
attached certificate is refreshed. It does not generate or apply a new HAProxy
configuration.

Useful commands:

```bash
sudo certbot certificates
sudo certbot renew --dry-run
systemctl status certbot.timer
journalctl -u certbot.service --since today
journalctl -u haproxy-manager --since today
```

## Token rotation and deletion

Use **Rotate token** in DNS Providers. The replacement token is fully verified
before the credentials file is atomically replaced.

A DNS provider cannot be deleted while any certificate references it. Deleting
a Let's Encrypt certificate removes both the manager copy and its Certbot
lineage/renewal configuration. Deletion is blocked while a frontend uses the
certificate, and while the running HAProxy configuration still loads it: apply
the configuration first.

## Troubleshooting certificate sets

A successful TLS handshake only confirms that HAProxy selected and served a
certificate. It does not select an application backend. Each hostname still
needs its own frontend routing rule, and the selected backend must have an
available server.

When a hostname returns `503`:

1. Check that its `host` routing rule still exists and points to the intended
   backend. Adding a new hostname should normally create another rule, not
   replace an existing hostname that must remain available.
2. Check the backend target directly from the HAProxy host. A connection refusal
   or a backend with no available servers produces `503` even when SNI and the
   certificate set are correct.
3. Remember that an unknown hostname returns `503` when the frontend has no
   default backend. The same is true for a port 80 frontend without a redirect
   or default backend.
4. Separate TLS selection from HTTP routing while diagnosing:

   ```bash
   openssl s_client -connect 127.0.0.1:443 -servername app.example.com </dev/null
   curl -k --resolve app.example.com:443:127.0.0.1 https://app.example.com/
   journalctl -u haproxy --since "10 minutes ago"
   tail -n 100 /var/log/haproxy.log
   ```

In HAProxy access logs, `backend/<NOSRV>` means the request matched a backend
with no available server. `frontend/<NOSRV>` normally means no routing rule or
default backend selected a destination.
