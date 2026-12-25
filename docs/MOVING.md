# Moving in from another web server

Is there an nginx, a Caddy or a HAProxy on this machine already? The manager
finds it, reads its configuration and takes its sites over: installed on the
system as well as in a container, Nginx Proxy Manager and SWAG included.

Nothing is stopped or changed before you press the button.

![The sites of a container that can move here](images/moving.png)

## Installed on the system

On its first start a new manager looks for a server that is already working. It
reads the main file with everything it includes, for example
`/etc/nginx/nginx.conf`, `conf.d` and `sites-enabled`, and shows the sites on
the map. For visitors everything is as before.

**Manage it from here** stops the old server and starts the managed one with
the same sites, certificates and rules.

If the manager already has services of its own, nothing is added by itself. The
server is listed in **Settings, Moving in**.

## In a container

Containers that serve ports 80 or 443 are listed in **Settings, Moving in**, and
on the empty map of a new manager. Each site is shown with the place it leads to
and with whatever cannot come along. **Move** does the rest:

1. The sites become services and entry points here, with their certificates.
2. The old container is stopped and no longer starts by itself. It is not
   deleted, and nothing inside it is changed.
3. The manager compares the answers of every site before and after. If one
   stopped answering, the old container runs again at once.
4. You have the usual time to press **Keep it**. Otherwise everything returns to
   the way it was, together with the restart policy of the container.

Names like `http://photos:2283` only mean something inside Docker. The manager
finds the container behind the name and [follows its address](CONTAINERS.md).

If other changes are waiting here already, the sites are only added to them, and
you apply all of it on the **Changes** page.

## What comes along

- Host names, paths, redirects, the way from HTTP to HTTPS
- Several servers behind a site, their weights and the method of balancing
- Headers that are added or removed, timeouts, changes of the path
- Lists of allowed networks
- TCP and UDP streams, and names passed through without decrypting them
- Certificates

The manager passes requests on; it does not serve files or run programs. Such a
site is marked in the list and has to be confirmed:

- Sites made of files (`root`, `file_server`) and PHP (`fastcgi_pass`)
- Programs that listen on a socket file, or inside the old container itself
- Addresses that are computed for every request

**What was closed stays closed.** Passwords are stored as hashes that nobody can
read back, and some rules have no counterpart here. A site with a password,
with a sign-in through another program or with a client certificate moves, but
answers with an error until you open it. Set a new password or the
[sign-in page](ACCESS.md) in the settings of the service, then switch off its
maintenance.

## Certificates

A certificate is copied as it is. If it comes from Let’s Encrypt, the program
that renewed it does not work any more, so the manager takes over: thirty days
before the end it has the certificate issued anew and applies it. Names with an
asterisk need a [Cloudflare account](CERTIFICATES.md#cloudflare-dns-01) for that.
You hear about any other certificate before it ends.

## Going back later

After **Keep it** the old server is still there, only switched off. Stop the
managed one first, because both want the same ports:

```bash
sudo reverse-proxy-managerctl server status
sudo systemctl disable --now haproxy
docker update --restart unless-stopped NAME
docker start NAME
```

For a server of the system, use `sudo systemctl enable --now nginx` instead of
the last two lines. The managed server is called `haproxy`,
`reverse-proxy-nginx` or `reverse-proxy-caddy`.

Once you are sure, delete the old container or uninstall the old package.

## What is read

The web application has no access to Docker or to these files. A
[helper](../SECURITY.md) with root rights reads them, and only this:

- the command line of web servers, to find out where their configuration is
- the configuration and the files it includes, at most 8 MB in all
- when you move: the certificates and keys which that configuration names

It can stop and start other programs only if they are a web server.
