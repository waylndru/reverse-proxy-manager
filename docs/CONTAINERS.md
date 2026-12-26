# Containers of Docker

If Docker runs on the same server, the manager knows its containers. There is
nothing to install or to switch on for that: it works a few seconds after an
installation or an update, and also when Docker comes later.

If one of them is a web server itself, for example Nginx Proxy Manager, its sites
can [move in](MOVING.md).

## Publishing one

**Services, Publish a service** lists the containers that answer with a web
page. **Choose** fills in the form. The **Services** page also shows the ones
that have no address yet; the cross hides one for good.

The manager remembers the container, not only its address. When the container is
created again, for example by an update, and Docker gives it another address,
the new one is in force one or two seconds later:

- Only the address is replaced. Edits you have not applied yet stay where they
  are, and a change on trial stays on trial.
- A stopped container changes nothing. Its service answers with an error until
  it is back.
- Docker gives a free address to the next container. If that happens to the
  address of a service, the service is detached at once and answers with an
  error, so that nobody sees somebody else's application under its name. A
  moment can pass before that. With `-p 127.0.0.1:8080:80` there is no such
  moment, because the address belongs to this container alone.
- If somebody changed the configuration file by hand, the manager does not
  overwrite it.
- The container is recognised by its name. Compose, Portainer and Watchtower
  keep it. With plain `docker run`, give one with `--name`.

If Docker publishes the port itself (`-p 8080:80`), the manager uses that one.
`-p 127.0.0.1:8080:80`, or no `-p` at all, keeps the program out of the network
and leaves the way through the manager as the only one.

To end this for a service, press **Enter it by hand** in its settings.

## Publishing by labels

Switch on **Publish by labels** on the same page. A container then says itself
where it wants to be:

```yaml
services:
  photos:
    image: ghcr.io/immich-app/immich-server
    labels:
      rpm.host: photos.example.com
      rpm.port: 2283
```

After `docker compose up -d` the site is published, applied and, with a
[DNS account](CERTIFICATES.md#dns-records), has its DNS record.

| Label | Meaning |
| --- | --- |
| `rpm.host` | Host name; several are separated by commas. Nothing happens without it |
| `rpm.port` | Port of the program inside the container. Not needed when the image has only one |
| `rpm.path` | Only this path below the name, for example `/photos` |
| `rpm.scheme` | `https` when the program expects it. Taken for granted on ports 443, 8443 and 9443 |
| `rpm.entry` | Name of the entry point; otherwise the one with HTTPS on port 443 |
| `rpm.title` | Name for people |
| `rpm.networks` | The only addresses and networks that may enter |
| `rpm.people` | Only after [signing in](ACCESS.md#one-sign-in-for-all-services): user names, or `*` for everyone who has an account |

How it behaves:

- The certificate of the entry point has to cover the name; a wildcard is the
  easy way. Otherwise the page says so, and the manager tries again every minute.
- Every site is opened before and after, as with any change. If another one
  stops answering, everything goes back and the container is not published.
- There is no trial that waits for you. While you have unfinished edits or a
  change on trial, containers wait until you are done.
- The labels are followed when the container appears and when they change. In
  between the service is yours: what you change stays, and what you delete does
  not come back unless you press **Publish again**.
- Several containers of one Compose service (`--scale photos=3`) become servers
  of one service and share the visitors. Their image and their `rpm.` labels have
  to be the same; otherwise nothing changes and the page says so. The same holds
  for a new container that takes the place of a published one: if it is yours,
  press **Publish again**.
- When a container goes away, its service stays. Delete it yourself.

**Whoever may start containers can publish names** when this is switched on, and
with `rpm.path` also paths below the names of your other sites. With the image and
labels of a published service they can also join it. It is off by default.

## How the manager looks into Docker

Access to the socket of Docker is as good as root, so the manager does not have
it. A separate small program, `reverse-proxy-containers`, asks Docker for the
list and for news, and writes names, images, addresses, ports and labels that
begin with `rpm.` to `/run/reverse-proxy-containers/state.json`. Other labels,
environment variables and everything else stay out. The program takes no
commands, has no network and no privileges besides being root.

```bash
systemctl status reverse-proxy-containers      # runs only while Docker does
sudo cat /run/reverse-proxy-containers/state.json
```

To have none of this:

```bash
sudo systemctl disable --now reverse-proxy-containers.path reverse-proxy-containers.service
```

It stays off after an update of the manager as well.

## Limits

- Docker on this server only. Containers on other machines are found by
  **Find in the network**, and their address is not followed.
- Podman, Docker without root and Docker Swarm tasks are not seen.
- Labels publish websites. For a TCP or UDP port use **Open a port**.
