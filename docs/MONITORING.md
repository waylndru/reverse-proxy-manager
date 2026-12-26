# Monitoring and notifications

## Where the figures come from

| Source | Used for | Appears |
| --- | --- | --- |
| HAProxy socket `/run/haproxy/reverse-proxy-manager.sock` | State, rates, sessions, server checks | After the first apply |
| HAProxy statistics page on localhost | The same, with less detail | Until then, if the page is enabled |
| Access log copy, UDP `127.0.0.1:8403` | Requests page, traffic by host name | After the first apply |

nginx and Caddy have no such socket. For them requests and bytes are counted
from the access log, open connections come from the system, and the manager
checks the servers itself: three failures take a server out, two answers bring
it back. UDP ports are counted and checked this way for HAProxy too.

The HAProxy socket has the `user` level: it can read statistics and nothing
else. Draining or stopping a server goes through the privileged helper.

The manager reads statistics every 2 seconds while somebody is watching and
every 10 seconds otherwise.

## When a service counts as working

A server that accepts connections may still answer every request with an error.
So the manager opens every published site through the web server once a minute,
and also counts the answers real visitors get. For a service behind a sign-in or
a network limit it asks the server directly.

- **Not answering**: no server passes its check, or the site gives no answer.
- **Answers with an error**: the site returns a 5xx code twice in a row, or most
  visitors get one.
- **Slower than usual**: responses take much longer than the usual time of this
  service.

The map, the notifications and the status page all use this state.

## Looking back

The bar under the map covers the last 24 hours in steps of five minutes. Its
height is the number of requests; every red lane is one service that failed.
Services that were down all day have no lane, they are marked on the map itself.

The past is drawn with today's services and addresses: only state and traffic
come from the history. The number of trains follows the traffic of that moment,
they are not single requests.

## What is kept

| Data | Where | How long |
| --- | --- | --- |
| Requests | Memory | The last 5000, until the manager restarts |
| Per-minute figures | `data/metrics.db` | 2 days |
| Per-quarter-hour figures | `data/metrics.db` | 90 days |
| Journal of events | `data/metrics.db` | 180 days |

Query strings are removed before a request is stored even in memory, because
they often carry tokens. Deleting `data/metrics.db` while the service is stopped
erases the history and nothing else.

## Notifications

**Settings, Notifications** sends messages to Telegram, to a webhook, or both.

- Telegram: create a bot with `@BotFather`, write to it once, and enter its
  token and your chat ID.
- Webhook: every event is sent as a JSON `POST` with `kind`, `severity`,
  `subject`, `data`, `ts` and a readable `text`.

Messages are sent when a server or the web server itself stops or returns, a
certificate is about to expire, a site starts or stops answering with errors,
a nightly copy fails, a configuration is rolled back, and once when a new version
of the manager is published. A weekly summary can
be switched on.

### Telegram buttons

With **Let the bot take commands** switched on, the bot understands `/status`,
`/services`, `/blocked` and `/undo`, and asks whether to keep a change that
waits for confirmation. It obeys only the configured chat, so anybody who can
write there can close services: use a private chat. The manager asks Telegram
for new messages itself, no port has to be open.

## Applying with a safety net

1. Every published host name is requested through the web server.
2. The new configuration is validated, installed and loaded.
3. The same requests are repeated. A site counts as broken when it answered
   before and now gives no answer or a 5xx error. Sites the new configuration
   closes on purpose, for example for maintenance, do not count.
4. If a site broke, the previous file is loaded again. Your edits stay saved.
5. With confirmation enabled, the previous file also returns when nobody
   presses **Keep it** in time, even if the manager was restarted meanwhile.

## Limits worth knowing

- A password at the door is stored as SHA-512 crypt. HAProxy verifies it on
  every request, which costs processor time on busy sites. For nginx and Caddy
  the manager verifies it and remembers a correct one for ten minutes.
- The request rate is counted per IPv4 address or full IPv6 address. With
  HAProxy it starts from zero after a reload.
- Services behind TLS passthrough show connections only, because their requests
  are encrypted.
