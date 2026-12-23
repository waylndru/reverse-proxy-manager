# Monitoring and notifications

## Where the figures come from

| Source | Used for | Appears |
| --- | --- | --- |
| `/run/haproxy/haproxy-manager.sock` | State, rates, sessions, server checks | After the first apply |
| HAProxy statistics page on localhost | The same, with less detail | Until then, if the page is enabled |
| Access log copy, UDP `127.0.0.1:8403` | Requests page, traffic by host name | After the first apply |

The socket has the `user` level: it can read statistics and nothing else.
Draining or stopping a server goes through the privileged helper.

The manager reads statistics every 2 seconds while somebody is watching and
every 10 seconds otherwise.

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

Messages are sent when a server or HAProxy itself stops or returns, a
certificate is about to expire, and a configuration is rolled back.

## Applying with a safety net

1. Every published host name is requested through HAProxy.
2. The new configuration is validated, installed and loaded.
3. The same requests are repeated. A site counts as broken when it answered
   before and now gives no answer or a 5xx error. Sites the new configuration
   closes on purpose, for example for maintenance, do not count.
4. If a site broke, the previous file is loaded again. Your edits stay saved.
5. With confirmation enabled, the previous file also returns when nobody
   presses **Keep it** in time, even if the manager was restarted meanwhile.

## Limits worth knowing

- A password at the door is stored as SHA-512 crypt. HAProxy verifies it on
  every request, which costs processor time on busy sites.
- The request rate is counted per IPv4 address or full IPv6 address and starts
  from zero after a reload.
- Services behind TLS passthrough show connections only, because their requests
  are encrypted.
