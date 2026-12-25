# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for a suspected vulnerability. Report it
privately through a
[GitHub security advisory](https://github.com/waylndru/reverse-proxy-manager/security/advisories/new),
so that a fix can be prepared before the details are public.

Include the version of the manager, the web server in use (HAProxy, nginx or
Caddy) with its version, the steps to repeat it, and what an attacker gains.
Remove passwords, access keys, private keys and your own host names from logs
and configurations.

## Supported versions

Only the [latest release](https://github.com/waylndru/reverse-proxy-manager/releases/latest)
receives fixes. [Updating](README.md#updating) keeps the settings and data.

## Scope

The manager publishes services, so it stands between the internet and your
network. The owner may change the configuration of the web server, including
extra directives, and apply it: that is the purpose of the program, not a
vulnerability.

Reports in scope include, for example:

- Using the manager or its API without signing in, or getting around the second
  factor, the CSRF token or the throttling of sign-ins
- Opening a service that requires signing in without a valid pass, or as another
  person; an application receiving a visitor's pass or a forged `Remote-User`
- Getting around a rule for a path or an address on any of the three web servers
- Code running as root, or reading files of root, from the account of the web
  application: the root helper treats that account as untrusted
- An access key of an assistant doing more than its level allows, or anything
  besides `/mcp` opening at the public address of the assistants
- Passwords, private keys, access keys or DNS tokens appearing in logs, events or
  answers of the manager, or readable in a copy sent to another machine
- A request from a stranger that runs a script in the interface of the manager

Not in scope:

- Anything that needs root on the server or the owner's own session
- The port of the manager being open to the internet: keep it inside a
  management network or a VPN, see the [security model](README.md#security-model)
- An application on the same host name as the manager receiving its session
  cookie: browsers work this way, so
  [give the manager a name of its own](docs/AUTHENTICATION.md#login-flow)
- Paths you listed under **Open without signing in**
- An assistant persuaded by text it read to do something its level allows, see
  [Safety](docs/ASSISTANTS.md#safety)
- Vulnerabilities of HAProxy, nginx, Caddy or Certbot themselves: report them to
  those projects. A configuration the manager writes in an unsafe way is in scope
