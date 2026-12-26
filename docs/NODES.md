# Several servers in one manager

One manager can look after others. Every server has a manager of its own and
keeps working by itself: when the managing one is off, sites, certificates and
notifications on the others go on as before.

## Connecting a server

1. In the manager you want to use, open **Servers** and press **Connect a server**.
2. Run the command shown there on the other server. It installs the manager or
   updates the one that is there, and prints a joining code:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/waylndru/reverse-proxy-manager/main/bootstrap.sh | sudo bash -s -- --managed
   ```

3. Paste the code. It works once and for an hour.

If the manager is there already and has version 4.11 or newer, **Servers, Make a
code** on it does the same, and so does `sudo reverse-proxy-managerctl join-code`.

The managing server has to reach the port of the other manager, 8888 unless you
changed it. Behind NAT, forward a port and enter it as the address. It is enough
to open the port for the managing server:

```bash
sudo ufw allow from 203.0.113.7 to any port 8888 proto tcp
```

## What you get

- A list at the top of the menu switches between the servers. All pages then show
  and change the chosen one. Every browser tab has its own choice.
- **Servers** shows all of them: whether they answer, what does not work, what
  waits to be applied and which version they run.
- Notifications of a server without channels of its own come through this
  manager, with the name of the server in front. You also hear when a server
  cannot be reached for about two minutes, and when it is back.
- AI assistants can name the server they mean, see [Assistants](ASSISTANTS.md).

Services, certificates, people and settings belong to each server; nothing is
copied between them.

## How it is protected

- The code holds a one-time secret, the address and the fingerprint of the
  certificate. The managing side sends nothing before the certificate matched.
- The secret is traded for a lasting key. The managed server stores only a
  digest of it.
- When the certificate is renewed, the managed server has to prove that it knows
  the key and that the new certificate is its own. Nobody in between can do that.
- A managing server can do everything you can, except for the accounts, the
  sessions, the list of servers, notifications, changing the settings of assistants and
  encrypted copies. It cannot go through one server to another. Set those up on each
  server itself.
- **Whoever gets into the managing server gets into all of them.** Give it a
  strong password and a [second factor](AUTHENTICATION.md).
- Both sides can end it at any time: **Disconnect** here, or delete the manager
  from the list on the managed server. What it changed before stays, so look
  through services, people and blocked clients if you no longer trust it.

Plain HTTP is not enough for this. An installation without HTTPS is switched to
it by `--managed`.
