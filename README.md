# RustFox AdminCP

*Leggi in italiano: [README.it.md](README.it.md)*

RustFox AdminCP is a web admin panel and API server for a self-hosted [RustDesk](https://rustdesk.com) server.
It doesn't replace RustDesk: you still run the open-source RustDesk server (hbbs and hbbr) yourself, and
RustFox AdminCP runs next to it.

The free RustDesk server only connects computers. It has no user accounts, no address books and no record
of who connected to what. The official clients can do all of that, but they need an "API server" to talk to,
and that part is only included in RustDesk's paid edition. RustFox AdminCP is that API server, plus a panel
to manage it:

- people sign in to the RustDesk client with an account you created, optionally with two-step verification;
- each user gets a personal address book that syncs between their devices, and you can share address books
  with users or groups;
- you see which devices exist, who uses them and whether they're online;
- every connection, file transfer and security alarm the clients report ends up in a log;
- an installer for Windows sets up the official, signed RustDesk client already pointed at your server.

It works with the official RustDesk clients as downloaded from rustdesk.com or GitHub. Nothing needs to be
recompiled, so the clients keep updating themselves normally.

The panel speaks English, Italian, French and Spanish. Each user picks their own language, and emails are
sent in that language.

It's written in Python (FastAPI), stores everything in SQLite and runs in Docker.

> [!WARNING]
> With the stock open-source hbbs, a RustDesk client that is signed in to an account **can't connect to
> anyone**: after a few seconds it gives up with "Failed to secure tcp: deadline has elapsed". You can fix it
> with RustDesk Server Pro (paid) or with the patched hbbs container in this repository. The details are in
> [Signed-in clients and the server key](#signed-in-clients-and-the-server-key).

<a href="https://paypal.me/redfoxydarrest" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-blue.png" alt="Buy Me A Coffee" style="height: 60px !important;width: 217px !important;" ></a>

## Screenshots

These come from a demo install filled with made-up users, devices and addresses.

![Overview](docs/screenshots/en/dashboard.png)

<details>
<summary>More screenshots</summary>

**Devices, with who uses them and whether they're online**

![Devices, with who uses them and whether they're online](docs/screenshots/en/devices.png)

**A device: details, assigned user and group, recent connections**

![A device: details, assigned user and group, recent connections](docs/screenshots/en/device.png)

**Users**

![Users](docs/screenshots/en/users.png)

**Shared and personal address books**

![Shared and personal address books](docs/screenshots/en/addressbooks.png)

**A shared address book with tags and permissions**

![A shared address book with tags and permissions](docs/screenshots/en/addressbook.png)

**Connection log**

![Connection log](docs/screenshots/en/connections.png)

**Installing RustDesk on the computers you support**

![Installing RustDesk on the computers you support](docs/screenshots/en/client.png)

**Settings**

![Settings](docs/screenshots/en/settings.png)

**Dark mode**

![Dark mode](docs/screenshots/en/devices-dark.png)

</details>

## What you need

- A Linux server with Docker and the `docker compose` plugin.
- A working RustDesk server (hbbs/hbbr) on the same machine. RustFox AdminCP reads the `id_ed25519.pub`
  key that hbbs creates on its first start. Clients signed in to an account need the patched hbbs in
  [hbbs/](hbbs/README.md) (or RustDesk Server Pro), see [below](#signed-in-clients-and-the-server-key).
- A domain name with an HTTPS certificate, and a reverse proxy in front of the panel. There's an nginx
  example in [deploy/nginx.conf.example](deploy/nginx.conf.example).
- Optional but recommended: a way to send email (any SMTP server, a mail server on the same machine, or a
  Gmail account) and free Cloudflare Turnstile keys for the captcha.

## Installation

```bash
git clone https://github.com/RedFoxy/RustFox-AdminCP.git rustfox-admincp
cd rustfox-admincp
./install.sh
```

`install.sh` creates `.env` from [.env.example](.env.example), where every setting is explained. It asks
for the values it needs: the public address, the RustDesk server, where the key is, the default language,
and the first administrator's username and email. Then it prepares the `data/` folder, starts the container
and shows the first password.

If you'd rather do it by hand: copy `.env.example` to `.env` and fill it in, then run
`mkdir data && sudo chown 10001:10001 data` and `docker compose up -d --build`.

On the first start the database is created along with the first administrator. The username is the one you
chose (`FIRST_ADMIN_USERNAME`). Easy guesses like `admin` or `root` are refused and replaced with a random
name. The password is random and written to the logs only once:

```bash
docker compose logs api | grep -A4 "FIRST START"
```

Open `https://<your-domain>/admin/`. The first time you sign in, you set up two-step verification with an
authenticator app and you have to choose a new password. If you lose the first password, run
`docker compose exec api python -m app.cli reset-password <username>`.

After that, in the panel:

1. In Settings, set up outgoing email and the Cloudflare Turnstile keys. Until the keys are there the captcha
   runs in test mode, and the panel reminds you. Then confirm your own email under My account.
2. Create accounts for the people who will use the client, under Users and Groups.
3. Under Install client you'll find the Windows installer and the configuration string for other systems.

In the RustDesk clients, the "API server" field must be `https://<your-domain>`. The Windows installer
sets it for you.

## Features

### For RustDesk clients

Users sign in from the client, with a TOTP code if they turned on two-step verification. Their personal
address book syncs, and shared address books appear in the client's address book drop-down. The "Group" tab
lists the devices they're allowed to reach. Devices report in with a heartbeat and system information, and
the server records connections, file transfers, alarms and end-of-session notes. From the panel you can
close a device's active connections.

### Two panel levels

You choose the level on each user's page.

An Administrator sees and manages everything: devices, users and groups, address books and who they're
shared with, client sign-ins, the audit log, the full activity log, the installer, the public download and
the Settings.

A User signs in with the same protections (captcha plus mandatory two-step verification, which from then on
is also asked for in the client). They see only what concerns them: their own devices, their group's devices
and the devices assigned to the group. They can change a device's alias and note and close its connections.
They also see connections and transfers from and to those devices, their alarms, their own actions and
sign-in attempts, their client sign-ins (which they can revoke), and their own and shared address books,
within the permission they were given.

### Address books

Every user has a personal address book. Administrators create shared ones and assign them to users or groups
as read only, read and write, or full control. If someone gets access more than once, the highest level
wins, and administrators always have full control. From the panel you manage contacts (you can also import
registered devices), coloured tags, shared passwords and assignments.

### Languages

The panel comes in English, Italian, French and Spanish. The administrator chooses the site's default
language in Settings. Each user can pick their own, either from the language links on every page or under
My account, and an administrator can set it when creating the user. Emails (address confirmation, password
reset, password changed) go out in the recipient's language. The Windows installer uses the site's default
language.

To add a language, copy `app/locales/it.json`, translate the values, add the code to `LANGUAGES` in
`app/i18n.py`, and check it with `python3 scripts/i18n-extract.py`.

### Email and password reset

Every user has an email address and has to confirm it with the link they receive. Until they do, the account
can't be used from the client or the panel. The first administrator, administrators created from the shell,
and users that existed before version 2026.12.2 are exempt. When users change their address, the old one
keeps working until the new one is confirmed.

"Forgot your password?" on the sign-in page sends a single-use link, valid for 30 minutes, to choose a new
password. The page is protected by Turnstile, and the panel still asks for the two-step verification code
afterwards.

Email can go out three ways, chosen in Settings:

- through your provider's SMTP server, with STARTTLS or SSL and the certificate always checked;
- through a mail server on the same machine or on your local network (Postfix, Exim and so on). Use
  `host.docker.internal` as the host. In this case, and only for private addresses, encryption can be turned
  off. Your mail server has to accept mail from the Docker network (for Postfix, add it to `mynetworks`);
- through Gmail, with the Google API and a token that can only send mail. The setup takes about ten minutes
  and is explained in [docs/gmail.md](docs/gmail.md) ([in italiano](docs/gmail.it.md)).

### Public download

People who get the 6-digit code shown under Install client can download `install-rustdesk.zip` from
`/download`. The code changes every 10 minutes and after each successful download. The page is protected by
Turnstile and by IP blocking, and you can turn it on and off from the panel. The script downloads the
official client from GitHub, checks its digital signature, installs it and connects it to your server.

### Settings

Only administrators can change them: RustDesk server, session and client sign-in lengths, lockout
thresholds, audit retention, default language, outgoing email, Gmail token and Turnstile keys. New Turnstile
keys are tested before they're switched on. In the email section, "Send test email" sends you a message
with the values you've typed, even before you save them. Values set in the panel take priority over `.env`, and
`python -m app.cli reset-settings` goes back to the `.env` values.

## Configuration

See [.env.example](.env.example). `PUBLIC_URL` (https) and `ID_SERVER` are required: if they're missing the
container won't start and the logs say why. `PUBLIC_URL`, the database and the server key can only be
changed in `.env`. Everything else can also be changed from the panel.

For Cloudflare Turnstile: go to dash.cloudflare.com → Turnstile → Add widget, enter your domain, choose
"Managed" mode, then put the Site Key and Secret Key in Settings (or in `.env`).

## Security

- Panel sign-in uses Argon2id passwords, Cloudflare Turnstile and mandatory TOTP, set up at the first sign-in.
- A user is locked for 15 minutes after 5 failed attempts (password or 2FA code). The panel and the client
  have separate counters, so attempts from the client, which has no captcha, can't lock someone out of the
  panel. An IP is blocked after 20 failures in 15 minutes, with IPv6 counted per /64. The reverse proxy rate
  limits sign-in, 2FA and password reset. Each user can have only one half-finished sign-in at a time.
- Devices are bound to their UUID on first contact. Each IP can register at most 10 new devices an hour and
  each device can send at most 300 audit records an hour. Cleanup runs every hour, and the audit log is kept
  for 365 days.
- The session cookie is `__Host-`, HttpOnly, Secure and SameSite=Strict. It expires after 30 minutes of
  inactivity or 12 hours at most, and the token is rotated after the 2FA step.
- Every POST checks a per-session CSRF token and the Origin header. The CSP is strict and there are no inline
  scripts.
- Client tokens are random and stored only as hashes. They expire after 30 days without use and are revoked
  when the user's password changes or the user is deactivated.
- Temporary passwords (first start, shell reset, set by an administrator) must be changed at the next panel
  sign-in.
- Email links carry 256-bit random codes, stored only as hashes, single use and with an expiry. The code
  sits after the `#` in the link, so it never reaches the server logs or the Referer header. Password reset
  never reveals which addresses exist, has limits per user and per IP, and closes every client sign-in and
  session afterwards.
- Responses carry HSTS, CSP, X-Frame-Options and COOP headers. SQL queries are always parameterised
  (SQLAlchemy), HTML output is always escaped, and emails are plain text with validated headers.
- Unencrypted SMTP is refused unless the mail server resolves to a private or loopback address. The Gmail
  token is stored with mode 600 and never shown again.
- The container runs as a non-root user, with a read-only filesystem, no capabilities, and memory and process
  limits.

One limit comes from RustDesk OSS itself: clients send heartbeats, system information and audit records
without authentication, because that's how the protocol works. Devices are bound to their UUID on first
contact, and audit records from unknown devices are dropped. The API server can't stop someone who knows the
server key from using hbbs/hbbr.

## Signed-in clients and the server key

### What you'll see

Everything looks fine until someone signs in to the RustDesk client with their account. From then on, every
connection from that client fails after a few seconds with:

```
Failed to secure tcp: deadline has elapsed
```

Signing out of the client makes connections work again straight away, which is why it's easy to blame the
account or RustFox AdminCP. Nothing is lost when you sign out: address books stay on the server and come back
at the next sign-in. You just can't use them while signed out.

### Why it happens

The client decides how to talk to hbbs from two things: whether it knows the server key (the `Key` field in
the network settings, or the `key=` part of the configuration string) and whether it's signed in. When both
are true, the client opens its TCP connection to hbbs on port 21116 and waits for hbbs to start an encrypted
session: hbbs should send a temporary public key signed with the server's private key (`id_ed25519`), so the
client can check it's talking to the right server before it sends anything.

RustDesk Server Pro, the paid edition, sends that message. The open-source hbbs has never had it: it waits
for the client to speak first. Each side waits for the other until the client's timeout runs out, and the
connection fails. A client that isn't signed in, or that has no key, doesn't ask for the encrypted session and
works as usual.

RustFox AdminCP can't fix this from its side. The panel only handles the API (accounts, address books, logs),
while the failing step happens between the client and hbbs.

Taking the key out of the clients would also make the error go away, but then they would no longer check
that they're talking to your server. Don't do it.

### How to fix it

You have two options.

1. **RustDesk Server Pro.** The paid edition's hbbs does this step out of the box. Keep in mind that Server
   Pro comes with its own web console and API server, so if you go this way you'll usually use those rather
   than RustFox AdminCP.
2. **The patched hbbs in this repository** (free). The [hbbs/](hbbs/README.md) folder builds hbbs from the
   official RustDesk sources with one small patch that adds the missing step. As soon as a client connects
   over TCP, hbbs sends it the signed temporary key. A client that wants encryption answers and the rest of
   the connection is encrypted; a client that doesn't simply ignores the message and carries on as before.
   It's the original RustDesk key exchange, the one every client already knows.

   In short:

   ```bash
   hbbs/build.sh
   ```

   builds the `rustfox-hbbs` image (inside Docker, no Rust needed on the server). Then, in the compose file
   of your RustDesk server, change only the hbbs image to `rustfox-hbbs:latest` and restart it with
   `docker compose up -d rustdesk-hbbs`. hbbr stays the official image. Keys, IDs and the peer database stay
   where they are, and nothing changes on the clients. To check that it works:

   ```bash
   python3 hbbs/test_kx.py your.domain:21116 "$(cat /path/to/id_ed25519.pub)"
   ```

   The patch has to be applied again to each new hbbs release. `hbbs/build.sh --check` tells you when a new
   version is out and whether the patch still applies to it, so you can run it from cron. All the details
   are in [hbbs/README.md](hbbs/README.md).

## Commands

```bash
docker compose up -d --build                                       # start / update
docker compose logs -f                                             # logs
docker compose exec api python -m app.cli create-admin NAME        # new administrator
docker compose exec api python -m app.cli reset-password NAME
docker compose exec api python -m app.cli reset-2fa NAME           # if you lose your phone
docker compose exec api python -m app.cli unlock NAME
docker compose exec api python -m app.cli reset-settings           # back to the .env values
docker build --target test -t rustfox-admincp:test . && docker run --rm rustfox-admincp:test python -m pytest -q -c tests/pytest.ini tests
```

Back up the `data/` folder: it holds everything (the SQLite database and the Gmail token, if you use one).
Like `.env`, it must never be published.

## Versions and updates

Versions follow `YYYY.M.N`: year, month, and the release number within that month (`2026.12.1`,
`2026.12.2`, then `2027.1.1`). They're listed in [CHANGELOG.md](CHANGELOG.md). The running version is in the
logs at start-up and at the bottom of the panel pages for administrators.

To update an installation: `git pull && docker compose up -d --build`. The database upgrades itself. To
prepare a new release: `scripts/bump-version.sh "description"`.

## Client updates

The RustDesk client checks for updates only on `api.rustdesk.com` and downloads them, signed, from GitHub.
This can't be configured (see §14 of the [protocol notes](docs/rustdesk-api-protocol.md)). That's why the
installer uses the official signed client and applies the configuration afterwards: updates stay automatic
and signed.

## License

RustFox AdminCP is free software, released under the [GNU General Public License v3.0](LICENSE).
