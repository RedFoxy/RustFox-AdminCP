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
- A domain name with an HTTPS certificate, and a reverse proxy in front of the panel that sets `X-Real-IP`
  (see [Reverse proxy requirements](#reverse-proxy-requirements)). There are nginx and Apache examples in
  [deploy/nginx.conf.example](deploy/nginx.conf.example) and
  [deploy/apache2.conf.example](deploy/apache2.conf.example).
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
is also asked for in the client). They see only what concerns them: their own devices and the devices of
their groups (see [Groups](#groups)). They can change a device's alias and note and close its connections.
They also see connections and transfers from and to those devices, their alarms, their own actions and
sign-in attempts, their client sign-ins (which they can revoke), and their own and shared address books,
within the permission they were given.

### Groups

A user can belong to several groups, and one of them is their primary group: it's the one the lists use to
sort people. Groups work for customers ("Customer A") as well as for teams of technicians ("Technicians 1").

A group can include other groups. Include "Technicians 1" in "Customer A" and everyone in Technicians 1 sees
the devices of Customer A. When someone joins or leaves Technicians 1 they get or lose all of those devices
at once, without touching the customers. It works one level deep: a group that includes others can't be
included itself. The customer doesn't see the technicians' personal devices.

Each group has two options:

- "Show members the personal devices of the other members": a personal device is one that has an owner but
  no group. Off by default for new groups. Without it, members see only the devices assigned to the group
  and their own.
- "Can see the devices that are not assigned": members also see devices that have no group and no owner.

"Not assigned" is a built-in group in the lists. It holds new devices that nobody has claimed yet, and users
who aren't in any group. It can't be edited or deleted, and people in it don't see those devices unless one
of their groups has the second option on. Administrators always see everything.

Devices, users and address books are listed by group, with a filter at the top. Personal devices and personal
address books get a section of their own. Only administrators create groups, change their options and
assign users and devices.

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

People who get the 6-digit code shown under Install client can download RustDesk from `/download`. After the
code, the download for their system starts on its own (on Windows, `install-rustdesk.zip` with the script that
installs the client and connects it to your server), and buttons for the other systems stay on the page for 15
minutes. iPhone and iPad get only the buttons. The code changes every 10 minutes and after each successful
download; if there is nothing to download yet, the code isn't used up. The page is protected by Turnstile and by
IP blocking, and you can turn it on and off from the panel. Where the client comes from (GitHub, your server, or
a rebuilt one) is chosen as described in [Client distribution and updates](#client-distribution-and-updates).

### Notifications

Under Notifications, administrators decide who hears about what, by Telegram or email. Everything starts
switched off.

- **Telegram.** One bot for the whole panel: paste its token (it's never shown again, only replaced or
  removed) and the ID of a general chat. "Send test message" tells you in plain words what Telegram answered.
  Each group can have its own chat; without one its messages go to the general chat.
- **General rules.** Two tables, Server notifications and Device notifications, with a row per event and the
  boxes Email, Telegram and Required. Required means the recipients can't switch the email off in their
  profile.
- **Rules per group.** On each group's page, each of the two sections is either off, following the general
  rules, or custom. Custom replaces the general rules for that group and that section.
- **Who gets what.** A device event goes to the device's group and to the groups included in it. For a
  personal device it goes to the owner's groups that share members' devices, and for a device nobody has
  claimed, to the groups that can see unassigned devices. Events about a user go to the user's groups. Server
  events go to the groups whose server notifications are on, each by its own rules (the general ones or its
  custom ones). Administrators get every event the general rules send by email, even when they aren't in a
  group. Each person and each chat gets an event once.
- **Telegram messages** go out once a minute, one per chat, with events grouped by type and by IP address: the
  first 10 addresses of each type and then "and N more". Failed sign-ins are counted by address, with a
  separate list of the user names that were tried, and failure reasons appear in the reader's language. A long
  message is split between types. Failures are retried 5 times.
- **Email** arrives as a summary at an interval you choose: 15 minutes, 1 hour (the default), 6 hours or 24
  hours. There is one email per person, in their language, with a block for each group the events came
  through. A failed summary is retried up to 3 times. If email or Telegram stops working, you're told through
  the other one.
- **Profile.** On My account each user sees the email notifications they get, grouped by the group they come
  from, and can switch off the ones that aren't required, group by group.
- **Every notification for an administrator.** An administrator's page has the box "Send this administrator
  every notification by email, whatever the groups and the profile say". When it's on, that person gets every
  event by email, whatever the rules say. The first administrator has it on from the start.
- **Announcements.** An administrator writes a subject and a text and sends it right away by email, Telegram
  or both, to chosen groups or to everyone. It ignores the summaries and the profile preferences.

Notifications never carry passwords, tokens, codes or the values of settings, and the bot token never appears
in a page, a log or an error message. A notification that fails can't slow down or break the request that
caused it, and what is queued survives a restart. Sent and failed items are cleaned up after 14 days.

Once a day the panel looks on GitHub for a newer RustFox AdminCP. If there is one, administrators see a banner
on every page, and an `admincp.update_available` notice goes out once per version to the administrators' email
and the general Telegram chat. Set `UPDATE_CHECK=0` in `.env` on a server without Internet access.

### Protection, blocked addresses and unlocking users

The panel bans an address on its own. By default 10 failed attempts in 10 minutes give a 60-minute ban, and the
third ban within 24 hours lasts 7 days. Installations that upgrade keep their old limit (20 failures in 15
minutes, unless it was changed) until an administrator changes it. Administrators set these values on the
Protection page (System menu), along with what counts as a failed attempt: wrong passwords in the panel and
from the client, failed password resets and email confirmations, wrong download codes, malformed client tokens
and malformed requests. An unknown client token that could be real (16 to 200 letters, digits and the few
symbols tokens use, like one of ours, another API server's or a JWT) doesn't count by default, because clients
that lost their sign-in (deleted user, restored backup, clients moved from another server) send those too, and
an office behind one address would get banned. Only empty, very short, garbled or overlong tokens count as
malformed. A failed captcha never counts: a Cloudflare outage, or keys set up for the wrong hostname, would
otherwise ban the administrators from their own panel. It still shows up in the sign-in history.

A ban applies to the whole site: the panel, the client API and the download page all answer 403 to that
address, before the panel does anything else (a short page, or JSON on `/api/`). Three kinds of address are
never banned automatically: loopback (127.0.0.0/8 and ::1), the ones in the whitelist, and the reverse proxy
itself, meaning a private address that reaches the panel without `X-Real-IP`. The client address comes from
`X-Real-IP`, so the reverse proxy has to set it: see [Reverse proxy requirements](#reverse-proxy-requirements).
Bans, the whitelist and the blacklist survive a restart.

"Blocked addresses" (System menu, or from the log page) lists the active bans with Unblock, Add to the
whitelist and Add to the blacklist, a form to ban an address or a network by hand, the two lists, and the
latest bans that ended. Unblocking ends the ban now, keeps it in the history and lets the address start
counting from zero. The whitelist beats everything. An entry that overlaps one in the other list is refused,
and so is a ban over a whitelisted address. Networks must be at least /8 (IPv4) or /32 (IPv6), and you can't
ban or blacklist loopback addresses or a network that contains your own address. When the security log is on,
the page also shows the `fail2ban-client ... unbanip` command for each ban.

Put the fixed addresses you manage the server from in the whitelist. Whitelisted addresses are never counted or
banned, so the panel never writes a ban line for them and fail2ban leaves them alone too. Add them to
`ignoreip` in the fail2ban jails as well (see [fail2ban](#fail2ban)).

If you lock yourself out anyway, run this on the server and restart the panel:

```bash
docker compose exec api python -m app.cli unban <ip|network|all>
docker compose restart api
```

It ends the active bans and removes the blacklist entries that match the address or network (or all of them).

A user who is locked shows a box on their page with the time and the reason, and administrators can unlock
them with the Unlock button (the CLI's `unlock` still works too). Every one of these actions is recorded in
the audit log.

### Reverse proxy requirements

The panel takes the client address from the `X-Real-IP` header, and trusts it only when the connection comes
from a private or loopback address, which is where your reverse proxy sits. The proxy must set that header to
the address of whoever connected, replacing any `X-Real-IP` the client sent:

- nginx: `proxy_set_header X-Real-IP $remote_addr;`, already in
  [deploy/rustfox-admincp-proxy.conf](deploy/rustfox-admincp-proxy.conf);
- Apache: `RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"`, already in
  [deploy/apache2.conf.example](deploy/apache2.conf.example) (it needs `mod_headers`: `a2enmod headers`);
- Caddy: `header_up X-Real-IP {remote_host}` inside the `reverse_proxy` block.

Without it the built-in protection can't do its job: every request looks like it comes from the proxy, which
is never counted, or a client could send its own `X-Real-IP` and choose which address gets counted and banned.
The panel never reads `X-Forwarded-For`.

Behind Cloudflare or another CDN, `$remote_addr` is the CDN, not the visitor. With nginx, use the real_ip
module so that `$remote_addr` becomes the visitor's address:

```nginx
set_real_ip_from 173.245.48.0/20;   # one line for each of the CDN's ranges
real_ip_header CF-Connecting-IP;
```

Cloudflare publishes its ranges at https://www.cloudflare.com/ips/. Don't publish the panel's port (21114) to
hosts on the LAN you don't trust: anyone who can reach it directly from a private address could send a made-up
`X-Real-IP`.

### Input checks

Every value sent to the server is checked there, not only in the browser: lengths, numbers, choices, addresses,
email addresses and so on. An invalid value gets a clear message and nothing is saved. The RustDesk client API
is the exception: it cleans text (for example by dropping control characters) instead of refusing it, so
devices keep reporting even when a field holds something odd.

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

Two options are worth knowing about:

- `UPDATE_CHECK` (default `1`): once a day, look on GitHub for a newer RustFox AdminCP. `0` turns it off.
- `SECURITY_LOG` (default `1`) and `SECURITY_LOG_FILE` (default `/data/logs/security.log`): the log of bans
  for [fail2ban](#fail2ban). `SECURITY_LOG=0`, or the matching switch in Settings, turns it off.

For Cloudflare Turnstile: go to dash.cloudflare.com → Turnstile → Add widget, enter your domain, choose
"Managed" mode, then put the Site Key and Secret Key in Settings (or in `.env`).

## Security

- Panel sign-in uses Argon2id passwords, Cloudflare Turnstile and mandatory TOTP, set up at the first sign-in.
- A user is locked for 15 minutes after 5 failed attempts (password or 2FA code). The panel and the client
  have separate counters, so attempts from the client, which has no captcha, can't lock someone out of the
  panel. An IP is banned after 10 failures in 10 minutes (Protection page), with IPv6 counted per /64. The
  reverse proxy rate limits sign-in, 2FA and password reset. Each user can have only one half-finished
  sign-in at a time.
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
- Every ban made by the built-in protection is also written, with the real client address, to a log that
  [fail2ban](#fail2ban) can read. Administrators can unlock users and addresses from the panel.

One limit comes from RustDesk OSS itself: clients send heartbeats, system information and audit records
without authentication, because that's how the protocol works. Devices are bound to their UUID on first
contact, and audit records from unknown devices are dropped. The API server can't stop someone who knows the
server key from using hbbs/hbbr.

## fail2ban

The panel's own protection only covers what goes through the panel. To keep a banned address away from the
host's other ports, including RustDesk's hbbs and hbbr, fail2ban repeats each ban on the firewall. The panel
decides who is banned and writes one line per automatic ban to `/data/logs/security.log`:

```
2026-12-13T10:00:00Z rustfox-admincp ban level=short ip=1.2.3.4 minutes=60 reason=admin,client
```

`level` is `short` for a normal ban and `long` for a repeat offender; `minutes` is the length and `reason`
lists what was counted. Failed attempts don't get a line, and neither do bans made by hand or the blacklist:
those stay in the panel. The address is the real one, as seen through your trusted proxy (for IPv6 it's the
single address that triggered the ban, even though the panel bans the whole /64). The file holds no user
names, passwords, tokens or request bodies. It rotates by itself (5 MB, 3 files) and it's on by default: set
`SECURITY_LOG=0` in `.env`, or switch it off in Settings, if you don't want it.

The time is in UTC and ends in `Z`. The filters read it as UTC (`%z` in `datepattern`), so they work whatever
time zone the host is in.

[deploy/fail2ban/](deploy/fail2ban) has two filters and one file with two jails:

- `rustfox-admincp` reads the `level=short` lines (1-hour ban);
- `rustfox-admincp-long` reads the `level=long` lines (1-week ban).

Both have `maxretry = 1`: one line, one ban. Each jail has two actions. The `INPUT` one protects what the
host itself serves, like the reverse proxy on ports 80 and 443. The `DOCKER-USER` one protects the ports
Docker publishes, such as hbbs and hbbr (21115-21119), because that traffic goes through `FORWARD` and never
reaches `INPUT`. The actions have `protocol=all`, so they block UDP as well (hbbs uses UDP 21116); without it
`iptables-allports` would only block TCP. If hbbs and hbbr don't run in Docker, delete the `DOCKER-USER` line
of each jail. Keep `iptables-allports` even on hosts that use nftables: Docker writes its own rules through
iptables (iptables-nft), so these actions work there too. Don't switch to `nftables-allports`: it hooks only
the input path, so the ports Docker publishes for hbbs and hbbr would stay open.

To install them on the host:

```bash
cp deploy/fail2ban/filter.d/rustfox-admincp.conf deploy/fail2ban/filter.d/rustfox-admincp-long.conf /etc/fail2ban/filter.d/
cp deploy/fail2ban/jail.d/rustfox-admincp.conf /etc/fail2ban/jail.d/
```

Open `/etc/fail2ban/jail.d/rustfox-admincp.conf` and check that `logpath` points to the host folder that
holds the container's `/data/logs`, by default `/opt/rustfox-admincp/data/logs/security.log`. In the same file,
uncomment the two `ignoreip` lines and replace `203.0.113.10` with your fixed admin addresses.

The panel creates `security.log` when it starts. The file has to exist before fail2ban loads the jails: if it's
missing when fail2ban starts, fail2ban doesn't start at all, so every other jail is down too, sshd included. If
the panel has never started yet, create the file yourself:

```bash
mkdir -p /opt/rustfox-admincp/data/logs
touch /opt/rustfox-admincp/data/logs/security.log
chown -R 10001:10001 /opt/rustfox-admincp/data/logs
```

Then check the configuration and reload:

```bash
fail2ban-client -d 2>&1 >/dev/null | grep -E "ERROR|WARNING"
systemctl reload fail2ban
```

The first command reads the whole configuration without touching the running fail2ban and shows only what it
complains about. If it prints nothing, go ahead with the reload. Don't rely on its exit code, which is 0 even
when a jail has errors. A missing log file is only a warning there, but it stops fail2ban when it starts for
real. If the reload doesn't pick up the new jails, run `systemctl restart fail2ban`.

Keep `bantime` equal to the panel's durations (`1h` and `1w` by default; they're "Ban length (minutes)" and
"Long ban length (days)" on the Protection page). If they differ, the host and the panel will disagree about
when a ban ends. For the same reason, when you unblock an address in the panel also lift it in fail2ban, in
both jails:

```bash
fail2ban-client set rustfox-admincp unbanip 1.2.3.4
fail2ban-client set rustfox-admincp-long unbanip 1.2.3.4
```

When the client address is unknown the panel writes `ip=-`, which the filters ignore, so nothing gets banned
by mistake.

If you lock yourself out of the server anyway, fail2ban's ban covers SSH too: you need the provider's console
or another way in that doesn't go through the banned address. From there, `fail2ban-client unban 1.2.3.4`
lifts the address in every jail, and `docker compose exec api python -m app.cli unban 1.2.3.4` followed by
`docker compose restart api` does the same in the panel.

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

## Client distribution and updates

Under Install client in the panel you choose how people get RustDesk. The choice applies to the public
`/download` page (which shows the right file for the visitor's system, after the 6-digit code) and to the
archive you download from the panel:

1. **Official client from GitHub** (default). The script downloads the latest signed release from GitHub.
2. **Official client hosted on this panel.** The script gets the file from your server instead, and checks its
   hash and signature before installing. Use "Download the latest version from GitHub" in the Versions table to
   fetch it: the files are checked against RustDesk's signature and checksums, and nothing is published until
   you publish it.
3. **Rebuilt client.** People download the client you compiled with
   [rdgen](https://github.com/bryangerlach/rdgen). Windows files come in a zip, the other systems as they are.
   If the .exe isn't code-signed, SmartScreen will warn people who download it by hand.

A mode can only be switched on once there is something published for it.

### Uploading and versions

"Upload a client" takes a file, whether it is official or rebuilt, a version, and the system, architecture and
format (guessed from the file name, so check them). Rebuilt clients need a build number (`1.5.5+001`), and it
must be exactly what you typed in rdgen as `app_version`. Official ones look like `1.5.5`. The Versions table
shows what is uploaded for each version and system. Publish a version to make it the current one, and publish
an older one again to go back. The published rebuilt version can't be deleted until you publish another one,
since rebuilt clients get it when they check for updates. The published official version can be deleted, except
while the "hosted on this panel" mode uses it. A file already uploaded for a version can't be uploaded again.

The upload limit is 1 GiB. To change it, set `CLIENT_UPLOAD_MAX_MB`, and raise the limit of your reverse proxy
as well (see the examples below). With the default nginx settings you'd get "413 Request Entity Too Large".

### Update server for rebuilt clients

Clients built with rdgen can look for updates on your server instead of GitHub. Under Update server the panel
shows what to enter in rdgen:

| In rdgen | Value |
| --- | --- |
| Custom URL for downloading updates | the update link (`https://<your-domain>/updates/<token>`) |
| `update_public_key` | the update public key shown in the panel |
| `app_version` | the next version suggested by the panel (`X.Y.Z+NNN`) |
| ID server, relay server, API server, key | the values shown in the panel |

Updates are signed with a key the panel creates on first use (`UPDATE_KEY_FILE`, `/data/update-signing.key`).
The private key never leaves the server. A client only installs updates signed with the matching public key
it was built with.

> [!WARNING]
> Anyone who knows the update link can download the files under it. Don't build a permanent password into the
> clients. "Create a new update link" and "Create a new update key" lock out the clients already built, so
> you'd have to rebuild and redistribute them.

### Behind nginx or Apache

By default the panel sends the files itself, and nothing special is needed except the upload limit. These
settings go in the proxy, and the examples have them:

- an upload limit of 1 GiB and a long timeout on `/admin/client/upload`, with request buffering off in nginx;
- a long timeout (600 s) on `/admin/client/official/fetch`, which downloads about 150 MB while you wait;
- `/updates/` has its own rate limit zone (`rfadmin_updates`, with a larger burst), because many computers behind
  one NAT address check for updates at about the same time;
- `/updates/`, `/download/file/`, `/clients/official/` and `/clients/probe/` go through like everything else.

To make the web server send the big files instead of the panel, uncomment the internal location in
[deploy/nginx.conf.example](deploy/nginx.conf.example) (`/rustfox-clients-internal/`), or the `XSendFile` block
in [deploy/apache2.conf.example](deploy/apache2.conf.example) (needs `mod_xsendfile`), then choose it under
File delivery and press "Test". The panel switches it on only if the test works, and it can't notice later if
the proxy stops doing it, so run the test again after any change to the proxy. The Apache example hasn't been
tried on every setup: X-Sendfile behind `mod_proxy` depends on your Apache, so rely on the Test button, and if it
fails, stay on "The panel".

The web server must also be able to read the files. The `data` folder belongs to the container's user and is
closed to everyone else (mode 700), so nginx (`www-data`) gets a 404 and the Test fails. Let the web server's
group through without being able to list the folder:

```bash
chgrp www-data /opt/rustfox-admincp/data && chmod 710 /opt/rustfox-admincp/data
```

The files under `data/clients` are already readable; the update signing key stays mode 600 and the internal
location can't be reached from outside. On Apache the group is usually `www-data` as well.

Settings in `.env`: `CLIENTS_DIR` (where uploaded files live, `/data/clients`), `UPDATE_KEY_FILE` and
`CLIENT_UPLOAD_MAX_MB`.

## Commands

```bash
docker compose up -d --build                                       # start / update
docker compose logs -f                                             # logs
docker compose exec api python -m app.cli create-admin NAME        # new administrator
docker compose exec api python -m app.cli reset-password NAME
docker compose exec api python -m app.cli reset-2fa NAME           # if you lose your phone
docker compose exec api python -m app.cli unlock NAME
docker compose exec api python -m app.cli reset-settings           # back to the .env values
docker compose exec api python -m app.cli unban 203.0.113.7       # or a network, or all; then restart the panel
docker build --target test -t rustfox-admincp:test . && docker run --rm rustfox-admincp:test python -m pytest -q -c tests/pytest.ini tests
```

Back up the `data/` folder: it holds everything (the SQLite database, the Gmail token if you use one,
`update-signing.key` and the `clients/` folder with the uploaded installers). If you lose the update key,
every rebuilt client has to be rebuilt and distributed again. Like `.env`, it must never be published.

## Versions and updates

Versions follow `YYYY.M.N`: year, month, and the release number within that month (`2026.12.1`,
`2026.12.2`, then `2027.1.1`). They're listed in [CHANGELOG.md](CHANGELOG.md). The running version is in the
logs at start-up and at the bottom of the panel pages for administrators.

To update an installation: `git pull && docker compose up -d --build`. The database upgrades itself:
existing users keep their group as their primary group, existing groups have "Show members the personal
devices of the other members" switched on, and the first administrator gets all notifications by email. The
other notification rules stay off until you set them up.

One thing does change in what people see. Before, members of a group saw every device of the other members.
Now that option shows the members' personal devices, the ones with no group. A device a member owns but that
is assigned to another group is seen through that group: if someone needs it, add them to that group.

To prepare a new release: `scripts/bump-version.sh "description"`.

## Client updates

The RustDesk client checks for updates only on `api.rustdesk.com` and downloads them, signed, from GitHub.
This can't be configured (see §14 of the [protocol notes](docs/rustdesk-api-protocol.md)). That's why the
installer uses the official signed client and applies the configuration afterwards: updates stay automatic
and signed.

Clients you rebuild with rdgen are different: they can look for updates on this panel. See
[Client distribution and updates](#client-distribution-and-updates).

## License

RustFox AdminCP is free software, released under the [GNU General Public License v3.0](LICENSE).
