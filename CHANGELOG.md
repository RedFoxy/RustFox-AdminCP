# Changelog

Versions use the `YYYY.M.N` format: year, month and the release number within that month
(e.g. `2026.12.1`, `2026.12.2`, then `2027.1.1`). To make a new release: `scripts/bump-version.sh "description"`.

## 2026.12.16 (2026-12-13)

- Loose ends from 2026.12.15. The fail2ban line is written only once the ban is saved, and a ban that is rolled back is forgotten in memory too. Failed captchas no longer use up the hourly limit for password reset requests. An unrecognised version tag from GitHub, and downloads from GitHub that keep failing, are notified once instead of silently or again on every try. A contact whose operating system a client saved with more than 64 characters can be saved from the panel again.

## 2026.12.15 (2026-12-13)

- Users in several groups, included groups and the Not assigned group; Telegram and email notifications with per-group rules; unlock users and addresses; security log and fail2ban jails; daily check for a newer AdminCP.
- Groups: users can be in several groups with a primary one, groups can include other groups (technicians see their customers' devices), and each group has two options for personal and unassigned devices. On existing installs every group has "share members' devices" on, so members see each other's personal devices (the ones with no group); a device a member owns but that is assigned to another group is now seen through that group.
- Notifications by Telegram (grouped once a minute) and email (summaries every 15 minutes to 24 hours), with general rules, rules per group, a Required option, per-group preferences in the profile, and announcements from the panel. The first administrator gets everything.
- Administrators can unlock users and blocked addresses. A security log feeds the fail2ban filter and jails in `deploy/fail2ban/`.
- Once a day the panel checks for a newer RustFox AdminCP (`UPDATE_CHECK=0` turns it off).
- Built-in protection: the panel bans an address after 10 failed attempts in 10 minutes (1 hour; a week for the third ban in 24 hours), counting in memory instead of querying the sign-in log on every request. Banned and blacklisted addresses are refused before anything else, on every page and API. New Protection page for the values and for what counts as a failure; the per-address limits moved there from Settings (saved values carry over). "Blocked addresses" now has unban, ban by hand, whitelist and blacklist.
- Notifications stay bounded: no email rows are queued while outgoing email isn't set up, "Malformed request or invalid token" comes at most once per address in the counting window, a sending round takes at most 5000 rows, and a dead mail server stops the round instead of holding it up.
- A client token that could be real but matches no sign-in (deleted user, restored backup, clients moved from another API server, whatever its length: ours, another server's, a JWT) counts toward a ban only if "Unknown client token that could be real" is switched on, and it's off by default, so an office isn't banned for it. Only empty, very short, garbled or overlong tokens count as malformed. A failed captcha never counts toward a ban (a Cloudflare outage must not lock the administrators out), and neither does the right password for an unconfirmed email address; both stay in the sign-in history.
- fail2ban follows the panel: one line per automatic ban in the security log (short or long), two filters and two jails with an `INPUT` and a `DOCKER-USER` action each. The filters read the time as UTC, so they ban on hosts in any time zone; the actions block UDP too (`protocol=all`); the jails have a commented `ignoreip` for your admin addresses. The panel creates the log file when it starts, because fail2ban won't start with a missing log file. Manual bans and the blacklist stay in the panel. `python -m app.cli unban <ip|network|all>` lifts bans from the server if you lock yourself out.
- A ban now blocks the whole site with a 403, never hits loopback, whitelisted addresses or the reverse proxy itself, and the whitelist, blacklist and manual bans refuse overlapping entries, networks wider than /8 (IPv4) or /32 (IPv6) and your own address. Manual bans and the blacklist also refuse loopback addresses. Upgrades keep the old limit of 20 failures in 15 minutes until it is changed.
- The reverse proxy must set `X-Real-IP` to the client address: the Apache example now does (`RequestHeader set X-Real-IP`, needs `mod_headers`), and the README has a "Reverse proxy requirements" section for nginx, Apache, Caddy and Cloudflare.
- Every value sent to the server is checked there with a clear message and nothing saved when it's invalid; the client API cleans text instead of refusing it. Failed sign-in notifications count by address with a separate list of users, and failure reasons are translated.
- GitHub not answering during the official client check or download is notified once until it answers again; the AdminCP update check reads every page of tags and retries at the next hourly pass after a network error.

## 2026.12.14 (2026-12-11)

- README: the public download section describes the OS-aware page (15-minute buttons, code kept when there is nothing to download), and the file delivery section explains the folder permission nginx or Apache needs (otherwise the Test fails with 404). Same hint in the nginx and Apache examples.

## 2026.12.13 (2026-12-11)

- Install client page: the published official version can now be deleted when the hosted mode isn't using it. The published rebuilt version stays protected because rebuilt clients get it when they check for updates; the table now says why a version can't be deleted.

## 2026.12.12 (2026-12-11)

- Install client page: the distribution modes that can't be chosen yet now say what to do first and link to the right section (official versions, or the upload form).

## 2026.12.11 (2026-12-11)

- Client distribution, update server and OS-aware download page. Under Install client you now choose how people get RustDesk: the official client from GitHub (as before), the official client hosted on the panel (checked against RustDesk's signature and checksums), or a client you rebuilt with rdgen. Clients are uploaded in the panel (up to 1 GiB, `CLIENT_UPLOAD_MAX_MB`) into a versions table where you publish, republish or delete versions. Rebuilt clients can update from the panel: it signs updates with its own ed25519 key (`UPDATE_KEY_FILE`) and shows the update link, public key and next version to enter in rdgen; the link and the key can be renewed. `/download` now shows the right file for the visitor's system. Large files can be sent by nginx (X-Accel-Redirect) or Apache (X-Sendfile) once a Test in the panel succeeds. New `deploy/apache2.conf.example`, nginx example with the upload limit and long timeouts, README section "Client distribution and updates" (also in Italian). Note: `proxy_read_timeout` moved out of `deploy/rustfox-admincp-proxy.conf` so locations can set their own; the default stays 60 s.
- New RustFox logo: it is the favicon (also at `/favicon.ico`) and appears in the panel header and on the sign-in page.

## 2026.12.10 (2026-12-09)

- README: Buy Me a Coffee button.

## 2026.12.9 (2026-12-09)

- README: screenshots of the main panel pages, in English and Italian, taken from a demo with made-up data. Fix: on the Overview and device pages the connection status and access type are now translated like on the Connections page.

## 2026.12.8 (2026-12-08)

- Code review clean-up. Fixes: the device list is sorted by last seen again; two Turnstile key errors and the address book assignment labels are translated; create-admin from the shell checks the username like the panel does (3 to 64 characters, guessable names like admin or root refused for administrators); the Log pager no longer depends on a hard-coded page size; audit details are in English. Faster: visibility checks no longer load every device, address book permissions and imports use far fewer queries, panel pages write the session at most once a minute, indexes fixed (new ones are added and unused ones dropped on start), the old Italian connection log conversion runs only once. Duplicated code merged (password changes, public form checks, confirmation emails, template macros), unused code and four unneeded Python packages removed.

## 2026.12.7 (2026-12-08)

- README: a warning at the top and a detailed section about RustDesk clients signed in to an account, which can't connect to anyone with the stock open-source hbbs ("Failed to secure tcp: deadline has elapsed"). It explains what you see, why it happens and the two ways to fix it: RustDesk Server Pro (paid) or the patched hbbs container in hbbs/.

## 2026.12.6 (2026-12-08)

- Patched hbbs in the new hbbs/ folder. RustDesk clients signed in to an account wait for hbbs to start an encrypted session before connecting, and the open-source hbbs never does, so every connection failed with "Failed to secure tcp: deadline has elapsed". hbbs/build.sh builds hbbs from the official sources with a small patch that adds the key exchange (clients that aren't signed in work as before); hbbs/build.sh --check tells you when a new hbbs is out and whether the patch still applies; hbbs/test_kx.py checks a running server. Guide in hbbs/README.md and hbbs/README.it.md.

## 2026.12.5 (2026-12-08)

- New look, from a Stitch design: fox-orange accent, cleaner tables, cards and buttons, also in dark mode. The top menu is grouped into drop-downs (People, Activity, System, plus a user menu), and the language is picked from a drop-down with flags. The footer links to GitHub and to the author's site.

## 2026.12.4 (2026-12-08)

- Settings: "Send test email" button in the email section. It uses the values in the form, even before they're saved, and sends a message to the administrator who is editing them.

## 2026.12.3 (2026-12-08)

- Site in English, translatable: English, Italian, French and Spanish. Each user picks their language (also when created by an administrator) and emails go out in that language; the administrator sets the site default in Settings
- Outgoing email through Gmail (Google API, send-only token uploaded in Settings; guide in docs/gmail.md
  and docs/gmail.it.md, token generator in scripts/gmail-token.py) or through a mail server on the same
  machine or LAN (host.docker.internal; unencrypted only for private addresses)
- Public paths renamed to English: /download, /account/verify-email, /account/forgot-password,
  /account/reset-password. The old Italian paths redirect, so links already sent keep working
- Windows installer messages in the site's default language; the zip now contains install-rustdesk.cmd and README.txt
- Connection log values stored as English keys (existing rows are converted automatically)
- README in English and Italian

## 2026.12.2 (2026-12-08)

- User email with mandatory confirmation: until the address is confirmed with the link they receive, the
  account can't be used (neither from the client nor from the panel). The first administrator, administrators
  created from the shell and users that existed before this version are exempt
- Password reset by email ("Forgot your password?" on the sign-in page), with Turnstile, a single-use link
  valid for 30 minutes, no way to find out which addresses exist, and sending limits per user and per IP
- Outgoing email configurable in `.env` or in the panel, encrypted only (STARTTLS or SSL) with the
  certificate checked
- `install.sh` asks for the first administrator's username and email (guessable names like admin or root are refused)
- `.env.example` rewritten with an explanation for every setting
- HSTS and Cross-Origin-Opener-Policy headers

## 2026.12.1 (2026-12-08)

First public release.

- API compatible with the RustDesk 1.5.x client: sign-in (with 2FA), devices, heartbeat/sysinfo, audit of
  connections, files and alarms, notes, remote closing of connections
- Personal address book and shared address books assignable to users and groups (read only, read and write, full control)
- Web panel with Administrator and User levels, Turnstile and mandatory TOTP
- Preconfigured Windows installer and public download protected by an OTP code
- Settings editable from the panel, with Turnstile keys tested before they're switched on
- Guided installation (`install.sh`), first administrator with the password in the logs and a mandatory change
