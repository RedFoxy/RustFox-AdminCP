# Changelog

Versions use the `YYYY.M.N` format: year, month and the release number within that month
(e.g. `2026.12.1`, `2026.12.2`, then `2027.1.1`). To make a new release: `scripts/bump-version.sh "description"`.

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
