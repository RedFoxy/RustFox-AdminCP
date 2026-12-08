# Patched hbbs

*Leggi in italiano: [README.it.md](README.it.md)*

This folder builds the RustDesk ID server (hbbs) from the official sources, with one small patch on top.
hbbr, the relay, doesn't need it and stays the official image.

## Why it's needed

When a RustDesk client is signed in to an account (which is what RustFox AdminCP is for), it opens its TCP
connection to hbbs and waits for the server to start an encrypted session. The paid RustDesk server does that.
The open-source hbbs never does, so the client waits a few seconds and then gives up with:

```
Failed to secure tcp: deadline has elapsed
```

Signing out of the client makes connections work again, but you lose the address book. The patch adds the
missing step to hbbs:

1. as soon as a client connects over TCP, hbbs sends it a temporary public key, signed with the server's
   private key (the same `id_ed25519` the clients already trust);
2. a client that wants encryption answers with its own key and a session key, and the rest of that
   connection is encrypted;
3. a client that doesn't want it skips the message and carries on in the clear, exactly as before.

It's the original version of the RustDesk key exchange, the one every client speaks. The code is in
`patches/0001-secure-tcp-key-exchange.patch`: most of it is a new file (`src/secure_tcp.rs`), plus a few
lines in `src/rendezvous_server.rs` and `src/lib.rs`. Keeping it like that makes it easy to carry over to new
hbbs releases.

## Building

```bash
hbbs/build.sh
```

This builds `rustfox-hbbs:<version>` and `rustfox-hbbs:latest` from the version written in
`UPSTREAM_VERSION`. Compilation happens inside Docker, so you don't need Rust on the server. The first build
takes a few minutes.

Then, in the compose file of your RustDesk server, swap the hbbs image and leave everything else as it is
(command, ports, data folder):

```yaml
  rustdesk-hbbs:
    image: rustfox-hbbs:latest
    command: hbbs -r your.domain:21117
```

and restart it with `docker compose up -d rustdesk-hbbs`. Keys, IDs and the peer database stay where they
were, and clients don't need to change anything.

To check that a running hbbs does the key exchange, from a machine with Python and PyNaCl:

```bash
python3 hbbs/test_kx.py your.domain:21116 "$(cat /path/to/id_ed25519.pub)"
```

All three lines (`secure`, `legacy` and `punch`) should say `ok`.

## When a new hbbs comes out

```bash
hbbs/build.sh --check
```

It compares the version in use with the latest release on GitHub and, if there's a new one, tries the patch
on it without building anything. The exit code tells you how it went, so you can run it from cron:

- `0`: you're already on the latest release;
- `10`: there's a new release and the patch applies, so update with `hbbs/build.sh <new version>` and
  restart hbbs (the script also writes the new version in `UPSTREAM_VERSION`);
- `11`: there's a new release but the patch no longer applies, so it needs fixing by hand;
- `2`: GitHub couldn't be reached.

If the patch stops applying, it's almost always because the lines around the hooks in
`rendezvous_server.rs` changed. Clone the new tag, add `src/secure_tcp.rs` from the old patch, redo the three
hooks by hand (the `Sink` enum, `send_to_sink` and the TCP branch of `handle_listener_inner`, all marked
"RustFox"), and save the result with `git diff > hbbs/patches/0001-secure-tcp-key-exchange.patch`.

If a future hbbs starts doing the key exchange by itself, the patch isn't needed any more: go back to the
official image.
