#!/bin/sh
# RustFox AdminCP - installation on a new system.
# Prepares .env and the data folder, starts the container and shows the first administrator's password.
set -eu
cd "$(dirname "$0")"

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || die "Docker not found."
docker compose version >/dev/null 2>&1 || die "The 'docker compose' plugin is required."

get() { sed -n "s/^$1=//p" .env | tail -n 1; }
set_var() {  # set_var NAME value
  tmp=$(mktemp)
  grep -v "^$1=" .env > "$tmp" || true
  printf '%s=%s\n' "$1" "$2" >> "$tmp"
  cat "$tmp" > .env && rm -f "$tmp"
}
ask() {  # ask NAME "question" [default]
  cur=$(get "$1"); def=${cur:-${3:-}}
  if [ -t 0 ]; then
    printf '%s [%s]: ' "$2" "$def"; read -r ans || ans=""
    [ -n "$ans" ] || ans=$def
  else
    ans=$def
  fi
  set_var "$1" "$ans"
}

if [ ! -f .env ]; then
  cp .env.example .env
  chmod 600 .env
  say "Created .env from .env.example."
fi

ask PUBLIC_URL "Public HTTPS address of the panel (e.g. https://rustdesk.example.com)"
host=$(get PUBLIC_URL | sed -e 's#^https\?://##' -e 's#/.*##')
ask ID_SERVER "Host name of the RustDesk server (hbbs)" "$host"
ask RUSTDESK_KEY_FILE "Path of hbbs's public key id_ed25519.pub" "/opt/rustdesk/data/id_ed25519.pub"

while :; do
  ask DEFAULT_LANGUAGE "Default language: en, it, fr, es" "en"
  case "$(get DEFAULT_LANGUAGE)" in en|it|fr|es) break;; esac
  say "  Pick one of: en, it, fr, es."
  [ -t 0 ] || die "DEFAULT_LANGUAGE must be en, it, fr or es (edit .env)"
done

# first administrator: only if the database doesn't exist yet
if [ ! -f data/rustfox-admincp.db ]; then
  while :; do
    ask FIRST_ADMIN_USERNAME "Username of the first administrator (avoid admin, root and the like)"
    u=$(get FIRST_ADMIN_USERNAME | tr 'A-Z' 'a-z')
    set_var FIRST_ADMIN_USERNAME "$u"
    case " admin administrator amministratore root rustdesk rustfox user utente test guest support supporto operator manager superuser sysadmin webmaster " in
      *" $u "*) say "  '$u' is too easy to guess: pick another one."; [ -t 0 ] || die "FIRST_ADMIN_USERNAME is too easy to guess (edit .env)"; continue;;
    esac
    if [ -z "$u" ]; then say "  No name: a random one will be generated (you'll find it in the logs)."; break; fi
    if printf '%s' "$u" | grep -Eq '^[a-z0-9][a-z0-9._-]{2,63}$'; then break; fi
    say "  Use 3-64 characters: lowercase letters, numbers, dot, dash."
    [ -t 0 ] || die "FIRST_ADMIN_USERNAME is not valid (edit .env)"
  done
  ask FIRST_ADMIN_EMAIL "Email of the first administrator (for password reset, optional)"
fi

case "$(get PUBLIC_URL)" in https://?*) ;; *) die "PUBLIC_URL must start with https:// (edit .env)";; esac
[ -n "$(get ID_SERVER)" ] || die "ID_SERVER is empty (edit .env)"
[ -f "$(get RUSTDESK_KEY_FILE)" ] || die "Key not found: $(get RUSTDESK_KEY_FILE) (start hbbs first or fix .env)"

# the container runs as user 10001: the data folder must belong to it
mkdir -p data
if [ "$(stat -c %u data)" != "10001" ]; then
  if [ "$(id -u)" = "0" ]; then chown 10001:10001 data; else sudo chown 10001:10001 data; fi
fi
chmod 700 data

say "Starting the container..."
docker compose up -d --build

say "Waiting for the first start..."
i=0
while [ $i -lt 30 ]; do
  if docker compose logs api 2>/dev/null | grep -q "FIRST START"; then
    docker compose logs --no-log-prefix api | sed -n '/=====/,/=====/p' | head -n 8
    say "Write down the username and password: the password won't be shown again."
    break
  fi
  if docker compose logs api 2>/dev/null | grep -q "Application startup complete"; then
    say "The database already exists: no new administrator was created."
    break
  fi
  i=$((i + 1)); sleep 2
done
[ $i -lt 30 ] || say "The container hasn't finished starting yet: check with 'docker compose logs api'."

port=$(get LISTEN_PORT); port=${port:-21114}
say ""
say "The panel is listening on 127.0.0.1:$port. Set up the HTTPS reverse proxy (example in deploy/nginx.conf.example)"
say "and open $(get PUBLIC_URL)/admin/ . At the first sign-in: two-step verification and a new password."
