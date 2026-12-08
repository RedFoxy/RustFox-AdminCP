#!/bin/sh
# Bumps the YYYY.M.N version in app/version.py:
#   same year and month as today -> N+1;  otherwise -> YYYY.M.1 for the current month.
# Usage: scripts/bump-version.sh ["release description"]
set -eu
cd "$(dirname "$0")/.."
file=app/version.py
cur=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$file")
[ -n "$cur" ] || { echo "Version not found in $file" >&2; exit 1; }
year=$(date +%Y); month=$(date +%-m)
cy=${cur%%.*}; rest=${cur#*.}; cm=${rest%%.*}; cn=${rest#*.}
if [ "$cy" = "$year" ] && [ "$cm" = "$month" ]; then
  new="$year.$month.$((cn + 1))"
else
  new="$year.$month.1"
fi
sed -i "s/^__version__ = \".*\"$/__version__ = \"$new\"/" "$file"
# new section at the top of the CHANGELOG
msg=${1:-}
tmp=$(mktemp)
{
  sed -n '1,/^## /{/^## /!p}' CHANGELOG.md
  printf '## %s (%s)\n\n' "$new" "$(date +%Y-%m-%d)"
  [ -n "$msg" ] && printf -- '- %s\n' "$msg"
  printf '\n'
  sed -n '/^## /,$p' CHANGELOG.md
} > "$tmp"
cat "$tmp" > CHANGELOG.md && rm -f "$tmp"
echo "$cur -> $new"
