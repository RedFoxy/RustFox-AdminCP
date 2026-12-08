#!/bin/sh
# Builds the patched hbbs image, or checks whether a new hbbs release is out.
#
#   hbbs/build.sh                build the version written in hbbs/UPSTREAM_VERSION
#   hbbs/build.sh 1.1.17         build another upstream tag (and remember it if the build works)
#   hbbs/build.sh --check        compare with the latest upstream release and test the patches on it
#
# The image is tagged rustfox-hbbs:<version> and rustfox-hbbs:latest.
set -eu
cd "$(dirname "$0")"

REPO=https://github.com/rustdesk/rustdesk-server
IMAGE=${IMAGE:-rustfox-hbbs}
current=$(tr -d ' \n' < UPSTREAM_VERSION)

latest_release() {
  curl -fsSL "https://api.github.com/repos/${REPO#https://github.com/}/releases/latest" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1
}

# true if every patch applies cleanly on the given upstream tag
patches_apply() {
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  git clone --quiet --depth 1 --branch "$1" "$REPO.git" "$tmp/src" 2>/dev/null || {
    echo "Tag $1 not found upstream" >&2; return 1; }
  ok=0
  for p in "$PWD"/patches/*.patch; do
    if git -C "$tmp/src" apply --check "$p" 2>"$tmp/err"; then
      echo "  ok      $(basename "$p")"
    else
      echo "  FAILED  $(basename "$p")"; sed 's/^/          /' "$tmp/err"; ok=1
    fi
  done
  return $ok
}

if [ "${1:-}" = "--check" ]; then
  latest=$(latest_release)
  [ -n "$latest" ] || { echo "Could not read the latest release from GitHub" >&2; exit 2; }
  echo "In use:          $current"
  echo "Latest upstream: $latest"
  if [ "$latest" = "$current" ]; then
    echo "Nothing to do, hbbs is up to date."
    exit 0
  fi
  echo "A new hbbs is out. Testing the patches on $latest:"
  if patches_apply "$latest"; then
    echo "The patches apply. To update: hbbs/build.sh $latest, then restart hbbs."
    exit 10
  fi
  echo "The patches no longer apply on $latest and must be updated by hand (see hbbs/README.md)."
  exit 11
fi

version=${1:-$current}
patch_id=$(cat patches/*.patch | sha256sum | cut -c1-12)
echo "Building $IMAGE:$version (patches $patch_id)"
docker build \
  --build-arg HBBS_VERSION="$version" \
  --build-arg PATCH_ID="$patch_id" \
  -t "$IMAGE:$version" -t "$IMAGE:latest" .
if [ "$version" != "$current" ]; then
  echo "$version" > UPSTREAM_VERSION
  echo "hbbs/UPSTREAM_VERSION updated: $current -> $version"
fi
echo "Done: $IMAGE:$version"
