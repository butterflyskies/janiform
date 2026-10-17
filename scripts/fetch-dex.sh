#!/bin/sh
# Fetches the pinned Dex binary that the OIDC tests run as their identity
# provider, and prints its path. Set JANIFORM_DEX_BIN to that path to run them.
#
#   export JANIFORM_DEX_BIN="$(scripts/fetch-dex.sh)"
#
# Pin: ghcr.io/dexidp/dex:v2.41.1-distroless
#   index    sha256:662271362efd07bb1710acce4f8fa81b24b7cd80614706c0ea1ea835c874bc8d
#   amd64    sha256:e862d02610dbf7e38ae41d9b80f59240d87fa6443c7003bda93abba9838f8f59
#   layer    sha256:c301d7661203ca0eaa04c98e822fc8ff4f0a9aba8408862964b223c881656c01
#            (the layer holding /usr/local/bin/dex, a static linux/amd64 binary)
#   binary   sha256 d70332c242465b8b040a8d82706595b05905c5f51b5e5c5eab5f2ba7567363be
#
# The layer is fetched by digest, so the registry cannot substitute other
# content; both the layer and the extracted binary are checked again here.
set -eu

LAYER=c301d7661203ca0eaa04c98e822fc8ff4f0a9aba8408862964b223c881656c01
BIN_SHA=d70332c242465b8b040a8d82706595b05905c5f51b5e5c5eab5f2ba7567363be
DEST="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/janiform/dex-v2.41.1}"

if [ -x "$DEST/dex" ] && echo "$BIN_SHA  $DEST/dex" | sha256sum -c - >/dev/null 2>&1; then
    echo "$DEST/dex"
    exit 0
fi

mkdir -p "$DEST"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

token=$(curl -fsSL "https://ghcr.io/token?scope=repository:dexidp/dex:pull" |
    sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
curl -fsSL -H "Authorization: Bearer $token" \
    "https://ghcr.io/v2/dexidp/dex/blobs/sha256:$LAYER" -o "$tmp/layer.tgz"
echo "$LAYER  $tmp/layer.tgz" | sha256sum -c - >/dev/null
tar xzf "$tmp/layer.tgz" -C "$tmp" usr/local/bin/dex
echo "$BIN_SHA  $tmp/usr/local/bin/dex" | sha256sum -c - >/dev/null
mv "$tmp/usr/local/bin/dex" "$DEST/dex"
chmod 0755 "$DEST/dex"
echo "$DEST/dex"
