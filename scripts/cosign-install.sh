#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# cosign-install — put cosign at <destination>, from the pin in
# scripts/cosign.pin and from nowhere else (ADR-0087 decision 7).
#
#   scripts/cosign-install.sh <destination file>
#
# A file already there that matches the pin is kept and nothing is downloaded.
# Anything else is downloaded beside the destination, checked against the
# pinned sha256 for this machine's platform, and moved into place only when
# it matches. A file that does not match is removed, never left to be run.
#
# INNSEGL_COSIGN_PIN names another pin file, for the self-test only.
#
# Exit status: 0 installed or already there, 1 refused, 2 usage.

set -euo pipefail

PIN="${INNSEGL_COSIGN_PIN:-$(cd -- "$(dirname -- "$0")" && pwd -P)/cosign.pin}"

refuse() {
  echo "cosign-install: refused — $*" >&2
  exit 1
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

pin_value() {  # pin_value <key>: the value, or nothing
  sed -n "s/^$1=//p" "$PIN" | head -n 1
}

dest="${1:-}"
if [ -z "$dest" ] || [ $# -ne 1 ]; then
  echo "usage: cosign-install.sh <destination file>" >&2
  exit 2
fi
[ -f "$PIN" ] || refuse "the pin file $PIN is not there"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$arch" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
esac
version="$(pin_value COSIGN_VERSION)"
want="$(pin_value "COSIGN_SHA256_${os}_${arch}")"
[ -n "$version" ] || refuse "$PIN names no COSIGN_VERSION"
[ -n "$want" ] || refuse "$PIN has no checksum for this platform (COSIGN_SHA256_${os}_${arch})"

if [ -f "$dest" ] && [ "$(sha256_of "$dest")" = "$want" ]; then
  [ -x "$dest" ] || chmod +x "$dest"
  exit 0
fi

mkdir -p "$(dirname -- "$dest")"
tmp="$dest.partial"
url="https://github.com/sigstore/cosign/releases/download/v${version}/cosign-${os}-${arch}"
if ! curl -fsSL -o "$tmp" "$url"; then
  rm -f -- "$tmp"
  refuse "could not download $url"
fi
got="$(sha256_of "$tmp")"
if [ "$got" != "$want" ]; then
  rm -f -- "$tmp" "$dest"
  refuse "the file from $url does not match the pin (sha256 $got, pinned $want)"
fi
chmod +x "$tmp"
mv -f -- "$tmp" "$dest"
echo "cosign-install: cosign $version for $os/$arch is at $dest"
