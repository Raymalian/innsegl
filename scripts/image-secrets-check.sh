#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# image-secrets-check — refuse an image that holds something that looks like
# a secret, before it is published (ADR-0087: the images are public, and a
# published image cannot be called back).
#
#   scripts/image-secrets-check.sh <image>...
#   scripts/image-secrets-check.sh --tar <filesystem tar>
#
# WHAT IT REFUSES, anywhere in the image's filesystem:
#   - a settings or credentials file by name: .env and .env.*, *.pass,
#     .netrc, .npmrc, .git-credentials, credentials.json, and
#     .docker/config.json;
#   - a private key by name: id_rsa, id_ed25519, id_ecdsa, id_dsa, *.key,
#     *.p12, *.pfx;
#   - a .git directory;
#   - any text file with a private-key header in it, under any name.
# A binary that merely contains those words is not a text file and passes; a
# public certificate passes.
#
# This is a net for a mistake, not proof that an image holds no secret: a
# value under an ordinary name, in a binary, is not seen.
#
# Exit status: 0 nothing found, 1 something found or the image could not be
# read, 2 usage.

set -euo pipefail
export LC_ALL=C

usage() {
  echo "usage: image-secrets-check.sh <image>... | --tar <filesystem tar>" >&2
  exit 2
}

# check_tar <tar> <what it is> — prints each finding; returns 1 when any.
check_tar() {
  local tar_file="$1" what="$2" dir names found=0 path
  [ -f "$tar_file" ] || { echo "image-secrets-check: $tar_file is not there" >&2; return 1; }
  names="$(tar -tf "$tar_file")" || { echo "image-secrets-check: cannot read $tar_file" >&2; return 1; }
  while IFS= read -r path; do
    path="${path#./}"
    case "/$path" in
      */.env|*/.env.*|*.pass|*/.netrc|*/.npmrc|*/.git-credentials|*/credentials.json|*/.docker/config.json|\
      */id_rsa|*/id_ed25519|*/id_ecdsa|*/id_dsa|*.key|*.p12|*.pfx|*/.git/HEAD)
        echo "image-secrets-check: $what holds $path" >&2
        found=1 ;;
    esac
  done <<< "$names"

  dir="$(mktemp -d)"
  # Device files and the like cannot be made here and do not matter.
  tar -xf "$tar_file" -C "$dir" 2>/dev/null || true
  chmod -R u+rwX "$dir" 2>/dev/null || true
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    echo "image-secrets-check: $what holds a private key in ${path#"$dir"/}" >&2
    found=1
  done < <(grep -rIl -E '^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' "$dir" 2>/dev/null || true)
  rm -rf "$dir"
  return "$found"
}

[ $# -ge 1 ] || usage
failed=0
if [ "$1" = "--tar" ]; then
  [ $# -eq 2 ] || usage
  check_tar "$2" "$2" || failed=1
else
  for image in "$@"; do
    tmp="$(mktemp)"
    container="$(docker create "$image" true)" || { echo "image-secrets-check: cannot read $image" >&2; exit 1; }
    if ! docker export "$container" > "$tmp"; then
      docker rm "$container" >/dev/null 2>&1 || true
      rm -f "$tmp"
      echo "image-secrets-check: cannot read $image" >&2
      exit 1
    fi
    docker rm "$container" >/dev/null
    check_tar "$tmp" "$image" || failed=1
    rm -f "$tmp"
  done
fi
if [ "$failed" -ne 0 ]; then
  echo "image-secrets-check: refused — nothing is published" >&2
  exit 1
fi
echo "image-secrets-check: nothing that looks like a secret"
