#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/image-secrets-check.sh, watched failing before it existed.
#
# WHY THIS EXISTS. The images are published where anyone can pull them
# (ADR-0087), and a published image cannot be called back. Nothing puts a
# secret in one today; this is what keeps a later change from doing it
# unnoticed. A check that never refuses looks like one that works, so each
# refusal is driven here.
#
# WHAT IS USED. Real tar files made in this test's temp directory, checked
# with `--tar`. No Docker, no network.
#
# CASES
#   1. an ordinary filesystem, with a public certificate -> passes
#   2. a .env file                                        -> refused, named
#   3. a private key in a text file under any name        -> refused, named
#   4. an SSH private key file                            -> refused, named
#   5. a password file (*.pass)                           -> refused, named
#   6. a .git directory                                   -> refused
#   7. two findings                                       -> both named
#   8. no argument                                        -> usage, exit 2
#   9. a tar that is not there                            -> exit 1
#
# USAGE
#   scripts/image-secrets-check-selftest.sh

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
CHECK="$ROOT/scripts/image-secrets-check.sh"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2" >&2; return 0; }

if [ ! -x "$CHECK" ]; then
  echo "image-secrets-check-selftest: $CHECK is missing or not executable" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# base <dir>: an ordinary filesystem.
base() {
  mkdir -p "$1/usr/local/bin" "$1/etc/ssl/certs" "$1/etc/ssl/private" "$1/home/innsegl"
  printf '\177ELF binary\0\0 -----BEGIN PRIVATE KEY----- in a binary is not a key file\n' > "$1/usr/local/bin/innsegl"
  printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n' > "$1/etc/ssl/certs/ca.pem"
  printf 'PATH=/usr/bin\n' > "$1/etc/environment"
}
pack() { tar -cf "$TMP/$1.tar" -C "$TMP/$1" .; }
run() { out="$("$CHECK" "$@" 2>&1)"; rc=$?; }

base "$TMP/c1"; pack c1
run --tar "$TMP/c1.tar"
if [ "$rc" = 0 ]; then ok "1. an ordinary filesystem with a public certificate passes"; else bad "1. an ordinary filesystem passes" "rc=$rc $out"; fi

base "$TMP/c2"; printf 'TOKEN=abc\n' > "$TMP/c2/home/innsegl/.env"; pack c2
run --tar "$TMP/c2.tar"
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'home/innsegl/.env'; then ok "2. a .env file is refused and named"; else bad "2. a .env file is refused and named" "rc=$rc $out"; fi

base "$TMP/c3"; printf 'note\n-----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY-----\n' > "$TMP/c3/etc/notes.txt"; pack c3
run --tar "$TMP/c3.tar"
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'etc/notes.txt'; then ok "3. a private key in a text file is refused and named"; else bad "3. a private key in a text file is refused" "rc=$rc $out"; fi

base "$TMP/c4"; mkdir -p "$TMP/c4/home/innsegl/.ssh"; printf 'x\n' > "$TMP/c4/home/innsegl/.ssh/id_ed25519"; pack c4
run --tar "$TMP/c4.tar"
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'id_ed25519'; then ok "4. an SSH private key file is refused and named"; else bad "4. an SSH private key file is refused" "rc=$rc $out"; fi

base "$TMP/c5"; printf 'hunter2\n' > "$TMP/c5/etc/ca.pass"; pack c5
run --tar "$TMP/c5.tar"
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'etc/ca.pass'; then ok "5. a password file is refused and named"; else bad "5. a password file is refused" "rc=$rc $out"; fi

base "$TMP/c6"; mkdir -p "$TMP/c6/src/.git"; printf 'ref: refs/heads/main\n' > "$TMP/c6/src/.git/HEAD"; pack c6
run --tar "$TMP/c6.tar"
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q '\.git'; then ok "6. a .git directory is refused"; else bad "6. a .git directory is refused" "rc=$rc $out"; fi

base "$TMP/c7"; printf 'A=b\n' > "$TMP/c7/.env"; printf 'p\n' > "$TMP/c7/etc/db.pass"; pack c7
run --tar "$TMP/c7.tar"
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q '\.env' && printf '%s' "$out" | grep -q 'db.pass'; then ok "7. every finding is named, not only the first"; else bad "7. every finding is named" "rc=$rc $out"; fi

run
if [ "$rc" = 2 ]; then ok "8. no argument is a usage error"; else bad "8. no argument is a usage error" "rc=$rc $out"; fi

run --tar "$TMP/none.tar"
if [ "$rc" = 1 ]; then ok "9. a tar that is not there fails"; else bad "9. a tar that is not there fails" "rc=$rc $out"; fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
