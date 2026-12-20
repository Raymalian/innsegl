#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/client-pull.sh, watched failing before it existed.
#
# WHY THIS EXISTS. `make update-client PULL=1` ran `git pull` and built what
# arrived. A workstation with a client approvers file now moves only to a
# commit an approver signed for, the same approval a host asks for.
#
# Real git, real SSH signatures, throwaway keys. No network.
#
# CASES
#   1. no client approvers file        -> moves to the head of origin/main
#   2. a file, nothing new approved    -> refused, the checkout does not move
#   3. a file, an older commit approved -> moves to that commit, not past it
#   4. the newest commit approved      -> moves to it
#   5. nothing new on origin           -> exit 0, the checkout does not move
#   6. the checkout is ahead or has diverged -> refused by the fast-forward
#
# USAGE
#   scripts/client-pull-selftest.sh

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
PULL="$ROOT/scripts/client-pull.sh"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2" >&2; return 0; }

if [ ! -x "$PULL" ]; then
  echo "client-pull-selftest: $PULL is missing or not executable" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.test
unset SSH_AUTH_SOCK

mkdir -p "$TMP/home/.innsegl/client" "$TMP/keys"
ssh-keygen -q -t ed25519 -N '' -C approver -f "$TMP/keys/approver"
FILE="$TMP/home/.innsegl/client/approvers"

git init -q --bare -b main "$TMP/origin.git"
git clone -q "$TMP/origin.git" "$TMP/dev" 2>/dev/null
git -C "$TMP/dev" checkout -q -b main 2>/dev/null || true
commit() { git -C "$TMP/dev" commit -q --allow-empty -m "$1" && git -C "$TMP/dev" push -q origin main && git -C "$TMP/dev" rev-parse HEAD; }
approve() { (cd "$TMP/dev" && HOME="$TMP/home" INNSEGL_APPROVER_KEY="$TMP/keys/approver" "$ROOT/scripts/deploy-approval.sh" approve --yes "$1" >/dev/null 2>&1); }
C1="$(commit one)"
git clone -q "$TMP/origin.git" "$TMP/client"
head_is() { [ "$(git -C "$TMP/client" rev-parse HEAD)" = "$1" ]; }
run() { out="$(cd "$TMP/client" && HOME="$TMP/home" "$PULL" 2>&1)"; rc=$?; }

C2="$(commit two)"
run
if [ "$rc" = 0 ] && head_is "$C2"; then
  ok "1. with no client approvers file it moves to the head of origin/main"
else
  bad "1. with no client approvers file it moves to the head of origin/main" "rc=$rc $out"
fi

printf 'approver %s\n' "$(cut -d' ' -f1,2 < "$TMP/keys/approver.pub")" > "$FILE"
C3="$(commit three)"
C4="$(commit four)"
run
if [ "$rc" != 0 ] && head_is "$C2" && printf '%s' "$out" | grep -q 'approved'; then
  ok "2. with nothing new approved it refuses and does not move"
else
  bad "2. with nothing new approved it refuses and does not move" "rc=$rc $out"
fi

approve "$C3"
run
if [ "$rc" = 0 ] && head_is "$C3"; then
  ok "3. it moves to the approved commit and not past it"
else
  bad "3. it moves to the approved commit and not past it" "rc=$rc $out"
fi

approve "$C4"
run
if [ "$rc" = 0 ] && head_is "$C4"; then
  ok "4. it moves to the newest commit once that is approved"
else
  bad "4. it moves to the newest commit once that is approved" "rc=$rc $out"
fi

run
if [ "$rc" = 0 ] && head_is "$C4"; then
  ok "5. with nothing new it does nothing and succeeds"
else
  bad "5. with nothing new it does nothing and succeeds" "rc=$rc $out"
fi

git -C "$TMP/client" commit -q --allow-empty -m local
LOCAL="$(git -C "$TMP/client" rev-parse HEAD)"
C5="$(commit five)"
approve "$C5"
run
if [ "$rc" != 0 ] && head_is "$LOCAL"; then
  ok "6. a checkout that has diverged is refused and does not move"
else
  bad "6. a checkout that has diverged is refused and does not move" "rc=$rc $out"
fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
