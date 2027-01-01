#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/deploy-approval.sh, watched failing before it existed (ADR-0089).
#
# WHY THIS EXISTS. A merge to main and a deployment are two decisions. A host
# with an approvers file deploys only a commit an approver signed for, with a
# key the host already holds. A check that accepts everything looks like one
# that works, so every refusal is driven here with real signatures.
#
# WHAT IS USED. Real git and real ssh-keygen, with throwaway keys, a
# throwaway origin and two clones of it (the approver's and the host's) in
# this test's temp directory. HOME is a temp directory too. No network.
#
# CASES
#   approve  1. the head of origin/main   -> a signed tag deploy/<commit>, pushed
#           21. a commit origin already holds an approval of -> nothing is
#               signed or pushed; exit 0
#           22. the same, with a different local tag -> origin's replaces it
#            2. a commit not on origin/main -> refused, no tag
#            3. no approver key named      -> refused, no tag
#   check    4. no approvers file          -> passes, and says it is not enforced
#            5. approved by a listed key   -> passes
#            6. no approval                -> refused
#            7. signed by a key not listed -> refused
#            8. a tag with no signature    -> refused
#            9. an approval for another commit, under this commit's name -> refused
#           10. an empty approvers file    -> refused: enforced, nobody listed
#   newest  11. several commits, some approved -> the newest approved one
#           12. none approved               -> exit 1, prints nothing
#           13. no approvers file           -> the newest commit, approved or not
#   required 14. exit 0 with the file, 1 without
#   agent   15. the private key is held by an agent named in
#               INNSEGL_APPROVER_AGENT, and only the public half is a file
#                                           -> signed through that agent
#           16. an agent named that is not a socket -> refused, no tag
#   pager   17. the commit is shown without git's pager
#   client  18. INNSEGL_APPROVAL_FOR=client reads the client's own approvers
#               file; the host's check is not touched by it
#           19. a client refuses a commit that is not approved
#           20. any other role is a usage error
#
# USAGE
#   scripts/deploy-approval-selftest.sh

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
APPROVAL="$ROOT/scripts/deploy-approval.sh"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2" >&2; return 0; }

if [ ! -x "$APPROVAL" ]; then
  echo "deploy-approval-selftest: $APPROVAL is missing or not executable" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Nothing of the machine's own git settings: its signing setup is not this
# test's business.
export GIT_CONFIG_GLOBAL="$TMP/gitconfig"
export GIT_CONFIG_NOSYSTEM=1
printf '[user]\n\tname = t\n\temail = t@example.test\n[init]\n\tdefaultBranch = main\n' > "$GIT_CONFIG_GLOBAL"
unset SSH_AUTH_SOCK

mkdir -p "$TMP/keys" "$TMP/home-approver" "$TMP/home-host/.innsegl"
ssh-keygen -q -t ed25519 -N '' -C approver -f "$TMP/keys/approver"
ssh-keygen -q -t ed25519 -N '' -C stranger -f "$TMP/keys/stranger"
APPROVERS="$TMP/home-host/.innsegl/approvers"
list_approver() { printf 'approver %s\n' "$(cut -d' ' -f1,2 < "$TMP/keys/approver.pub")" > "$APPROVERS"; }

git init -q --bare "$TMP/origin.git"
git clone -q "$TMP/origin.git" "$TMP/mac" 2>/dev/null
for n in one two three four; do git -C "$TMP/mac" commit -q --allow-empty -m "$n"; done
git -C "$TMP/mac" push -q origin main
git clone -q "$TMP/origin.git" "$TMP/host"
C1="$(git -C "$TMP/mac" rev-parse HEAD~3)"
C2="$(git -C "$TMP/mac" rev-parse HEAD~2)"
C3="$(git -C "$TMP/mac" rev-parse HEAD~1)"
C4="$(git -C "$TMP/mac" rev-parse HEAD)"

# as_approver / on_host <args...>: sets rc and out.
as_approver() {
  out="$(cd "$TMP/mac" && HOME="$TMP/home-approver" INNSEGL_APPROVER_KEY="${KEY-$TMP/keys/approver}" "$APPROVAL" "$@" 2>&1)"
  rc=$?
}
on_host() {
  out="$(cd "$TMP/host" && HOME="$TMP/home-host" "$APPROVAL" "$@" 2>&1)"
  rc=$?
}
origin_has() { git -C "$TMP/origin.git" rev-parse -q --verify "refs/tags/deploy/$1" >/dev/null 2>&1; }

as_approver approve --yes
if [ "$rc" = 0 ] && origin_has "$C4" &&
  [ "$(git -C "$TMP/origin.git" cat-file -t "refs/tags/deploy/$C4")" = tag ] &&
  git -C "$TMP/origin.git" cat-file -p "refs/tags/deploy/$C4" | grep -q 'BEGIN SSH SIGNATURE'; then
  ok "1. the head of origin/main gets a signed tag, pushed"
else
  bad "1. the head of origin/main gets a signed tag, pushed" "rc=$rc $out"
fi

# Measured 2027-01-01: the approval was pushed, the update on the host did not
# finish, and running the update again signed a second tag under the same
# name. The push of it was rejected, so the update could not be run again.
FIRST="$(git -C "$TMP/origin.git" rev-parse "refs/tags/deploy/$C4")"
as_approver approve --yes
if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'already approved' &&
  [ "$(git -C "$TMP/origin.git" rev-parse "refs/tags/deploy/$C4")" = "$FIRST" ] &&
  [ "$(git -C "$TMP/mac" rev-parse "refs/tags/deploy/$C4")" = "$FIRST" ]; then
  ok "21. approving an approved commit again signs nothing and passes"
else
  bad "21. approving an approved commit again signs nothing and passes" "rc=$rc $out"
fi
# The approver's own copy of the tag is another signing of it, as a failed
# second push leaves it: origin's is the approval, and replaces it.
git -C "$TMP/mac" tag -f -a -m "another signing" "deploy/$C4" "$C4" >/dev/null 2>&1
as_approver approve --yes
if [ "$rc" = 0 ] && [ "$(git -C "$TMP/mac" rev-parse "refs/tags/deploy/$C4")" = "$FIRST" ]; then
  ok "22. a local tag that differs from origin's approval is replaced by it"
else
  bad "22. a local tag that differs from origin's approval is replaced by it" "rc=$rc $out"
fi

git -C "$TMP/mac" commit -q --allow-empty -m local-only
LOCAL_ONLY="$(git -C "$TMP/mac" rev-parse HEAD)"
git -C "$TMP/mac" reset -q --hard "$C4"
as_approver approve --yes "$LOCAL_ONLY"
if [ "$rc" = 1 ] && ! origin_has "$LOCAL_ONLY" && printf '%s' "$out" | grep -q 'origin/main'; then
  ok "2. a commit that is not on origin/main is refused"
else
  bad "2. a commit that is not on origin/main is refused" "rc=$rc $out"
fi

KEY='' as_approver approve --yes "$C3"
if [ "$rc" = 1 ] && ! origin_has "$C3" && printf '%s' "$out" | grep -q 'INNSEGL_APPROVER_KEY'; then
  ok "3. no approver key named is refused"
else
  bad "3. no approver key named is refused" "rc=$rc $out"
fi

rm -f "$APPROVERS"
on_host check "$C4"
if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'not enforced'; then
  ok "4. no approvers file: passes, and says approval is not enforced"
else
  bad "4. no approvers file: passes, and says approval is not enforced" "rc=$rc $out"
fi

list_approver
on_host check "$C4"
if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'approved'; then
  ok "5. a commit approved by a listed key passes"
else
  bad "5. a commit approved by a listed key passes" "rc=$rc $out"
fi

on_host check "$C3"
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'not approved'; then
  ok "6. a commit with no approval is refused"
else
  bad "6. a commit with no approval is refused" "rc=$rc $out"
fi

KEY="$TMP/keys/stranger" as_approver approve --yes "$C3"
on_host check "$C3"
if [ "$rc" = 1 ] && origin_has "$C3"; then
  ok "7. an approval signed by a key that is not listed is refused"
else
  bad "7. an approval signed by a key that is not listed is refused" "rc=$rc $out"
fi

git -C "$TMP/mac" tag -a -m "approved" "deploy/$C2" "$C2"
git -C "$TMP/mac" push -q origin "refs/tags/deploy/$C2"
on_host check "$C2"
if [ "$rc" = 1 ]; then
  ok "8. a tag with no signature is refused"
else
  bad "8. a tag with no signature is refused" "rc=$rc $out"
fi

# The signed tag object that approves C4, pushed under C1's name.
git -C "$TMP/mac" push -q origin "refs/tags/deploy/$C4:refs/tags/deploy/$C1"
on_host check "$C1"
if [ "$rc" = 1 ]; then
  ok "9. an approval for another commit under this commit's name is refused"
else
  bad "9. an approval for another commit under this commit's name is refused" "rc=$rc $out"
fi

: > "$APPROVERS"
on_host check "$C4"
if [ "$rc" = 1 ]; then
  ok "10. an empty approvers file refuses: enforced, and nobody is listed"
else
  bad "10. an empty approvers file refuses" "rc=$rc $out"
fi

list_approver
on_host newest "$C1" "$C4"
if [ "$rc" = 0 ] && [ "$out" = "$C4" ]; then
  ok "11. the newest approved commit of the range is chosen"
else
  bad "11. the newest approved commit of the range is chosen" "rc=$rc $out"
fi

on_host newest "$C1" "$C3"
if [ "$rc" = 1 ] && [ -z "$(printf '%s' "$out" | grep -E '^[0-9a-f]{40}$')" ]; then
  ok "12. a range with nothing approved names no commit"
else
  bad "12. a range with nothing approved names no commit" "rc=$rc $out"
fi

rm -f "$APPROVERS"
on_host newest "$C1" "$C3"
if [ "$rc" = 0 ] && [ "$out" = "$C3" ]; then
  ok "13. no approvers file: the newest commit, approved or not"
else
  bad "13. no approvers file: the newest commit, approved or not" "rc=$rc $out"
fi

on_host required; r1=$rc
list_approver
on_host required; r2=$rc
if [ "$r1" = 1 ] && [ "$r2" = 0 ]; then
  ok "14. required: exit 0 with the file, 1 without"
else
  bad "14. required: exit 0 with the file, 1 without" "$r1 $r2"
fi

# A real agent holding a third key; only its public half stays on disk.
ssh-keygen -q -t ed25519 -N '' -C held -f "$TMP/keys/held"
AGENT_SOCK="$TMP/agent.sock"
eval "$(ssh-agent -a "$AGENT_SOCK" -s)" >/dev/null
trap 'ssh-agent -k >/dev/null 2>&1; rm -rf "$TMP"' EXIT
ssh-add -q "$TMP/keys/held"
rm -f "$TMP/keys/held"
unset SSH_AUTH_SOCK
printf 'held %s\n' "$(cut -d' ' -f1,2 < "$TMP/keys/held.pub")" > "$APPROVERS"
git -C "$TMP/mac" commit -q --allow-empty -m five
git -C "$TMP/mac" push -q origin main
C5="$(git -C "$TMP/mac" rev-parse HEAD)"
out="$(cd "$TMP/mac" && HOME="$TMP/home-approver" INNSEGL_APPROVER_KEY="$TMP/keys/held.pub" INNSEGL_APPROVER_AGENT="$AGENT_SOCK" "$APPROVAL" approve --yes 2>&1)"; rc=$?
git -C "$TMP/host" fetch -q origin main
on_host check "$C5"
if [ "$rc" = 0 ]; then
  ok "15. a key held by the agent that is named signs the approval"
else
  bad "15. a key held by the agent that is named signs the approval" "rc=$rc $out"
fi

git -C "$TMP/mac" commit -q --allow-empty -m six
git -C "$TMP/mac" push -q origin main
C6="$(git -C "$TMP/mac" rev-parse HEAD)"
out="$(cd "$TMP/mac" && HOME="$TMP/home-approver" INNSEGL_APPROVER_KEY="$TMP/keys/held.pub" INNSEGL_APPROVER_AGENT="$TMP/no-such.sock" "$APPROVAL" approve --yes 2>&1)"; rc=$?
if [ "$rc" = 1 ] && ! origin_has "$C6" && printf '%s' "$out" | grep -q 'not a socket'; then
  ok "16. an agent that is not a socket is refused"
else
  bad "16. an agent that is not a socket is refused" "rc=$rc $out"
fi

# A workstation client has its own approvers file, so the check on what a
# client pulls does not also gate a development stack on the same machine.
# C6 is on origin and was never approved.
git -C "$TMP/host" fetch -q origin main
rm -f "$APPROVERS"
mkdir -p "$TMP/home-host/.innsegl/client"
printf 'held %s\n' "$(cut -d' ' -f1,2 < "$TMP/keys/held.pub")" > "$TMP/home-host/.innsegl/client/approvers"
out="$(cd "$TMP/host" && HOME="$TMP/home-host" INNSEGL_APPROVAL_FOR=client "$APPROVAL" check "$C6" 2>&1)"; rc=$?
out2="$(cd "$TMP/host" && HOME="$TMP/home-host" INNSEGL_APPROVAL_FOR=client "$APPROVAL" check "$C5" 2>&1)"; rc2=$?
on_host check "$C6"
if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'not enforced' && [ "$rc2" = 0 ] && printf '%s' "$out2" | grep -q 'is approved'; then
  ok "18. a client's approvers file decides for a client, and does not gate the host"
else
  bad "18. a client's approvers file decides for a client, and does not gate the host" "host rc=$rc $out / client C5 rc=$rc2 $out2"
fi
out="$(cd "$TMP/host" && HOME="$TMP/home-host" INNSEGL_APPROVAL_FOR=client "$APPROVAL" check "$C6" 2>&1)"; rc=$?
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'is not approved'; then
  ok "19. a client refuses a commit that is not approved"
else
  bad "19. a client refuses a commit that is not approved" "rc=$rc $out"
fi
out="$(cd "$TMP/host" && HOME="$TMP/home-host" INNSEGL_APPROVAL_FOR=/tmp/other "$APPROVAL" check "$C6" 2>&1)"; rc=$?
if [ "$rc" = 2 ]; then
  ok "20. the role is host or client, never a path"
else
  bad "20. the role is host or client, never a path" "rc=$rc $out"
fi

# Measured 2026-12-20: on a terminal, the line that shows the commit opened
# git's pager, and the approval waited behind it until the pager was closed.
if ! grep -v '^ *#' "$APPROVAL" | grep -E 'git( -C [^ ]+)? (log|show|diff)' | grep -qv -- '--no-pager'; then
  ok "17. nothing the approval shows goes through a pager"
else
  bad "17. nothing the approval shows goes through a pager"
fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
