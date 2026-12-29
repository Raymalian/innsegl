#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/innsegl-update.sh, watched failing before it existed — RM-217.
#
# WHY THIS EXISTS. innsegl-update is the one command an operator runs on the
# deployment host to move `main` and redeploy. It only ever pulls, and its
# whole job is to refuse in every shape except the one PRs actually take:
# fetch, fast-forward, a first-parent chain of merge commits, every other new
# commit signature-verified. A gate that refuses nothing is indistinguishable
# from no gate at all until the day it should have refused, so every branch
# below is exercised here against a throwaway "remote" and "clone" — nothing
# real, no Docker, no network, no deployment.
#
# WHAT IS STUBBED, and why nothing here can touch a real deployment:
#   - INNSEGL_UPDATE_VERIFY_CMD points at a fake verifier that records the sha
#     it was asked about and answers VERDICT: VERIFIED unless told (by
#     $VERIFY_FAIL_SHA, threaded through the environment) to fail one sha.
#   - INNSEGL_UPDATE_DEPLOY_CMD points at a fake deploy that records that it
#     ran and exits 0. `make innsegl-up-here` is never invoked here.
#   - INNSEGL_UPDATE_REPO and INNSEGL_UPDATE_STATE_DIR always point inside
#     this file's own temp directory — never $HOME/.innsegl-update, never this
#     checkout.
#
# CASES, matching the issue's list one for one:
#   1. nothing new                                    -> exit 0, no deploy
#   2. a new merge with a verified child               -> updates, deploys
#      once, records the previous commit
#   3. a direct non-merge commit on main                -> refused, HEAD
#      unchanged
#   4. a rewritten remote (no fast-forward)             -> refused
#   5. a dirty tree, and separately local-only commits -> refused
#   6. verify failing for one commit                    -> refused, no deploy
#   7. --check                                          -> changes nothing
#   8. --rollback                                       -> deploys the
#      recorded previous commit
#   9. (bonus) no --yes with no terminal on stdin        -> refused, no change
#  10. an approvers file, and the new merge is approved -> updates (ADR-0089)
#  11. an approvers file, and nothing new is approved   -> refused, no change
#  12. two new merges, only the older one approved      -> updates to the
#      older one, not to the head of origin/main
#  13. the deploy command is `make update` by default
#  16. a remote moved back to an older approved commit -> refused, no deploy
#  17. a dependency update the hosting platform signed  -> updates (ADR-0101)
#  18. the same, signed with a key that is not pinned   -> refused, no deploy
#  19. the same, from an author that is not the bot     -> refused, no deploy
#  20. the same, with no signature at all               -> refused, no deploy
#  21. the same, with a failed verdict                  -> refused, no deploy
#  22. the pinned key checks a real dependency update
#
# USAGE
#   scripts/innsegl-update-selftest.sh
#
# Needs bash, git, gpg and gpgv. No Docker, no MCP, no network, no go: verify and deploy
# are both fakes, so nothing here builds or runs the real innsegl binary.

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
UPDATE="$ROOT/scripts/innsegl-update.sh"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2" >&2; return 0; }

if [ ! -x "$UPDATE" ]; then
  echo "innsegl-update-selftest: $UPDATE is missing or not executable" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

new_repo() {  # new_repo <dir>
  git init -q -b main "$1" >/dev/null
  git -C "$1" config user.email "selftest@innsegl.invalid"
  git -C "$1" config user.name "selftest"
  git -C "$1" config commit.gpgsign false
}

commit_file() {  # commit_file <dir> <relpath> <content> <message>
  printf '%s\n' "$3" > "$1/$2"
  git -C "$1" add "$2"
  git -C "$1" commit -q --no-gpg-sign -m "$4"
}

clone_of() {  # clone_of <remote-dir> <clone-dir>
  git clone -q "$1" "$2" >/dev/null
  git -C "$2" config user.email "selftest@innsegl.invalid"
  git -C "$2" config user.name "selftest"
  git -C "$2" config commit.gpgsign false
}

# setup_pr_case <name> — a remote and a clone, both at one seed commit, then a
# feature commit on the remote merged into its main with --no-ff. Leaves
# PR_REMOTE, PR_CLONE, PR_BASE (the seed, what the clone starts at), PR_CHILD
# (the feature commit, not a merge) and PR_MERGE (the merge commit) set.
setup_pr_case() {
  local name="$1"
  PR_REMOTE="$TMP/$name-remote"
  PR_CLONE="$TMP/$name-clone"
  new_repo "$PR_REMOTE"
  commit_file "$PR_REMOTE" seed.txt one seed
  PR_BASE="$(git -C "$PR_REMOTE" rev-parse main)"
  clone_of "$PR_REMOTE" "$PR_CLONE"

  git -C "$PR_REMOTE" checkout -q -b feature
  commit_file "$PR_REMOTE" feature.txt content "add a feature"
  PR_CHILD="$(git -C "$PR_REMOTE" rev-parse feature)"
  git -C "$PR_REMOTE" checkout -q main
  git -C "$PR_REMOTE" merge -q --no-ff --no-edit -m "Merge feature into main" feature
  PR_MERGE="$(git -C "$PR_REMOTE" rev-parse main)"
}

DEPLOY_STUB="$TMP/deploy-stub.sh"
cat > "$DEPLOY_STUB" <<'EOT'
#!/bin/sh
echo "deploy" >> "$INNSEGL_TEST_DEPLOY_CALLS"
exit 0
EOT
chmod +x "$DEPLOY_STUB"

VERIFY_STUB="$TMP/verify-stub.sh"
cat > "$VERIFY_STUB" <<'EOT'
#!/bin/sh
sha="$1"
echo "verify $sha" >> "$INNSEGL_TEST_VERIFY_CALLS"
if [ -n "${INNSEGL_TEST_VERIFY_FAIL:-}" ] && [ "$sha" = "$INNSEGL_TEST_VERIFY_FAIL" ]; then
  echo "innsegl verify (fake)"
  echo
  echo "  VERDICT: FAILED"
  exit 3
fi
case " ${INNSEGL_TEST_VERIFY_UNATTRIBUTED:-} " in
  *" $sha "*)
    echo "innsegl verify (fake)"
    echo
    echo "  VERDICT: UNATTRIBUTED"
    exit 5 ;;
esac
echo "innsegl verify (fake)"
echo
echo "  VERDICT: VERIFIED"
exit 0
EOT
chmod +x "$VERIFY_STUB"

DEPLOY_CALLS="$TMP/deploy-calls.log"
VERIFY_CALLS="$TMP/verify-calls.log"

# run_update <repo> <state-dir> [args…] — runs the real script against the
# fixtures above, with both externals faked. VERIFY_FAIL_SHA, when set in the
# caller's shell, names the one sha the fake verifier should fail.
# The host's HOME for every run: a temp directory, so the approvers file is
# the one a case writes and never the machine's own.
HOST_HOME="$TMP/host-home"
mkdir -p "$HOST_HOME/.innsegl"

run_update() {
  local repo="$1" state="$2"
  shift 2
  RUN_OUT="$(env \
    HOME="$HOST_HOME" \
    INNSEGL_UPDATE_REPO="$repo" \
    INNSEGL_UPDATE_STATE_DIR="$state" \
    INNSEGL_UPDATE_VERIFY_CMD="$VERIFY_STUB" \
    INNSEGL_UPDATE_DEPLOY_CMD="$DEPLOY_STUB" \
    INNSEGL_TEST_DEPLOY_CALLS="$DEPLOY_CALLS" \
    INNSEGL_TEST_VERIFY_CALLS="$VERIFY_CALLS" \
    INNSEGL_TEST_VERIFY_FAIL="${VERIFY_FAIL_SHA:-}" \
    INNSEGL_TEST_VERIFY_UNATTRIBUTED="${VERIFY_UNATTRIBUTED_SHAS:-}" \
    INNSEGL_UPDATE_BOT_SIGNER="${BOT_SIGNER:-}" \
    "$UPDATE" "$@" 2>&1)"
  RUN_STATUS=$?
}

ncalls() {  # ncalls <file> — number of lines, 0 if empty or missing
  if [ -s "$1" ]; then
    wc -l < "$1" | tr -d '[:space:]'
  else
    printf '%s' 0
  fi
}

# ===========================================================================
echo "case 1 — nothing new"
# ===========================================================================
R1="$TMP/case1-remote"; C1="$TMP/case1-clone"
new_repo "$R1"; commit_file "$R1" seed.txt one seed
clone_of "$R1" "$C1"
HEAD1="$(git -C "$C1" rev-parse main)"
S1="$TMP/state1"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
run_update "$C1" "$S1" --yes
# No new commit is not "nothing to do": the host's settings may have changed
# since the last update, or a service may have stopped. MEASURED on a running
# host: three settings added to the compose .env were not applied, because
# the update stopped at "no new commits". The deploy command decides, and
# says "already up to date" itself when there is nothing to apply.
if [ "$RUN_STATUS" -eq 0 ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 1 ] && [ "$(git -C "$C1" rev-parse main)" = "$HEAD1" ] &&
   [ ! -e "$S1/previous" ] && printf '%s' "$RUN_OUT" | grep -q 'no new commits' &&
   printf '%s' "$RUN_OUT" | grep -q 'settings'; then
  ok "nothing new: the checkout stays, no previous commit is recorded, and the deployment is checked against its settings"
else
  bad "nothing new: the checkout stays, no previous commit is recorded, and the deployment is checked against its settings" "status=$RUN_STATUS deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi
: > "$DEPLOY_CALLS"
run_update "$C1" "$S1" --check
if [ "$RUN_STATUS" -eq 0 ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ]; then
  ok "nothing new, --check: reports and deploys nothing"
else
  bad "nothing new, --check: reports and deploys nothing" "status=$RUN_STATUS deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi

# ===========================================================================
echo
echo "case 2 — a new merge with a verified child updates, deploys once, records the previous commit"
# ===========================================================================
setup_pr_case case2
C2_CLONE="$PR_CLONE"; C2_BASE="$PR_BASE"; C2_CHILD="$PR_CHILD"; C2_MERGE="$PR_MERGE"
S2="$TMP/state2"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
VERIFY_FAIL_SHA=""
run_update "$C2_CLONE" "$S2" --yes
HEAD_AFTER="$(git -C "$C2_CLONE" rev-parse main)"
PREV_RECORDED="$(cat "$S2/previous" 2>/dev/null || echo '<none>')"
if [ "$RUN_STATUS" -eq 0 ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 1 ] \
   && [ "$HEAD_AFTER" = "$C2_MERGE" ] && [ "$PREV_RECORDED" = "$C2_BASE" ]; then
  ok "updates, deploys exactly once, and records the previous commit"
else
  bad "updates, deploys exactly once, and records the previous commit" \
      "status=$RUN_STATUS deploys=$(ncalls "$DEPLOY_CALLS") head=$HEAD_AFTER want=$C2_MERGE prev=$PREV_RECORDED want_prev=$C2_BASE
$RUN_OUT"
fi
if grep -q "verify $C2_CHILD" "$VERIFY_CALLS" 2>/dev/null && ! grep -q "verify $C2_MERGE" "$VERIFY_CALLS" 2>/dev/null; then
  ok "signature verification runs on the child commit, not on the merge commit"
else
  bad "signature verification runs on the child commit, not on the merge commit" \
      "verify calls: $(cat "$VERIFY_CALLS" 2>/dev/null || echo '<none>')"
fi

# ===========================================================================
echo
echo "case 3 — a direct non-merge commit on main is refused, and HEAD is unchanged"
# ===========================================================================
R3="$TMP/case3-remote"; C3="$TMP/case3-clone"
new_repo "$R3"; commit_file "$R3" seed.txt one seed
BASE3="$(git -C "$R3" rev-parse main)"
clone_of "$R3" "$C3"
commit_file "$R3" direct.txt content "pushed straight to main"
S3="$TMP/state3"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
run_update "$C3" "$S3" --yes
HEAD_AFTER="$(git -C "$C3" rev-parse main)"
if [ "$RUN_STATUS" -eq 1 ] && [ "$HEAD_AFTER" = "$BASE3" ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ]; then
  ok "a direct non-merge commit on main is refused, and HEAD is unchanged"
else
  bad "a direct non-merge commit on main is refused, and HEAD is unchanged" \
      "status=$RUN_STATUS head=$HEAD_AFTER want=$BASE3 deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi

# ===========================================================================
echo
echo "case 4 — a rewritten remote (no fast-forward) is refused"
# ===========================================================================
R4="$TMP/case4-remote"; C4="$TMP/case4-clone"
new_repo "$R4"; commit_file "$R4" seed.txt one seed
clone_of "$R4" "$C4"
commit_file "$R4" a.txt one "advance"
git -C "$C4" pull -q --ff-only origin main
SYNCED4="$(git -C "$C4" rev-parse main)"
ROOT4="$(git -C "$R4" rev-list --max-parents=0 main | head -1)"
git -C "$R4" reset -q --hard "$ROOT4"
commit_file "$R4" b.txt two "history rewritten upstream"
S4="$TMP/state4"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
run_update "$C4" "$S4" --yes
HEAD_AFTER="$(git -C "$C4" rev-parse main)"
if [ "$RUN_STATUS" -eq 1 ] && [ "$HEAD_AFTER" = "$SYNCED4" ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ] \
   && printf '%s' "$RUN_OUT" | grep -qi "fast-forward"; then
  ok "a rewritten remote is refused"
else
  bad "a rewritten remote is refused" \
      "status=$RUN_STATUS head=$HEAD_AFTER want=$SYNCED4 deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi

# ===========================================================================
echo
echo "case 5 — a dirty tree, and separately local-only commits, are refused"
# ===========================================================================
# Uses setup_pr_case so the upstream change is a merge commit — an ordinary
# single-parent upstream commit would ALSO trip the first-parent gate, and a
# case that can be refused for two different reasons proves nothing about
# either one. Here only the dirty tree can be the reason.
setup_pr_case case5a
C5A="$PR_CLONE"; BASE5A="$PR_BASE"
echo "uncommitted change" >> "$C5A/seed.txt"
S5A="$TMP/state5a"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
run_update "$C5A" "$S5A" --yes
HEAD_AFTER="$(git -C "$C5A" rev-parse main)"
if [ "$RUN_STATUS" -eq 1 ] && [ "$HEAD_AFTER" = "$BASE5A" ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ] \
   && [ "$(ncalls "$VERIFY_CALLS")" -eq 0 ] && grep -q "uncommitted change" "$C5A/seed.txt" \
   && printf '%s' "$RUN_OUT" | grep -qi "dirty"; then
  ok "a dirty working tree is refused, and the dirt is left exactly as it was"
else
  bad "a dirty working tree is refused, and the dirt is left exactly as it was" \
      "status=$RUN_STATUS head=$HEAD_AFTER want=$BASE5A deploys=$(ncalls "$DEPLOY_CALLS") verifies=$(ncalls "$VERIFY_CALLS")
$RUN_OUT"
fi

R5B="$TMP/case5b-remote"; C5B="$TMP/case5b-clone"
new_repo "$R5B"; commit_file "$R5B" seed.txt one seed
clone_of "$R5B" "$C5B"
commit_file "$C5B" local.txt content "a local commit never pushed anywhere"
LOCAL_TIP5B="$(git -C "$C5B" rev-parse main)"
S5B="$TMP/state5b"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
run_update "$C5B" "$S5B" --yes
HEAD_AFTER="$(git -C "$C5B" rev-parse main)"
if [ "$RUN_STATUS" -eq 1 ] && [ "$HEAD_AFTER" = "$LOCAL_TIP5B" ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ] \
   && printf '%s' "$RUN_OUT" | grep -qi "local edits"; then
  ok "a local commit not on origin/main is refused"
else
  bad "a local commit not on origin/main is refused" \
      "status=$RUN_STATUS head=$HEAD_AFTER want=$LOCAL_TIP5B deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi

# ===========================================================================
echo
echo "case 6 — verify failing for one commit is refused, and nothing deploys"
# ===========================================================================
setup_pr_case case6
C6_CLONE="$PR_CLONE"; C6_BASE="$PR_BASE"; C6_CHILD="$PR_CHILD"
S6="$TMP/state6"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
VERIFY_FAIL_SHA="$C6_CHILD"
run_update "$C6_CLONE" "$S6" --yes
VERIFY_FAIL_SHA=""
HEAD_AFTER="$(git -C "$C6_CLONE" rev-parse main)"
if [ "$RUN_STATUS" -eq 1 ] && [ "$HEAD_AFTER" = "$C6_BASE" ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ] \
   && [ ! -s "$S6/previous" ]; then
  ok "verify failing for one commit refuses, deploys nothing, and records no previous"
else
  bad "verify failing for one commit refuses, deploys nothing, and records no previous" \
      "status=$RUN_STATUS head=$HEAD_AFTER want=$C6_BASE deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi

# ===========================================================================
echo
echo "case 6b — no environment variable skips verification"
# ===========================================================================
setup_pr_case case6b
C6B_CLONE="$PR_CLONE"; C6B_BASE="$PR_BASE"; C6B_CHILD="$PR_CHILD"
S6B="$TMP/state6b"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
VERIFY_FAIL_SHA="$C6B_CHILD"
INNSEGL_UPDATE_SKIP_VERIFY=1 run_update "$C6B_CLONE" "$S6B" --yes
VERIFY_FAIL_SHA=""
HEAD_AFTER="$(git -C "$C6B_CLONE" rev-parse main)"
if [ "$RUN_STATUS" -eq 1 ] && [ "$HEAD_AFTER" = "$C6B_BASE" ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ]; then
  ok "INNSEGL_UPDATE_SKIP_VERIFY=1 still verifies, refuses, and deploys nothing"
else
  bad "INNSEGL_UPDATE_SKIP_VERIFY=1 still verifies, refuses, and deploys nothing" \
      "status=$RUN_STATUS head=$HEAD_AFTER want=$C6B_BASE deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi

# ===========================================================================
echo
echo "case 7 — --check changes nothing"
# ===========================================================================
setup_pr_case case7
C7_CLONE="$PR_CLONE"; C7_BASE="$PR_BASE"; C7_MERGE="$PR_MERGE"; C7_CHILD="$PR_CHILD"
S7="$TMP/state7"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
run_update "$C7_CLONE" "$S7" --check
HEAD_AFTER="$(git -C "$C7_CLONE" rev-parse main)"
DIRTY_AFTER="$(git -C "$C7_CLONE" status --porcelain)"
if [ "$RUN_STATUS" -eq 0 ] && [ "$HEAD_AFTER" = "$C7_BASE" ] && [ -z "$DIRTY_AFTER" ] \
   && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ] && [ "$(ncalls "$VERIFY_CALLS")" -eq 0 ] \
   && [ ! -e "$S7/previous" ]; then
  ok "--check leaves the checkout, the deploy and the verifier untouched"
else
  bad "--check leaves the checkout, the deploy and the verifier untouched" \
      "status=$RUN_STATUS head=$HEAD_AFTER want=$C7_BASE deploys=$(ncalls "$DEPLOY_CALLS") verifies=$(ncalls "$VERIFY_CALLS")
$RUN_OUT"
fi
if printf '%s' "$RUN_OUT" | grep -qF "$(git -C "$C7_CLONE" rev-parse --short "$C7_CHILD")"; then
  ok "--check names the new commit"
else
  bad "--check names the new commit" "$RUN_OUT"
fi
if printf '%s' "$RUN_OUT" | grep -q "feature.txt"; then
  ok "--check names the file it touches"
else
  bad "--check names the file it touches" "$RUN_OUT"
fi
if [ -f "$S7/update.log" ] && grep -q "check" "$S7/update.log"; then
  ok "--check still logs the run"
else
  bad "--check still logs the run" "$(cat "$S7/update.log" 2>/dev/null || echo '<no log file>')"
fi

# ===========================================================================
echo
echo "case 8 — --rollback deploys the recorded previous commit"
# ===========================================================================
# Reuses case 2's clone and state dir: a completed update that fast-forwarded
# C2_CLONE to C2_MERGE and recorded C2_BASE as the previous commit.
: > "$DEPLOY_CALLS"
run_update "$C2_CLONE" "$S2" --rollback --yes
BRANCH_AFTER="$(git -C "$C2_CLONE" symbolic-ref --short -q HEAD || echo '<detached>')"
HEAD_AFTER="$(git -C "$C2_CLONE" rev-parse HEAD)"
WANT_BRANCH="rollback-$(git -C "$C2_CLONE" rev-parse --short "$C2_BASE")"
if [ "$RUN_STATUS" -eq 0 ] && [ "$BRANCH_AFTER" = "$WANT_BRANCH" ] && [ "$HEAD_AFTER" = "$C2_BASE" ] \
   && [ "$(ncalls "$DEPLOY_CALLS")" -eq 1 ]; then
  ok "--rollback checks out and redeploys the recorded previous commit"
else
  bad "--rollback checks out and redeploys the recorded previous commit" \
      "status=$RUN_STATUS branch=$BRANCH_AFTER want=$WANT_BRANCH head=$HEAD_AFTER want_head=$C2_BASE deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi

# ===========================================================================
echo
echo "case 9 (bonus) — no --yes, and no terminal on stdin, is refused with no change"
# ===========================================================================
setup_pr_case case9
C9_CLONE="$PR_CLONE"; C9_BASE="$PR_BASE"
S9="$TMP/state9"
: > "$DEPLOY_CALLS"; : > "$VERIFY_CALLS"
RUN_OUT="$(env \
  INNSEGL_UPDATE_REPO="$C9_CLONE" \
  INNSEGL_UPDATE_STATE_DIR="$S9" \
  INNSEGL_UPDATE_VERIFY_CMD="$VERIFY_STUB" \
  INNSEGL_UPDATE_DEPLOY_CMD="$DEPLOY_STUB" \
  INNSEGL_TEST_DEPLOY_CALLS="$DEPLOY_CALLS" \
  INNSEGL_TEST_VERIFY_CALLS="$VERIFY_CALLS" \
  "$UPDATE" </dev/null 2>&1)"
RUN_STATUS=$?
HEAD_AFTER="$(git -C "$C9_CLONE" rev-parse main)"
if [ "$RUN_STATUS" -eq 1 ] && [ "$HEAD_AFTER" = "$C9_BASE" ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ]; then
  ok "no --yes and no terminal on stdin is refused, with no change"
else
  bad "no --yes and no terminal on stdin is refused, with no change" \
      "status=$RUN_STATUS head=$HEAD_AFTER want=$C9_BASE deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi

# ===========================================================================
echo
echo "usage — bad arguments exit 2 and touch nothing"
# ===========================================================================
SU="$TMP/state-usage"
: > "$DEPLOY_CALLS"
RUN_OUT="$(env INNSEGL_UPDATE_REPO="$C1" INNSEGL_UPDATE_STATE_DIR="$SU" \
  INNSEGL_UPDATE_VERIFY_CMD="$VERIFY_STUB" INNSEGL_UPDATE_DEPLOY_CMD="$DEPLOY_STUB" \
  "$UPDATE" --not-a-flag 2>&1)"
RUN_STATUS=$?
if [ "$RUN_STATUS" -eq 2 ]; then
  ok "an unrecognised flag exits 2"
else
  bad "an unrecognised flag exits 2" "status=$RUN_STATUS
$RUN_OUT"
fi

RUN_OUT="$(env INNSEGL_UPDATE_REPO="$C1" INNSEGL_UPDATE_STATE_DIR="$SU" \
  INNSEGL_UPDATE_VERIFY_CMD="$VERIFY_STUB" INNSEGL_UPDATE_DEPLOY_CMD="$DEPLOY_STUB" \
  "$UPDATE" --check --rollback 2>&1)"
RUN_STATUS=$?
if [ "$RUN_STATUS" -eq 2 ]; then
  ok "--check and --rollback together exit 2"
else
  bad "--check and --rollback together exit 2" "status=$RUN_STATUS
$RUN_OUT"
fi

# ===========================================================================
echo
echo "cases 10 to 13 — a host with an approvers file deploys only an approved commit"
# ===========================================================================
ssh-keygen -q -t ed25519 -N '' -C approver -f "$TMP/approver-key"
printf 'approver %s\n' "$(cut -d' ' -f1,2 < "$TMP/approver-key.pub")" > "$HOST_HOME/.innsegl/approvers"
approve() {  # approve <remote-dir> <commit>
  git -C "$1" -c gpg.format=ssh -c "user.signingkey=$TMP/approver-key" tag -s -m "approved for deployment: $2" "deploy/$2" "$2"
}

setup_pr_case case10
approve "$PR_REMOTE" "$PR_MERGE"
: > "$DEPLOY_CALLS"
run_update "$PR_CLONE" "$TMP/state10" --yes
if [ "$RUN_STATUS" -eq 0 ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 1 ] && [ "$(git -C "$PR_CLONE" rev-parse main)" = "$PR_MERGE" ]; then
  ok "10. an approved merge is deployed"
else
  bad "10. an approved merge is deployed" "status=$RUN_STATUS
$RUN_OUT"
fi

setup_pr_case case11
: > "$DEPLOY_CALLS"
run_update "$PR_CLONE" "$TMP/state11" --yes
if [ "$RUN_STATUS" -eq 1 ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ] && [ "$(git -C "$PR_CLONE" rev-parse main)" = "$PR_BASE" ] \
   && printf '%s' "$RUN_OUT" | grep -q 'approved'; then
  ok "11. with nothing approved the update is refused, and nothing changes"
else
  bad "11. with nothing approved the update is refused, and nothing changes" "status=$RUN_STATUS
$RUN_OUT"
fi

setup_pr_case case12
OLDER="$PR_MERGE"
git -C "$PR_REMOTE" checkout -q -b feature2
commit_file "$PR_REMOTE" feature2.txt content "add another feature"
git -C "$PR_REMOTE" checkout -q main
git -C "$PR_REMOTE" merge -q --no-ff --no-edit -m "Merge feature2 into main" feature2
approve "$PR_REMOTE" "$OLDER"
: > "$DEPLOY_CALLS"
run_update "$PR_CLONE" "$TMP/state12" --yes
if [ "$RUN_STATUS" -eq 0 ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 1 ] && [ "$(git -C "$PR_CLONE" rev-parse main)" = "$OLDER" ] \
   && [ ! -e "$PR_CLONE/feature2.txt" ]; then
  ok "12. the newest approved commit is deployed, not the unapproved head"
else
  bad "12. the newest approved commit is deployed, not the unapproved head" "status=$RUN_STATUS head=$(git -C "$PR_CLONE" rev-parse main) want=$OLDER
$RUN_OUT"
fi
# An approval never expires, so an older commit stays approved. A host that
# is past it must not be taken back to it by a remote whose main has been
# moved back: the direction is checked before any approval is read.
setup_pr_case case16
approve "$PR_REMOTE" "$PR_BASE"
approve "$PR_REMOTE" "$PR_MERGE"
run_update "$PR_CLONE" "$TMP/state16" --yes
git -C "$PR_REMOTE" reset -q --hard "$PR_BASE"
: > "$DEPLOY_CALLS"
run_update "$PR_CLONE" "$TMP/state16" --yes
if [ "$RUN_STATUS" -eq 1 ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ] && [ "$(git -C "$PR_CLONE" rev-parse main)" = "$PR_MERGE" ] \
   && [ "$(git -C "$PR_CLONE" rev-parse HEAD)" = "$PR_MERGE" ]; then
  ok "16. a remote moved back to an older approved commit is refused, and nothing is deployed"
else
  bad "16. a remote moved back to an older approved commit is refused, and nothing is deployed" "status=$RUN_STATUS head=$(git -C "$PR_CLONE" rev-parse main) want=$PR_MERGE deploys=$(ncalls "$DEPLOY_CALLS")
$RUN_OUT"
fi
rm -f "$HOST_HOME/.innsegl/approvers"

# ===========================================================================
echo
echo "cases 17 to 22 — a dependency update signed by the hosting platform (ADR-0101)"
# ===========================================================================
BOT_AUTHOR_NAME='dependabot[bot]'
BOT_AUTHOR_EMAIL='49699333+dependabot[bot]@users.noreply.github.com'
PLATFORM_NAME='GitHub'
PLATFORM_EMAIL='noreply@github.com'

new_signer() {  # new_signer <name> — a throwaway signing key; prints its public key file
  local home="$TMP/gpg-$1"
  mkdir -m 700 "$home"
  GNUPGHOME="$home" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
    --quick-generate-key "selftest $1 <$1@innsegl.invalid>" rsa2048 sign never >/dev/null 2>&1
  GNUPGHOME="$home" gpg --batch --quiet --armor --export > "$home/public.asc"
  printf '%s\n' "$home/public.asc"
}
PINNED_KEY="$(new_signer pinned)"
OTHER_KEY="$(new_signer other)"

# setup_bot_case <name> <author-name> <author-email> <signer-name|none> — as
# setup_pr_case, but the feature commit is written by <author>, committed by
# the hosting platform and, unless "none", signed with that signer's key. The
# signature is put into the commit object by hand, so no git signing setting
# of this machine takes part.
setup_bot_case() {
  local name="$1" an="$2" ae="$3" signer="$4" raw sig obj
  PR_REMOTE="$TMP/$name-remote"
  PR_CLONE="$TMP/$name-clone"
  new_repo "$PR_REMOTE"
  commit_file "$PR_REMOTE" seed.txt one seed
  PR_BASE="$(git -C "$PR_REMOTE" rev-parse main)"
  clone_of "$PR_REMOTE" "$PR_CLONE"

  git -C "$PR_REMOTE" checkout -q -b feature
  GIT_AUTHOR_NAME="$an" GIT_AUTHOR_EMAIL="$ae" \
    GIT_COMMITTER_NAME="$PLATFORM_NAME" GIT_COMMITTER_EMAIL="$PLATFORM_EMAIL" \
    commit_file "$PR_REMOTE" go.mod bumped "chore(deps): bump a module"
  if [ "$signer" != none ]; then
    raw="$TMP/$name-raw"; sig="$TMP/$name-sig"; obj="$TMP/$name-obj"
    git -C "$PR_REMOTE" cat-file commit HEAD > "$raw"
    GNUPGHOME="$TMP/gpg-$signer" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
      --armor --detach-sign --output "$sig" "$raw"
    awk -v sig="$sig" '
      !done && /^$/ {
        first = 1
        while ((getline line < sig) > 0) { print (first ? "gpgsig " : " ") line; first = 0 }
        done = 1
      }
      { print }' "$raw" > "$obj"
    git -C "$PR_REMOTE" reset -q --hard "$(git -C "$PR_REMOTE" hash-object -t commit -w "$obj")"
  fi
  PR_CHILD="$(git -C "$PR_REMOTE" rev-parse feature)"
  git -C "$PR_REMOTE" checkout -q main
  git -C "$PR_REMOTE" merge -q --no-ff --no-edit -m "Merge feature into main" feature
  PR_MERGE="$(git -C "$PR_REMOTE" rev-parse main)"
}

refused_unchanged() {  # the last run was refused, deployed nothing and moved nothing
  [ "$RUN_STATUS" -eq 1 ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 0 ] &&
    [ "$(git -C "$PR_CLONE" rev-parse main)" = "$PR_BASE" ]
}

BOT_SIGNER="$PINNED_KEY"

setup_bot_case case17 "$BOT_AUTHOR_NAME" "$BOT_AUTHOR_EMAIL" pinned
VERIFY_UNATTRIBUTED_SHAS="$PR_CHILD"
: > "$DEPLOY_CALLS"
run_update "$PR_CLONE" "$TMP/state17" --yes
if [ "$RUN_STATUS" -eq 0 ] && [ "$(ncalls "$DEPLOY_CALLS")" -eq 1 ] && [ "$(git -C "$PR_CLONE" rev-parse main)" = "$PR_MERGE" ] &&
   printf '%s' "$RUN_OUT" | grep -q "dependency update"; then
  ok "17. a dependency update signed with the pinned key is deployed, and the update says so"
else
  bad "17. a dependency update signed with the pinned key is deployed, and the update says so" "status=$RUN_STATUS
$RUN_OUT"
fi

setup_bot_case case18 "$BOT_AUTHOR_NAME" "$BOT_AUTHOR_EMAIL" other
VERIFY_UNATTRIBUTED_SHAS="$PR_CHILD"
: > "$DEPLOY_CALLS"
run_update "$PR_CLONE" "$TMP/state18" --yes
if refused_unchanged && printf '%s' "$RUN_OUT" | grep -q "pinned"; then
  ok "18. a dependency update signed with a key that is not pinned is refused"
else
  bad "18. a dependency update signed with a key that is not pinned is refused" "status=$RUN_STATUS
$RUN_OUT"
fi

setup_bot_case case19 "Someone Else" "someone@innsegl.invalid" pinned
VERIFY_UNATTRIBUTED_SHAS="$PR_CHILD"
: > "$DEPLOY_CALLS"
run_update "$PR_CLONE" "$TMP/state19" --yes
if refused_unchanged && printf '%s' "$RUN_OUT" | grep -q "dependency bot"; then
  ok "19. a commit the pinned key signed for another author is refused"
else
  bad "19. a commit the pinned key signed for another author is refused" "status=$RUN_STATUS
$RUN_OUT"
fi

setup_bot_case case20 "$BOT_AUTHOR_NAME" "$BOT_AUTHOR_EMAIL" none
VERIFY_UNATTRIBUTED_SHAS="$PR_CHILD"
: > "$DEPLOY_CALLS"
run_update "$PR_CLONE" "$TMP/state20" --yes
if refused_unchanged && printf '%s' "$RUN_OUT" | grep -q "pinned"; then
  ok "20. an unsigned commit under the bot's name is refused"
else
  bad "20. an unsigned commit under the bot's name is refused" "status=$RUN_STATUS
$RUN_OUT"
fi

setup_bot_case case21 "$BOT_AUTHOR_NAME" "$BOT_AUTHOR_EMAIL" pinned
VERIFY_UNATTRIBUTED_SHAS=""
VERIFY_FAIL_SHA="$PR_CHILD"
: > "$DEPLOY_CALLS"
run_update "$PR_CLONE" "$TMP/state21" --yes
if refused_unchanged; then
  ok "21. a failed verdict is refused, whoever signed the commit"
else
  bad "21. a failed verdict is refused, whoever signed the commit" "status=$RUN_STATUS
$RUN_OUT"
fi
VERIFY_FAIL_SHA=""
BOT_SIGNER=""

# MEASURED: this is a dependency update as it reached main, byte for byte. Its
# message ends without a newline, which is why the signed text is taken from
# git and never rebuilt with a line tool.
REAL="$TMP/real-commit"
new_repo "$REAL"
REAL_SHA="$(git -C "$REAL" hash-object -t commit -w "$ROOT/scripts/testdata/dependency-bot-commit.raw")"
if REAL_OUT="$("$ROOT/scripts/dependency-bot-commit.sh" "$REAL" "$REAL_SHA" 2>&1)"; then
  ok "22. the pinned key checks a real dependency update"
else
  bad "22. the pinned key checks a real dependency update" "$REAL_OUT"
fi

if grep -q '^DEPLOY_CMD="${INNSEGL_UPDATE_DEPLOY_CMD:-make update}"$' "$UPDATE"; then
  ok "13. the deploy command is make update by default"
else
  bad "13. the deploy command is make update by default"
fi

# A host that takes published images holds no Go toolchain. Measured
# 2026-12-20: with `go run` as the verifier, a host whose Go was older than
# go.mod asks for refused every update.
if grep -q '^VERIFY_CMD="${INNSEGL_UPDATE_VERIFY_CMD:-$(resolve_self)/scripts/verify-commit-here.sh}"$' "$UPDATE" &&
  ! grep -v '^#' "$UPDATE" | grep -q 'go run'; then
  ok "14. the verifier is the running core's image by default, and go is not needed"
else
  bad "14. the verifier is the running core's image by default, and go is not needed"
fi

# The list of commits is printed to a terminal when an operator, or `make
# deploy` over ssh, runs this. A pager there waits for a key nobody sends.
if ! grep -E '^ *git -C "\$REPO" (log|show) ' "$UPDATE" | grep -q .; then
  ok "15. the list of commits is printed without git's pager"
else
  bad "15. the list of commits is printed without git's pager"
fi

# ---------------------------------------------------------------------------
echo
printf 'innsegl-update-selftest: %s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
