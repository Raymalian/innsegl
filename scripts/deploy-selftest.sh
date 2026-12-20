#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/deploy.sh, watched failing before it existed (ADR-0090).
#
# WHY THIS EXISTS. A deployment is one command on the approver's machine:
# approve, then update the host. The host is updated only after the approval
# was made, and a host that is not named is refused before anything is
# signed.
#
# WHAT IS STUBBED. `ssh` is a fake on PATH and the approval script is
# replaced by a fake; both record what they were asked. No key, no network.
#
# CASES
#   1. a host named, the approval made -> the host is asked to run
#      `innsegl-update --yes` in a login shell, after the approval and
#      never before
#   2. no host named                    -> refused, nothing approved
#   3. the approval fails               -> the host is not contacted
#   4. the host's update fails          -> exit non-zero, and says the
#      approval stands
#   5. a commit named                   -> that commit is the one approved
#   6. a host name that could be read as an option -> refused
#
# USAGE
#   scripts/deploy-selftest.sh

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
DEPLOY="$ROOT/scripts/deploy.sh"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2" >&2; return 0; }

if [ ! -x "$DEPLOY" ]; then
  echo "deploy-selftest: $DEPLOY is missing or not executable" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/repo"
git init -q "$TMP/repo"
export CALLS="$TMP/calls"
cat > "$TMP/bin/ssh" <<'SH'
#!/usr/bin/env bash
echo "ssh $*" >> "$CALLS"
exit "${SSH_RC:-0}"
SH
cat > "$TMP/bin/fake-approval" <<'SH'
#!/usr/bin/env bash
echo "approval $*" >> "$CALLS"
exit "${APPROVAL_RC:-0}"
SH
chmod +x "$TMP/bin/"*
export PATH="$TMP/bin:$PATH"
export INNSEGL_DEPLOY_APPROVAL_SCRIPT="$TMP/bin/fake-approval"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

run() { : > "$CALLS"; out="$(cd "$TMP/repo" && "$DEPLOY" "$@" 2>&1)"; rc=$?; }

INNSEGL_DEPLOY_HOST=host.example.test run
if [ "$rc" = 0 ] && [ "$(sed -n 1p "$CALLS")" = "approval approve" ] &&
  [ "$(sed -n 2p "$CALLS")" = "ssh -t host.example.test bash -lc 'innsegl-update --yes'" ] && [ "$(wc -l < "$CALLS" | tr -d ' ')" = 2 ]; then
  ok "1. the approval is made, then the host is asked to update"
else
  bad "1. the approval is made, then the host is asked to update" "rc=$rc $out $(cat "$CALLS")"
fi

run
if [ "$rc" = 1 ] && [ ! -s "$CALLS" ] && printf '%s' "$out" | grep -q 'INNSEGL_DEPLOY_HOST'; then
  ok "2. no host named is refused before anything is approved"
else
  bad "2. no host named is refused before anything is approved" "rc=$rc $out $(cat "$CALLS")"
fi

INNSEGL_DEPLOY_HOST=host.example.test APPROVAL_RC=1 run
if [ "$rc" != 0 ] && ! grep -q '^ssh ' "$CALLS"; then
  ok "3. a failed approval does not contact the host"
else
  bad "3. a failed approval does not contact the host" "rc=$rc $out $(cat "$CALLS")"
fi

INNSEGL_DEPLOY_HOST=host.example.test SSH_RC=1 run
if [ "$rc" != 0 ] && printf '%s' "$out" | grep -q 'approval stands'; then
  ok "4. a failed update on the host fails, and says the approval stands"
else
  bad "4. a failed update on the host fails, and says the approval stands" "rc=$rc $out"
fi

INNSEGL_DEPLOY_HOST=host.example.test run abc123
if [ "$rc" = 0 ] && [ "$(sed -n 1p "$CALLS")" = "approval approve abc123" ]; then
  ok "5. a commit named is the one approved"
else
  bad "5. a commit named is the one approved" "rc=$rc $(cat "$CALLS")"
fi

INNSEGL_DEPLOY_HOST='-oProxyCommand=x' run
if [ "$rc" = 1 ] && [ ! -s "$CALLS" ]; then
  ok "6. a host that reads as an option is refused"
else
  bad "6. a host that reads as an option is refused" "rc=$rc $out $(cat "$CALLS")"
fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
