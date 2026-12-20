#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/verify-commit-here.sh, watched failing before it existed.
#
# WHY THIS EXISTS. A host that takes published images has no reason to hold a
# Go toolchain, and the host update command verified commits with `go run`.
# Measured 2026-12-20: on a host whose Go was older than go.mod asks for, the
# verifier never started and every update was refused. The commit is now
# verified with the image the running core was started from.
#
# WHAT IS STUBBED. `docker` is a fake on PATH that answers `inspect` from the
# environment and records `run`. No daemon, no network, no go.
#
# CASES
#   1. the core is running -> its image runs `verify <commit> -repo /repo`,
#      with the checkout mounted read-only, on the core's network, with the
#      core's volumes read-only, as the user who owns the checkout
#   2. the core's verifier settings are handed on, and nothing else of its
#      environment is
#   3. the verifier's output and exit status are passed through
#   4. the core is not running -> refused, nothing is run
#   5. no commit named          -> usage, nothing is run
#   6. go is never called
#
# USAGE
#   scripts/verify-commit-here-selftest.sh

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
VERIFY="$ROOT/scripts/verify-commit-here.sh"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2" >&2; return 0; }

if [ ! -x "$VERIFY" ]; then
  echo "verify-commit-here-selftest: $VERIFY is missing or not executable" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/repo"
export CALLS="$TMP/calls"
cat > "$TMP/bin/docker" <<'SH'
#!/usr/bin/env bash
if [ "$1" = inspect ]; then
  [ -n "${CORE_UP:-}" ] || { echo "Error: No such object" >&2; exit 1; }
  case "$*" in
    *State.Running*) echo true ;;
    *'.Image'*) echo "sha256:feedface" ;;
    *Config.Env*)
      printf '%s\n' 'PATH=/usr/bin' 'INNSEGL_FULCIO_URL=http://fulcio:5555' \
        'INNSEGL_REKOR_URL=http://rekor:3000' 'INNSEGL_TRUST_HISTORY=/run/innsegl/trust/trust-history.json' \
        'INNSEGL_LEDGER_DSN=postgres://secret' 'INNSEGL_OIDC_ISSUER=http://spire-oidc:8080' ;;
  esac
  exit 0
fi
printf '%s\n' "docker $*" >> "$CALLS"
echo "  VERDICT: ${VERDICT:-VERIFIED}"
exit "${RUN_RC:-0}"
SH
cat > "$TMP/bin/go" <<'SH'
#!/bin/sh
echo "go $*" >> "$CALLS"
exit 1
SH
chmod +x "$TMP/bin/"*
export PATH="$TMP/bin:$PATH"

run() { : > "$CALLS"; out="$(INNSEGL_VERIFY_REPO="$TMP/repo" "$VERIFY" "$@" 2>&1)"; rc=$?; line="$(cat "$CALLS")"; }

CORE_UP=1 run abc123
want=(
  "docker run --rm "
  " --network container:innsegl-core "
  " --volumes-from innsegl-core:ro "
  " --volume $TMP/repo:/repo:ro "
  " --user $(id -u):$(id -g) "
  " sha256:feedface verify abc123 -repo /repo"
)
missing=""
for w in "${want[@]}"; do
  case "$line" in *"$w"*) ;; *) missing="$missing [$w]" ;; esac
done
if [ "$rc" = 0 ] && [ -z "$missing" ]; then
  ok "1. the running core's image verifies the commit in the checkout, read-only"
else
  bad "1. the running core's image verifies the commit in the checkout, read-only" "rc=$rc missing:$missing in: $line"
fi

if printf '%s' "$line" | grep -q -- '--env INNSEGL_FULCIO_URL=http://fulcio:5555 ' &&
  printf '%s' "$line" | grep -q -- '--env INNSEGL_REKOR_URL=http://rekor:3000 ' &&
  printf '%s' "$line" | grep -q -- '--env INNSEGL_TRUST_HISTORY=/run/innsegl/trust/trust-history.json ' &&
  printf '%s' "$line" | grep -q -- '--env INNSEGL_OIDC_ISSUER=http://spire-oidc:8080 ' &&
  ! printf '%s' "$line" | grep -q 'LEDGER_DSN'; then
  ok "2. the core's verifier settings are handed on, and nothing else"
else
  bad "2. the core's verifier settings are handed on, and nothing else" "$line"
fi

CORE_UP=1 VERDICT=FAILED RUN_RC=3 run abc123
if [ "$rc" = 3 ] && printf '%s' "$out" | grep -q 'VERDICT: FAILED'; then
  ok "3. the verifier's output and exit status are passed through"
else
  bad "3. the verifier's output and exit status are passed through" "rc=$rc $out"
fi

run abc123
if [ "$rc" = 4 ] && [ -z "$line" ] && printf '%s' "$out" | grep -q 'innsegl-core is not running'; then
  ok "4. with no running core it refuses and runs nothing"
else
  bad "4. with no running core it refuses and runs nothing" "rc=$rc $out $line"
fi

CORE_UP=1 run
if [ "$rc" = 2 ] && [ -z "$line" ]; then
  ok "5. no commit named is a usage error"
else
  bad "5. no commit named is a usage error" "rc=$rc $line"
fi

CORE_UP=1 run abc123
if ! grep -q '^go ' "$CALLS"; then
  ok "6. go is never called"
else
  bad "6. go is never called" "$line"
fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
