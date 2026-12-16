#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run make update with recorder commands. Only the fixture deployment marker can change.
set -euo pipefail

root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
top="$(mktemp -d "${TMPDIR:-/tmp}/update-selftest.XXXXXX")"
trap 'rm -rf "${top}"' EXIT
export CALLS="${top}/calls"
export PATH="${top}/bin:${PATH}"
marker="${top}/state/deployed"
mkdir -p "${top}/bin" "${top}/scripts" "${top}/deploy/compose" "$(dirname "${marker}")"
cp "${root}/Makefile" "${top}/"

cat > "${top}/scripts/stack-mode.sh" <<'SH'
#!/usr/bin/env bash
case "$1" in
  mode) echo live ;;
  check) echo 'check stack' >> "$CALLS" ;;
esac
SH
cat > "${top}/deploy/compose/trust-volumes.sh" <<'SH'
#!/usr/bin/env bash
exit 0
SH
cat > "${top}/bin/docker" <<'SH'
#!/usr/bin/env bash
case "$1" in
  ps)
    echo 'list containers' >> "$CALLS"
    if [ "${DOCKER_DOWN:-0}" = 1 ]; then
      echo 'failed to connect to the Docker API at unix:///tmp/missing.sock: dial unix /tmp/missing.sock: connect: no such file or directory' >&2
      exit 1
    fi
    echo 'innsegl-spire-server'
    [ "${REKOR_DOWN:-0}" = 1 ] || echo 'innsegl-sigstore-rekor' ;;
  inspect)
    echo 'inspect core' >> "$CALLS"
    if [ "${CORE_DOWN:-0}" = 1 ]; then echo 'exited restarting=false'; else echo 'running restarting=false'; fi ;;
  *) printf 'Unexpected Docker invocation: %s\n' "$*" >&2; exit 1 ;;
esac
SH
cat > "${top}/scripts/update-signing.sh" <<'SH'
#!/usr/bin/env bash
case "$1" in
  before) echo 'signing before' >> "$CALLS"; exit "${BEFORE_RC:-0}" ;;
  after) echo "signing after ${INNSEGL_SIGNING_BEFORE}" >> "$CALLS"; exit "${AFTER_RC:-0}" ;;
esac
SH
cat > "${top}/bin/submake" <<'SH'
#!/usr/bin/env bash
echo "$2" >> "$CALLS"
if [ "${FAIL_TARGET:-}" = "$2" ]; then exit 1; fi
SH
chmod +x "${top}/bin/"* "${top}/scripts/"* "${top}/deploy/compose/trust-volumes.sh"

failures=0
check_update() {
  local label="$1" original="$2" final="$3" status="$4" expected="$5" message="$6" rc=0
  shift 6
  printf '%s\n' "${original}" > "${marker}"
  : > "${CALLS}"
  make -C "${top}" "MAKE=${top}/bin/submake" "DEPLOYED_FILE=${marker}" DEPLOY_STATE=current "$@" update \
    > "${top}/output" 2>&1 || rc=$?
  if [ "${rc}" -ne "${status}" ] || [ "$(cat "${marker}")" != "${final}" ] ||
    [ "$(cat "${CALLS}")" != "${expected}" ] || ! grep -Fq "${message}" "${top}/output" ||
    { [ "${rc}" -ne 0 ] && grep -q '^updated:' "${top}/output"; }; then
    printf 'FAIL %s (exit %s, expected %s, deployed %s)\n' "${label}" "${rc}" "${status}" "$(cat "${marker}")" >&2
    cat "${top}/output" "${CALLS}" >&2
    failures=$((failures + 1))
  else
    printf '  ok make update can %s\n' "${label}"
  fi
}

list=$'check stack\nlist containers'
inspect="${list}"$'\ninspect core'
sequence="${inspect}"$'\nsigning before\nspire-services-up\nrekor-log-up\nfulcio-file-ca-up\ninnsegl-here-services'
DOCKER_DOWN=1 check_update 'show a compact missing-socket error' prior prior 2 "${list}" 'Cause    Docker socket is missing.'
if grep -Ei 'make start|failed to connect to the Docker API' "${top}/output" ||
  ! grep -q 'Details  make update VERBOSE=1' "${top}/output"; then
  echo 'FAIL compact Docker error exposed raw output, lost the details command, or suggested starting the stack' >&2
  failures=$((failures + 1))
fi
DOCKER_DOWN=1 check_update 'show the original Docker diagnostic on request' prior prior 2 "${list}" \
  'dial unix /tmp/missing.sock: connect: no such file or directory' VERBOSE=1
REKOR_DOWN=1 check_update 'name the missing prerequisite' prior prior 2 "${list}" 'Missing  innsegl-sigstore-rekor'
if ! grep -q 'Run make start' "${top}/output"; then
  echo 'FAIL missing service did not get a recovery hint' >&2
  failures=$((failures + 1))
fi
AFTER_RC=1 check_update 'keep the marker after signing fails' prior prior 2 "${sequence}"$'\nsigning after 0' 'checkout is current'
FAIL_TARGET=rekor-log-up check_update 'stop after a service update fails' prior prior 2 \
  "${inspect}"$'\nsigning before\nspire-services-up\nrekor-log-up' 'checkout is current'
BEFORE_RC=1 check_update 'record success only after the final signing check' prior current 0 \
  "${sequence}"$'\nsigning after 1' 'updated:'
CORE_DOWN=1 check_update 'recover a stopped core' current current 0 "${sequence}"$'\nsigning after 0' 'starting again'
check_update 'skip an up-to-date stack' current current 0 "${inspect}" 'already up to date'
if grep -q '^updated:' "${top}/output"; then
  echo 'FAIL make update reported a deployment after skipping it' >&2
  failures=$((failures + 1))
fi
check_update 'preview without touching the deployment marker or Docker' prior prior 0 '' 'spire-services-up' -n
check_update 'preview with long flags and a settings override' prior prior 0 '' 'spire-services-up' \
  -n --no-print-directory "COMPOSE_ENV_FILE=${top}/settings.env"
[ "${failures}" -eq 0 ]
