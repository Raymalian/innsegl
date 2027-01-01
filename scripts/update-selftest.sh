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
# The step record is the real script (ADR-0088); the image script is a stub.
cp "${root}/scripts/update-step.sh" "${top}/scripts/"
# ADR-0089: the update asks whether this commit is approved before anything.
cat > "${top}/scripts/deploy-approval.sh" <<'SH'
#!/usr/bin/env bash
echo "approval $*" >> "$CALLS"
exit "${APPROVAL_RC:-0}"
SH
cat > "${top}/scripts/image-bundle.sh" <<'SH'
#!/usr/bin/env bash
exit 0
SH
steps="${top}/.innsegl/update-steps"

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
    # The update also asks about each container a step recorded as running;
    # only the question about the core is part of a case's expected calls.
    # #868: the report of the deployed commit asks for the core's image, to
    # run its one-off write from. That question is part of no case's calls.
    case "$3" in *.Image*) echo 'sha256:core'; exit 0 ;; esac
    case "$4" in *-core) echo 'inspect core' >> "$CALLS" ;; esac
    if [ "${CORE_DOWN:-0}" = 1 ]; then echo 'exited restarting=false'; else echo 'running restarting=false'; fi ;;
  run)
    # #868: the one-off write of the deployed commit to the core's volume.
    # Its last argument is what it writes.
    echo "report deployed ${*: -1}" >> "$CALLS"
    exit "${REPORT_RC:-0}" ;;
  image) [ "$2" = prune ] || { printf 'Unexpected Docker invocation: %s\n' "$*" >&2; exit 1; } ;;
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
# The sub-make: it records the targets it was asked for, without the flags
# and settings, and answers a step's state target with STATE.
cat > "${top}/bin/submake" <<'SH'
targets=""
for a in "$@"; do
  case "$a" in
    -*|*=*) ;;
    *) targets="${targets}${targets:+ }$a" ;;
  esac
done
echo "$targets" >> "$CALLS"
case "$targets" in
  *-state)
    # The step's long-running containers: the same ones each time, unless
    # REPLACES names this state target, and then other ones on every call.
    if [ -n "${INNSEGL_STATE_RUNNING:-}" ]; then
      mkdir -p "$(dirname "$INNSEGL_STATE_RUNNING")"
      if [ "${REPLACES:-}" = "$targets" ]; then
        echo "svc $(wc -l < "$CALLS")" > "$INNSEGL_STATE_RUNNING"
      else
        echo "svc 1" > "$INNSEGL_STATE_RUNNING"
      fi
    fi
    echo "${STATE:-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef settled}" ;;
esac
if [ "${FAIL_TARGET:-}" = "$targets" ]; then exit 1; fi
SH
chmod +x "${top}/bin/"* "${top}/scripts/"* "${top}/deploy/compose/trust-volumes.sh"

failures=0
check_update() {
  local label="$1" original="$2" final="$3" status="$4" expected="$5" message="$6" rc=0
  shift 6
  # #868: an update that ends well, or finds nothing to do, last reports the
  # deployed commit to the core. One that fails reports nothing; a preview
  # (no expected calls) runs nothing.
  if [ "${status}" -eq 0 ] && [ -n "${expected}" ]; then
    expected="${expected}"$'\nreport deployed current'
  fi
  printf '%s\n' "${original}" > "${marker}"
  : > "${CALLS}"
  [ "${KEEP_STEPS:-0}" = 1 ] || rm -rf "${steps}"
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

list=$'approval check HEAD\ncheck stack\nlist containers'
inspect="${list}"$'\ninspect core'
# With nothing recorded: the shared work once, then each step asked for its
# state only while no step has run, run, and its state taken to record it.
shared="${inspect}"$'\nsigning before\ninnsegl-trust-volumes innsegl-images'
# Every step with no record: each is asked for its state, runs, and is asked
# again to record it. A step that replaced nothing does not decide for the
# next one (ADR-0092), so each is asked first.
sequence="${shared}"$'\nspire-services-state\nspire-services-up\nspire-services-state\nrekor-log-state\nrekor-log-up\nrekor-log-state\nfulcio-ca-state\nfulcio-file-ca-up\nfulcio-ca-state\ninnsegl-here-state\ninnsegl-here-services\ninnsegl-here-state'
APPROVAL_RC=1 check_update 'stop before anything when the commit is not approved' prior prior 2 \
  'approval check HEAD' 'Error'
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
  "${shared}"$'\nspire-services-state\nspire-services-up\nspire-services-state\nrekor-log-state\nrekor-log-up' 'checkout is current'
if [ -e "${steps}/log" ] || [ ! -e "${steps}/spire" ]; then
  echo 'FAIL a step that failed left a record, or the one before it left none' >&2
  failures=$((failures + 1))
fi
FAIL_TARGET='innsegl-trust-volumes innsegl-images' check_update 'stop when the images cannot be had' prior prior 2 \
  "${shared}" 'checkout is current'
BEFORE_RC=1 check_update 'record success only after the final signing check' prior current 0 \
  "${sequence}"$'\nsigning after 1' 'updated:'
CORE_DOWN=1 check_update 'recover a stopped core' current current 0 "${sequence}"$'\nsigning after 0' 'starting again'
# ADR-0088. Every step recorded and settled: each is asked for its state and
# none runs. Then one whose state moved: it runs, and so does each after it.
skipped="${shared}"$'\nspire-services-state\nrekor-log-state\nfulcio-ca-state\ninnsegl-here-state\nsigning after 0'
check_update 'record every step on a first run' prior current 0 "${sequence}"$'\nsigning after 0' 'updated:'
KEEP_STEPS=1 check_update 'skip every step whose state is the recorded one' prior current 0 "${skipped}" \
  'nothing a step reads has changed'
printf 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\n' > "${steps}/ca"
# ADR-0092. A step that ran and replaced no container leaves the step after
# it to its own state; one that replaced a container makes it run.
KEEP_STEPS=1 check_update 'run a changed step, and not the one after it when nothing was replaced' prior current 0 \
  "${shared}"$'\nspire-services-state\nrekor-log-state\nfulcio-ca-state\nfulcio-file-ca-up\nfulcio-ca-state\ninnsegl-here-state\nsigning after 0' \
  'ca: what it reads has changed'
if grep -q 'innsegl: a step before it' "${top}/output"; then
  echo 'FAIL a step that replaced nothing made the step after it run' >&2
  failures=$((failures + 1))
fi
printf 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\n' > "${steps}/ca"
KEEP_STEPS=1 REPLACES=fulcio-ca-state check_update 'run the step after one that replaced a service' prior current 0 \
  "${shared}"$'\nspire-services-state\nrekor-log-state\nfulcio-ca-state\nfulcio-file-ca-up\nfulcio-ca-state\ninnsegl-here-services\ninnsegl-here-state\nsigning after 0' \
  'innsegl: a step before it replaced a service'
KEEP_STEPS=1 STATE='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef unsettled' \
  check_update 'run a step with a service down' prior current 0 "${sequence}"$'\nsigning after 0' 'spire: a service of it is not up'
if [ -e "${steps}/spire" ]; then
  echo 'FAIL a step that did not settle was recorded' >&2
  failures=$((failures + 1))
fi
KEEP_STEPS=1 check_update 'run every step when asked to' prior current 0 \
  "${shared}"$'\nspire-services-up\nspire-services-state\nrekor-log-up\nrekor-log-state\nfulcio-file-ca-up\nfulcio-ca-state\ninnsegl-here-services\ninnsegl-here-state\nsigning after 0' \
  'spire: FULL=1' FULL=1
# FULL=1 means every step, at the deployed commit too: it is what an operator
# reaches for when the stack is not as the record says.
KEEP_STEPS=1 check_update 'run every step when asked to, at the deployed commit' current current 0 \
  "${shared}"$'\nspire-services-up\nspire-services-state\nrekor-log-up\nrekor-log-state\nfulcio-file-ca-up\nfulcio-ca-state\ninnsegl-here-services\ninnsegl-here-state\nsigning after 0' \
  'spire: FULL=1' FULL=1
check_update 'skip an up-to-date stack' current current 0 "${inspect}" 'already up to date'
if grep -q '^updated:' "${top}/output"; then
  echo 'FAIL make update reported a deployment after skipping it' >&2
  failures=$((failures + 1))
fi
# #868: what status can show is no reason for an update to stop. A report
# that fails is said, and the update still ends well with its marker written.
REPORT_RC=1 check_update 'end well when the deployed commit cannot be reported' prior current 0 \
  "${sequence}"$'\nsigning after 0' 'the deployed commit was not written for the core to report'
check_update 'preview without touching the deployment marker or Docker' prior prior 0 '' 'spire-services-up' -n
check_update 'preview with long flags and a settings override' prior prior 0 '' 'spire-services-up' \
  -n --no-print-directory "COMPOSE_ENV_FILE=${top}/settings.env"
[ "${failures}" -eq 0 ]
