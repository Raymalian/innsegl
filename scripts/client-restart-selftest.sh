#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# OPS-170 (PROPOSED for doc 07) — `make client-restart` (scripts/client-
# restart.sh) restarts this machine's client service only when the service
# runs the binary just built, so a rebuild reaches the service in one step and
# a service that runs another binary is left alone. `make build` itself never
# restarts anything. uname, id, launchctl and systemctl are fakes that record
# every call.
#
#   OPS-170a  macOS, the service runs this binary (named through a symlink
#             too): launchctl kickstart -k gui/<uid>/dev.innsegl.client.
#   OPS-170b  macOS, it runs another binary: no kickstart; says which, exit 1.
#   OPS-170c  macOS, no service loaded: no kickstart; says so, exit 1.
#   OPS-170d  Linux, the unit runs this binary: systemctl --user restart
#             innsegl-client.service; another binary or no unit: left alone.
#   OPS-170e  the Makefile's build target signs and never restarts; the
#             client-restart target runs this script on the built binary.
#   OPS-170f  after the restart, it returns only once the service answers on
#             its loopback port (the --listen the service was started with,
#             else 127.0.0.1:28195), polling until then.
#   OPS-170g  a service that never answers: exit 1 after the timeout
#             ($INNSEGL_CLIENT_RESTART_TIMEOUT seconds), saying so.
#   OPS-170h  a service that runs the installed copy (#599) of this build,
#             the same bytes, is restarted; one that runs the installed copy
#             of another build is left alone, naming make update-client.
#
# curl is a fake too: nothing here reaches a real client service.
set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
SCRIPT="${ROOT}/scripts/client-restart.sh"

pass=0; fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/        | /'; return 0; }

TOP="$(mktemp -d "${TMPDIR:-/tmp}/client-restart-selftest.XXXXXX")"
trap 'rm -rf "${TOP}"' EXIT
FAKEBIN="${TOP}/bin"
mkdir -p "${FAKEBIN}" "${TOP}/checkout" "${TOP}/other"
BIN="${TOP}/checkout/innsegl"
OTHER="${TOP}/other/innsegl"
printf 'build\n' >"${BIN}"; printf 'other\n' >"${OTHER}"
RELEASE_DIR="${TOP}/libexec/innsegl"
mkdir -p "${RELEASE_DIR}"
ln -s "${TOP}/checkout" "${TOP}/link"

cat >"${FAKEBIN}/uname" <<'EOF'
#!/usr/bin/env bash
echo "${FAKE_UNAME}"
EOF
cat >"${FAKEBIN}/id" <<'EOF'
#!/usr/bin/env bash
[ "$1" = "-u" ] && echo 501
EOF
# launchctl print answers the service as running $FAKE_PROGRAM, or exits
# 113 (not found) when it is empty.
cat >"${FAKEBIN}/launchctl" <<'EOF'
#!/usr/bin/env bash
echo "launchctl $*" >>"${FAKE_CALLS}"
case "$1" in
  print)
    [ -n "${FAKE_PROGRAM}" ] || { echo "Could not find service" >&2; exit 113; }
    printf 'gui/501/dev.innsegl.client = {\n\tactive count = 1\n\tstate = running\n\n\tprogram = %s\n\targuments = {\n\t\t%s\n\t\tclient\n\t\tserve\n%b\t}\n}\n' \
      "${FAKE_PROGRAM}" "${FAKE_PROGRAM}" "${FAKE_LISTEN:+\t\t--listen\n\t\t${FAKE_LISTEN}\n}" ;;
  kickstart) if [ "${FAKE_RESTART_DENIED:-0}" = 1 ]; then echo 'launchctl: permission denied' >&2; exit 1; fi ;;
esac
EOF
# curl answers 000 (nothing listening) for the first $FAKE_DOWN calls, then
# 200; FAKE_DOWN=never never answers.
cat >"${FAKEBIN}/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >>"${FAKE_CALLS}"
n=$(grep -c '^curl ' "${FAKE_CALLS}")
if [ "${FAKE_DOWN:-0}" = never ] || [ "${n}" -le "${FAKE_DOWN:-0}" ]; then
  printf '000'; exit 7
fi
printf '200'
EOF
# systemctl --user show answers the unit as running $FAKE_PROGRAM, or as not
# found when it is empty.
cat >"${FAKEBIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >>"${FAKE_CALLS}"
case "$*" in
  *"show -p LoadState --value"*) if [ -n "${FAKE_PROGRAM}" ]; then echo loaded; else echo not-found; fi ;;
  *"show -p ExecStart --value"*)
    [ -n "${FAKE_PROGRAM}" ] && echo "{ path=${FAKE_PROGRAM} ; argv[]=${FAKE_PROGRAM} client serve${FAKE_LISTEN:+ --listen ${FAKE_LISTEN}} ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }" ;;
  "--user restart "*) if [ "${FAKE_RESTART_DENIED:-0}" = 1 ]; then echo 'systemctl: permission denied' >&2; exit 1; fi ;;
esac
EOF
chmod +x "${FAKEBIN}"/*

export FAKE_UNAME FAKE_PROGRAM FAKE_CALLS FAKE_LISTEN FAKE_DOWN FAKE_RESTART_DENIED
export INNSEGL_CLIENT_RESTART_TIMEOUT INNSEGL_RELEASE_DIR
INNSEGL_RELEASE_DIR="${RELEASE_DIR}"
FAKE_LISTEN=""; FAKE_DOWN=0; INNSEGL_CLIENT_RESTART_TIMEOUT=10
run() {
  FAKE_CALLS="$(mktemp "${TOP}/calls.XXXXXX")"
  out="$(PATH="${FAKEBIN}:${PATH}" "${SCRIPT}" "$1" 2>&1)"
  rc=$?
  calls="$(cat "${FAKE_CALLS}")"
}

FAKE_UNAME=Darwin
# OPS-170a
FAKE_PROGRAM="${BIN}" run "${BIN}"
if [ "${rc}" -eq 0 ] && grep -qx "launchctl kickstart -k gui/501/dev.innsegl.client" <<<"${calls}"; then
  ok "OPS-170a macOS: the service runs this binary, so it is kickstarted"
else
  bad "OPS-170a the service running this binary was not restarted" "exit=${rc} out=${out}
${calls}"
fi
FAKE_PROGRAM="${BIN}" run "${TOP}/link/innsegl"
if [ "${rc}" -eq 0 ] && grep -q "kickstart" <<<"${calls}"; then
  ok "OPS-170a the same binary named through a symlink is the same binary"
else
  bad "OPS-170a a symlinked path was taken for another binary" "exit=${rc} out=${out}"
fi

# OPS-170b
FAKE_PROGRAM="${OTHER}" run "${BIN}"
if [ "${rc}" -eq 1 ] && ! grep -q kickstart <<<"${calls}" && grep -qF "${OTHER}" <<<"${out}"; then
  ok "OPS-170b macOS: a service running another binary is left alone, and named"
else
  bad "OPS-170b a service running another binary was touched or not named" "exit=${rc} out=${out}
${calls}"
fi

# OPS-170c
FAKE_PROGRAM="" run "${BIN}"
if [ "${rc}" -eq 1 ] && ! grep -q kickstart <<<"${calls}" && grep -q "not loaded" <<<"${out}"; then
  ok "OPS-170c macOS: no service loaded is said, and nothing is started"
else
  bad "OPS-170c no service loaded" "exit=${rc} out=${out}
${calls}"
fi

FAKE_UNAME=Linux
# OPS-170d
FAKE_PROGRAM="${BIN}" run "${BIN}"
if [ "${rc}" -eq 0 ] && grep -qx "systemctl --user restart innsegl-client.service" <<<"${calls}" \
  && ! grep -q launchctl <<<"${calls}"; then
  ok "OPS-170d Linux: the unit runs this binary, so it is restarted"
else
  bad "OPS-170d the unit running this binary was not restarted" "exit=${rc} out=${out}
${calls}"
fi
FAKE_PROGRAM="${OTHER}" run "${BIN}"
if [ "${rc}" -eq 1 ] && ! grep -q "restart" <<<"${calls}"; then
  ok "OPS-170d Linux: a unit running another binary is left alone"
else
  bad "OPS-170d a unit running another binary was restarted" "exit=${rc} out=${out}
${calls}"
fi
FAKE_PROGRAM="" run "${BIN}"
if [ "${rc}" -eq 1 ] && ! grep -q "restart" <<<"${calls}"; then
  ok "OPS-170d Linux: no unit is said, and nothing is started"
else
  bad "OPS-170d no unit" "exit=${rc} out=${out}
${calls}"
fi

# OPS-170e — read from the Makefile itself, recipe lines only.
recipe() { awk -v t="$1:" '$1 == t { on = 1; next } on && /^\t/ { print; next } on { exit }' "${ROOT}/Makefile"; }
build="$(recipe build)$(recipe build-binary)"
restart="$(recipe client-restart)"
if grep -q 'scripts/codesign-cli.sh' <<<"${build}" && ! grep -qE 'launchctl|systemctl|client-restart' <<<"${build}" \
  && grep -q 'scripts/client-restart.sh' <<<"${restart}"; then
  ok "OPS-170e make build signs and restarts nothing; make client-restart runs the restart"
else
  bad "OPS-170e the Makefile targets" "build:
${build}
client-restart:
${restart}"
fi

# OPS-170f
for os in Darwin Linux; do
  FAKE_UNAME="${os}" FAKE_DOWN=3 FAKE_PROGRAM="${BIN}" run "${BIN}"
  restarted="$(grep -nE 'kickstart|--user restart' <<<"${calls}" | head -n 1 | cut -d: -f1)"
  first_poll="$(grep -n '^curl ' <<<"${calls}" | head -n 1 | cut -d: -f1)"
  polls="$(grep -c '^curl ' <<<"${calls}")"
  if [ "${rc}" -eq 0 ] && [ -n "${restarted}" ] && [ -n "${first_poll}" ] && [ "${first_poll}" -gt "${restarted}" ] \
    && [ "${polls}" -eq 4 ] && grep -q 'http://127.0.0.1:28195/_client/status' <<<"${calls}" \
    && grep -q 'Client service is responding at' <<<"${out}"; then
    ok "OPS-170f ${os}: after the restart it polls the default port until the service answers"
  else
    bad "OPS-170f ${os}: did not wait for the service" "exit=${rc} out=${out}
${calls}"
  fi
  FAKE_UNAME="${os}" FAKE_LISTEN=127.0.0.1:39999 FAKE_PROGRAM="${BIN}" run "${BIN}"
  if [ "${rc}" -eq 0 ] && grep -q 'http://127.0.0.1:39999/_client/status' <<<"${calls}" \
    && ! grep -q 28195 <<<"${calls}"; then
    ok "OPS-170f ${os}: the service's own --listen is the port polled"
  else
    bad "OPS-170f ${os}: the service's --listen was not used" "exit=${rc} out=${out}
${calls}"
  fi
done

# OPS-170g
FAKE_UNAME=Darwin FAKE_DOWN=never INNSEGL_CLIENT_RESTART_TIMEOUT=1 FAKE_PROGRAM="${BIN}" run "${BIN}"
if [ "${rc}" -eq 1 ] && grep -q kickstart <<<"${calls}" && grep -q 'did not answer' <<<"${out}" \
  && grep -q '127.0.0.1:28195' <<<"${out}"; then
  ok "OPS-170g a service that never answers: exit 1 after the timeout, naming the port"
else
  bad "OPS-170g a service that never answers" "exit=${rc} out=${out}"
fi

# OPS-170h
for os in Darwin Linux; do
  cp "${BIN}" "${RELEASE_DIR}/innsegl"
  FAKE_UNAME="${os}" FAKE_PROGRAM="${RELEASE_DIR}/innsegl" run "${BIN}"
  if [ "${rc}" -eq 0 ] && grep -qE 'kickstart|--user restart' <<<"${calls}"; then
    ok "OPS-170h ${os}: the installed copy of this build is this build, so it is restarted"
  else
    bad "OPS-170h ${os}: the installed copy of this build was not restarted" "exit=${rc} out=${out}
${calls}"
  fi
  printf 'older build\n' >"${RELEASE_DIR}/innsegl"
  FAKE_UNAME="${os}" FAKE_PROGRAM="${RELEASE_DIR}/innsegl" run "${BIN}"
  if [ "${rc}" -eq 1 ] && ! grep -qE 'kickstart|--user restart' <<<"${calls}" && grep -q 'make update-client' <<<"${out}"; then
    ok "OPS-170h ${os}: the installed copy of another build is left alone, naming make update-client"
  else
    bad "OPS-170h ${os}: the installed copy of another build" "exit=${rc} out=${out}
${calls}"
  fi
done

for os in Darwin Linux; do
  FAKE_UNAME="${os}" FAKE_RESTART_DENIED=1 FAKE_PROGRAM="${BIN}" run "${BIN}"
  if [ "${rc}" -eq 1 ] && grep -q 'permission denied' <<<"${out}" && grep -q 'failed' <<<"${out}" \
    && ! grep -q '^curl ' <<<"${calls}" && ! grep -q 'Client service is responding' <<<"${out}"; then
    ok "OPS-170 ${os}: restart refusal preserves the service manager error and skips polling"
  else
    bad "OPS-170 ${os}: restart refusal" "exit=${rc} out=${out}
${calls}"
  fi
done

out="$("${SCRIPT}" 2>&1)"; rc=$?
if [ "${rc}" -eq 2 ]; then
  ok "no binary named: usage, exit 2"
else
  bad "no binary named: exit ${rc}" "${out}"
fi

printf '\nclient-restart-selftest: %d passed, %d failed\n' "${pass}" "${fail}"
[ "${fail}" -eq 0 ]
