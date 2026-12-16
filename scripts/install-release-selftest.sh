#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# OPS-211 (PROPOSED for doc 07, #599) — `make install-release`
# (scripts/install-release.sh) puts a root-owned copy of the built binary
# where the hooks, the client service and scheduled jobs run it from, through
# a displayed sudo command that checks the copy's SHA-256 before installing it.
#
#   OPS-211a  without a terminal it prints a retry hint and, if requested,
#             a copyable command,
#             naming the binary's SHA-256 and the destination; it runs no
#             sudo and exits 3, saying the copy is not installed.
#   OPS-211b  the printed command, run (without sudo, chown a fake)
#             into a temporary destination, installs the same bytes, mode
#             0755, and gives the folder and the file to uid 0.
#   OPS-211c  a binary changed after the command was printed is refused by the
#             hash check: nothing installed, nothing given to root.
#   OPS-211d  the Makefile's install-release target runs this script on the
#             built binary; build itself installs nothing.
#   OPS-211e  scripts/link-bin.sh says when the installed copy is another
#             build than the one it just linked.
#   OPS-211f  usage: no binary, or one that does not exist, exits 2.
#
# Nothing here runs sudo or writes outside a temporary folder: sudo and chown
# are fakes that record their calls, and the destination is under $TOP.
set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
SCRIPT="${ROOT}/scripts/install-release.sh"

pass=0; fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/        | /'; return 0; }

TOP="$(mktemp -d "${TMPDIR:-/tmp}/install-release-selftest.XXXXXX")"
trap 'rm -rf "${TOP}"' EXIT
FAKEBIN="${TOP}/fakebin"
mkdir -p "${FAKEBIN}" "${TOP}/checkout"
BIN="${TOP}/checkout/innsegl build's copy"
printf 'build-1\n' >"${BIN}"; chmod 0755 "${BIN}"
DEST="${TOP}/libexec/innsegl"
CALLS="${TOP}/calls"
: >"${CALLS}"

cat >"${FAKEBIN}/sudo" <<EOF
#!/usr/bin/env bash
echo "sudo \$*" >>"${CALLS}"
if [ "\${RUN_FAKE_SUDO:-0}" = 1 ]; then exec "\$@"; fi
echo 'sudo: authentication failed (simulated)' >&2
exit 99
EOF
cat >"${FAKEBIN}/chown" <<EOF
#!/usr/bin/env bash
echo "chown \$*" >>"${CALLS}"
if [ "\${FAIL_CHOWN:-}" = "\$2" ]; then
  echo "chown: simulated permission denied" >&2
  exit 1
fi
EOF
chmod +x "${FAKEBIN}"/*

sha() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# OPS-211a
out="$(PATH="${FAKEBIN}:${PATH}" INNSEGL_RELEASE_DIR="${DEST}" "${SCRIPT}" "${BIN}" </dev/null 2>&1)"; rc=$?
if [ "${rc}" -eq 3 ] && grep -q 'Run make install-release in a terminal' <<<"${out}" \
  && ! grep -q 'INNSEGL_INSTALL' <<<"${out}" && ! grep -q '^sudo' "${CALLS}"; then
  ok "OPS-211a default output explains the terminal requirement without dumping code"
else
  bad "OPS-211a noninteractive output" "exit=${rc} ${out}"
fi

out="$(PATH="${FAKEBIN}:${PATH}" INNSEGL_RELEASE_DIR="${DEST}" INNSEGL_SHOW_INSTALL_COMMAND=1 \
  "${SCRIPT}" "${BIN}" </dev/null 2>&1)"; rc=$?
command="$(sed -n '/^sudo sh -s /,/^INNSEGL_INSTALL$/p' <<<"${out}")"
if [ "${rc}" -eq 3 ] && grep -q '^sudo sh -s ' <<<"${command}" \
  && grep -qF "$(sha "${BIN}")" <<<"${command}" && grep -qF "${DEST}" <<<"${command}" \
  && ! grep -q '^sudo' "${CALLS}" && grep -q 'not installed' <<<"${out}"; then
  ok "OPS-211a without a terminal: copyable command with hash and destination, no sudo run, exit 3"
else
  bad "OPS-211a the printed command" "exit=${rc}
${out}
calls: $(cat "${CALLS}")"
fi

# OPS-211b
: >"${CALLS}"
PATH="${FAKEBIN}:${PATH}" RUN_FAKE_SUDO=1 sh -c "${command}" >"${TOP}/b.out" 2>&1; rc=$?
mode="$(ls -l "${DEST}/innsegl" 2>/dev/null | cut -c1-10)"
if [ "${rc}" -eq 0 ] && cmp -s "${BIN}" "${DEST}/innsegl" && [ "${mode}" = "-rwxr-xr-x" ] \
  && grep -qx "chown 0:0 ${DEST}" "${CALLS}" && grep -q "^chown 0:0 ${DEST}/" "${CALLS}" \
  && [ -z "$(find "${DEST}" -name ".innsegl.*" -print)" ]; then
  ok "OPS-211b the printed command installs the same bytes, 0755, folder and file given to uid 0"
else
  bad "OPS-211b the install" "exit=${rc} mode=${mode} $(cat "${TOP}/b.out")
calls: $(cat "${CALLS}")"
fi

# OPS-211c
rm -rf "${DEST}"; : >"${CALLS}"
printf 'build-1 changed by an agent\n' >"${BIN}"
PATH="${FAKEBIN}:${PATH}" RUN_FAKE_SUDO=1 sh -c "${command}" >"${TOP}/c.out" 2>&1; rc=$?
if [ "${rc}" -ne 0 ] && [ ! -e "${DEST}/innsegl" ] && ! grep -q '^chown' "${CALLS}" \
  && grep -q 'failed to verify the build SHA-256' "${TOP}/c.out" \
  && grep -q 'Run make build, then retry make install-release' "${TOP}/c.out"; then
  ok "OPS-211c a binary changed after the command was printed is refused by the hash check"
else
  bad "OPS-211c a changed binary was installed" "exit=${rc} $(cat "${TOP}/c.out")
calls: $(cat "${CALLS}")"
fi
printf 'build-1\n' >"${BIN}"

# A terminal shows the destination, verification and outcome in plain language.
run_in_terminal() {
  PATH="${FAKEBIN}:${PATH}" INNSEGL_RELEASE_DIR="${DEST}" RUN_FAKE_SUDO="${RUN_FAKE_SUDO:-1}" \
    python3 - "${SCRIPT}" "${BIN}" <<'PYTEST'
import os
import pty
import subprocess
import sys

master, terminal = pty.openpty()
try:
    result = subprocess.run(sys.argv[1:], stdin=terminal, check=False)
finally:
    os.close(terminal)
    os.close(master)
sys.exit(result.returncode)
PYTEST
}
out="$(run_in_terminal)"; rc=$?
if [ "${rc}" -eq 0 ] && cmp -s "${BIN}" "${DEST}/innsegl" \
  && grep -qF "${DEST}/innsegl" <<<"${out}" && grep -qF "$(sha "${BIN}")" <<<"${out}" \
  && grep -q 'SHA-256 verified' <<<"${out}" && ! grep -q 'INNSEGL_INSTALL' <<<"${out}"; then
  ok "OPS-211 interactive install shows the expected hash and success without dumping code"
else
  bad "OPS-211 interactive installer output" "exit=${rc} ${out}"
fi

# mv would otherwise place the staged file inside the directory and succeed.
mkdir -p "${TOP}/blocked/innsegl"
out="$(DEST="${TOP}/blocked" run_in_terminal 2>&1)"; rc=$?
if [ "${rc}" -eq 1 ] && grep -q 'failed to replace the installed binary' <<<"${out}" \
  && ! grep -q '^Installed ' <<<"${out}" && [ -z "$(ls -A "${TOP}/blocked/innsegl")" ]; then
  ok 'OPS-211 a directory at the release path cannot count as an install'
else
  bad 'OPS-211 directory at release path' "exit=${rc} ${out}"
fi

# If a privileged operation fails, the terminal shows the stage and cause.
printf 'build-2\n' >"${BIN}"
out="$(FAIL_CHOWN="${DEST}" run_in_terminal 2>&1)"; rc=$?
if [ "${rc}" -eq 1 ] && [ "$(cat "${DEST}/innsegl")" = 'build-1' ] \
  && ! grep -q 'INNSEGL_INSTALL' <<<"${out}" \
  && grep -q 'chown: simulated permission denied' <<<"${out}" \
  && grep -q 'failed to prepare the root-owned release directory' <<<"${out}" \
  && grep -qF "Check that ${DEST} is on a writable filesystem" <<<"${out}" \
  && ! grep -q '^Installed ' <<<"${out}"; then
  ok 'OPS-211 a failed privileged step shows the stage and cause'
else
  bad 'OPS-211 failed install output' "exit=${rc} ${out}"
fi

out="$(RUN_FAKE_SUDO=0 run_in_terminal 2>&1)"; rc=$?
if [ "${rc}" -eq 1 ] && [ "$(cat "${DEST}/innsegl")" = 'build-1' ] \
  && grep -q 'sudo: authentication failed' <<<"${out}" \
  && grep -q 'sudo -v' <<<"${out}"; then
  ok 'OPS-211 sudo refusal shows how to check administrator access'
else
  bad 'OPS-211 sudo refusal output' "exit=${rc} ${out}"
fi

# OPS-211d — read from the Makefile itself, recipe lines only.
recipe() { awk -v t="$1:" '$1 == t { on = 1; next } on && /^\t/ { print; next } on { exit }' "${ROOT}/Makefile"; }
build="$(recipe build)"
install="$(recipe install-release)"
if grep -Fq 'scripts/install-release.sh "$(CURDIR)/$(BINARY)"' <<<"${install}" \
  && ! grep -qE 'install-release|sudo' <<<"${build}"; then
  ok "OPS-211d make install-release runs this script on the built binary; make build installs nothing"
else
  bad "OPS-211d the Makefile targets" "build:
${build}
install-release:
${install}"
fi

# OPS-211e
mkdir -p "${TOP}/home" "${DEST}"
printf 'build-0\n' >"${DEST}/innsegl"
out="$(HOME="${TOP}/home" INNSEGL_RELEASE_DIR="${DEST}" "${ROOT}/scripts/link-bin.sh" "${BIN}" 2>&1)"
same="$(cp "${BIN}" "${DEST}/innsegl" && HOME="${TOP}/home" INNSEGL_RELEASE_DIR="${DEST}" "${ROOT}/scripts/link-bin.sh" "${BIN}" 2>&1)"
if grep -q 'make install-release' <<<"${out}" && grep -qF "${DEST}/innsegl" <<<"${out}" \
  && ! grep -q 'make install-release' <<<"${same}"; then
  ok "OPS-211e link-bin says when the installed copy is another build, and only then"
else
  bad "OPS-211e link-bin and the installed copy" "differs: ${out}
same: ${same}"
fi

# OPS-211f
out="$("${SCRIPT}" 2>&1)"; rc=$?
out2="$("${SCRIPT}" "${TOP}/nope" 2>&1)"; rc2=$?
if [ "${rc}" -eq 2 ] && [ "${rc2}" -eq 2 ]; then
  ok "OPS-211f no binary, or a missing one: usage, exit 2"
else
  bad "OPS-211f usage" "exit=${rc} ${out}; exit=${rc2} ${out2}"
fi

printf '\ninstall-release-selftest: %d passed, %d failed\n' "${pass}" "${fail}"
[ "${fail}" -eq 0 ]
