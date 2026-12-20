#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the workstation Make targets against recorder commands in a temporary checkout.
set -euo pipefail

root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
top="$(mktemp -d "${TMPDIR:-/tmp}/update-client-selftest.XXXXXX")"
trap 'rm -rf "${top}"' EXIT
top="$(cd -- "${top}" && pwd -P)"

checkout="${top}/client checkout"
export CALLS="${top}/calls"
export INNSEGL_RELEASE_DIR="${top}/release"
export PATH="${top}/bin:${PATH}"
mkdir -p "${checkout}/scripts" "${checkout}/deploy/compose" "${top}/bin"
cp "${root}/Makefile" "${checkout}/"

stub() {
  printf '#!/usr/bin/env bash\n%s\n' "$2" > "$1"
  chmod +x "$1"
}
stub "${checkout}/scripts/stack-mode.sh" 'if [ "$1" = mode ]; then echo live; fi'
stub "${checkout}/deploy/compose/trust-volumes.sh" 'exit 0'
# The checkout is moved by `innsegl update client`, which goes only to an
# approved commit (ADR-0091). This target builds what is checked out and
# never moves it: PULL=1 is gone, and so are the approve and deploy targets.
stub "${top}/bin/git" 'if [ "$1" = pull ]; then echo "git $*" >> "$CALLS"; fi'
stub "${checkout}/scripts/client-pull.sh" 'echo "client-pull" >> "$CALLS"'
stub "${top}/bin/go" 'echo build >> "$CALLS"; exit "${BUILD_RC:-0}"'
stub "${checkout}/scripts/codesign-cli.sh" 'echo "sign $1" >> "$CALLS"; echo "macOS code signature applied."; exit "${SIGN_RC:-0}"'
stub "${checkout}/scripts/install-release.sh" 'echo "install ${INNSEGL_SHOW_INSTALL_COMMAND} $1" >> "$CALLS"; echo "Install Innsegl release"; exit "${INSTALL_RC:-0}"'
stub "${checkout}/scripts/link-bin.sh" 'echo "link $1" >> "$CALLS"'
stub "${checkout}/scripts/client-restart.sh" 'echo "restart $1" >> "$CALLS"; [ "${RESTART_RC:-0}" = 0 ] || exit "$RESTART_RC"; echo "Client service is responding at 127.0.0.1:28195."'

check_make() {
  local status="$1" expected="$2" rc=0
  shift 2
  : > "${CALLS}"
  make --no-print-directory -C "${checkout}" "$@" > "${top}/output" 2>&1 || rc=$?
  if [ "${rc}" -ne "${status}" ] || [ "$(cat "${CALLS}")" != "${expected}" ] ||
    { [ "${rc}" -ne 0 ] && grep -q '^Client service is responding' "${top}/output"; }; then
    printf 'FAIL make %s (exit %s, expected %s)\n' "$*" "${rc}" "${status}" >&2
    cat "${top}/output" "${CALLS}" >&2
    return 1
  fi
  printf '  ok make %s (exit %s)\n' "$*" "${rc}"
}

build=$'build\nsign innsegl'
install="install 0 ${checkout}/innsegl"
release_link="link ${INNSEGL_RELEASE_DIR}/innsegl"
restart="restart ${checkout}/innsegl"
update="$(printf '%s\n' "${build}" "${install}" "${release_link}" "${restart}")"

check_make 0 "${build}" build-binary
check_make 0 "$(printf '%s\nlink %s/innsegl' "${build}" "${checkout}")" -j4 build
BUILD_RC=1 check_make 2 'build' build
SIGN_RC=1 check_make 2 "${build}" build
check_make 0 "$(printf '%s\n%s' "${install}" "${release_link}")" install-release
check_make 0 "$(printf 'install 1 %s/innsegl\n%s' "${checkout}" "${release_link}")" install-release SHOW_COMMAND=1
INSTALL_RC=1 check_make 2 "${install}" install-release
check_make 0 "${restart}" client-restart
RESTART_RC=1 check_make 2 "${restart}" client-restart
check_make 0 "${update}" -j4 update-client
expected_output="$(cat <<'EOF_OUTPUT'
Building the Innsegl client…
macOS code signature applied.
Install Innsegl release
Restarting the client service…
Client service is responding at 127.0.0.1:28195.
EOF_OUTPUT
)"
if [ "$(cat "${top}/output")" != "${expected_output}" ]; then
  echo 'FAIL make update-client progress output' >&2
  cat "${top}/output" >&2
  exit 1
fi
check_make 0 "${update}" update-client PULL=1
for gone in approve deploy; do
  if grep -q "^${gone}:" "${checkout}/Makefile"; then
    echo "FAIL make ${gone} still exists; innsegl update server is the one way" >&2
    exit 1
  fi
  printf '  ok make %s is gone\n' "${gone}"
done
INSTALL_RC=1 check_make 2 "$(printf '%s\n%s' "${build}" "${install}")" update-client
RESTART_RC=1 check_make 2 "${update}" update-client
