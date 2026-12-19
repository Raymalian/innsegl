#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Installs a built innsegl binary as the copy the hooks, the client service
# and scheduled jobs run (#599): /usr/local/libexec/innsegl/innsegl, owned by
# root, in a folder owned by root. `innsegl connect` names only that copy and
# refuses a binary the user can change, because hooks run on every agent
# prompt and a build in a checkout is rewritten by any agent working there.
#
# The privileged step runs through sudo:
#
#   1. copy the binary to a temporary file of root's,
#   2. check that copy's SHA-256 against the one printed here,
#   3. install it beside the old copy and rename it into place.
#
# So a binary changed between this script and the sudo prompt is refused, and
# a running client service is never overwritten in place (macOS kills a
# signed process whose file changes under it). On macOS the copy keeps the
# signature `make build` gave it.
#
# In a terminal it runs the privileged step (sudo may ask for a password).
# Set INNSEGL_SHOW_INSTALL_COMMAND=1 to inspect the exact privileged command.
#
# USAGE
#   scripts/install-release.sh <binary>
#
# $INNSEGL_RELEASE_DIR replaces the destination folder, for the self-test;
# `innsegl connect` looks only in /usr/local/libexec/innsegl.
#
# EXIT STATUS
#   0  installed
#   1  the install failed (sudo refused, or the hash check)
#   2  usage
#   3  not installed: no terminal for sudo
set -uo pipefail

bin="${1:-}"
if [ -z "${bin}" ] || [ "$#" -ne 1 ]; then
  echo "usage: scripts/install-release.sh <binary>" >&2
  exit 2
fi
if [ ! -f "${bin}" ] || [ ! -x "${bin}" ]; then
  echo "install-release: ${bin} is not an executable file; run \`make build\` first" >&2
  exit 2
fi
case "${bin}" in
  /*) ;;
  *) bin="$(pwd -P)/${bin}" ;;
esac

dir="${INNSEGL_RELEASE_DIR:-/usr/local/libexec/innsegl}"
dest="${dir}/innsegl"

# q STRING — STRING single-quoted for sh.
q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

if [ "$(uname -s)" = Darwin ]; then
  hash=(shasum -a 256)
  check="shasum -a 256 -c --status -"
else
  hash=(sha256sum)
  check="sha256sum -c --status -"
fi
if ! sum="$("${hash[@]}" "${bin}" | cut -d' ' -f1)"; then
  echo "install-release: could not calculate the build's SHA-256." >&2
  echo 'Check that the build is readable and the SHA-256 tool is installed, then retry make install-release.' >&2
  exit 1
fi

script="$(
  printf 'source=%s\nrelease_dir=%s\nexpected_sha256=%s\n\n' "$(q "${bin}")" "$(q "${dir}")" "$(q "${sum}")"
  printf 'verify_sha256() { %s; }\n\n' "${check}"
  cat <<'SH'
set -e
copy=
staged=
stage='create a temporary copy'
retry='Check available space in the temporary directory, then retry make install-release.'
cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    printf 'install-release: failed to %s.\n' "$stage" >&2
    printf '%s\n' "$retry" >&2
  fi
  if [ -n "$copy" ]; then rm -f "$copy"; fi
  if [ -n "$staged" ]; then rm -f "$staged"; fi
  exit "$rc"
}
trap cleanup EXIT

copy=$(mktemp)
stage='copy the built binary'
retry='Check that the build is readable and the temporary directory has free space, then retry make install-release.'
cat "$source" > "$copy"

stage='verify the build SHA-256'
retry='Run make build, then retry make install-release.'
printf '%s  %s\n' "$expected_sha256" "$copy" | verify_sha256

stage='prepare the root-owned release directory'
retry="Check that $release_dir is on a writable filesystem and that its ownership can be set, then retry make install-release."
mkdir -p "$release_dir"
chown 0:0 "$release_dir"
chmod 0755 "$release_dir"

stage='stage the root-owned release binary'
retry="Check available space and write access in $release_dir, then retry make install-release."
staged=$(mktemp "$release_dir/.innsegl.XXXXXX")
install -m 0755 "$copy" "$staged"
chown 0:0 "$staged"

stage='replace the installed binary'
retry="Check that $release_dir/innsegl can be replaced by root, then retry make install-release."
if [ -d "$release_dir/innsegl" ]; then
  printf '%s is a directory.\n' "$release_dir/innsegl" >&2
  exit 1
fi
mv -f "$staged" "$release_dir/innsegl"
SH
)"

print_command() {
  printf "sudo sh -s <<'INNSEGL_INSTALL'\n%s\nINNSEGL_INSTALL\n" "${script}"
}

if [ ! -t 0 ]; then
  echo 'install-release: not installed. Run make install-release in a terminal so sudo can prompt.' >&2
  if [ "${INNSEGL_SHOW_INSTALL_COMMAND:-0}" = 1 ]; then
    printf '\n' >&2
    print_command >&2
  fi
  exit 3
fi
printf 'Install Innsegl release\n  Source       %s\n  Destination  %s\n  SHA-256      %s\n\n' "${bin}" "${dest}" "${sum}"
echo 'sudo will verify the copy and install it as root.'
if [ "${INNSEGL_SHOW_INSTALL_COMMAND:-0}" = 1 ]; then
  printf '\n'
  print_command
  printf '\n'
fi
if ! sudo sh -s <<<"${script}"; then
  echo 'If sudo refused access, check it with sudo -v in your terminal.' >&2
  exit 1
fi
echo 'Installed successfully. SHA-256 verified.'
