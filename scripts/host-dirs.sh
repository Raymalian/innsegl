#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# host-dirs.sh DIR... -- make the stack's host folders, and say which of
# them the services cannot write.
#
# A bind-mount source that does not exist is created by the container
# runtime, and on Linux that means owned by root and unwritable by the
# uid-1000 services. So the folders are made here first, as the user running
# make. That is not enough for a folder the runtime already made: `mkdir -p`
# passes over it in silence. MEASURED on a running host: the backup's host
# folder was root's, and no verified backup was copied to the host until
# somebody ran the freshness report.
#
# A folder that cannot be written is a warning, never a refusal: the stack
# starts and signs without it, and what goes missing is named here.
#
# Exit status: 0 always, unless a folder could not be made at all (1).
set -u

status=0
for dir in "$@"; do
  [ -n "${dir}" ] || continue
  if ! mkdir -p -- "${dir}" 2>/dev/null; then
    printf 'host-dirs: could not make %s\n' "${dir}" >&2
    status=1
    continue
  fi
  if [ ! -w "${dir}" ]; then
    owner="$(ls -ld -- "${dir}" 2>/dev/null | awk '{print $3}')"
    printf 'WARNING: %s is owned by %s and cannot be written by %s. Nothing the stack keeps there will land.\n' \
      "${dir}" "${owner:-another user}" "$(id -un)" >&2
    printf '         Fix: sudo chown %s %s\n' "$(id -un):$(id -gn)" "${dir}" >&2
  fi
done
exit "${status}"
