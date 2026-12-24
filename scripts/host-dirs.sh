#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# host-dirs.sh [--needed] DIR... -- make the stack's host folders, and say
# which of them the services cannot write.
#
# A bind-mount source that does not exist is created by the container
# runtime, and on Linux that means owned by root and unwritable by the
# uid-1000 services. So the folders are made here first, as the user running
# make. That is not enough for a folder the runtime already made: `mkdir -p`
# passes over it in silence. MEASURED on a running host: the backup's host
# folder was root's, and no verified backup was copied to the host until
# somebody ran the freshness report.
#
# WHO MUST BE ABLE TO WRITE. The services, not the user running make. On
# Linux a bind mount keeps the host's owners, so a folder this user made is
# the services' to write only when this user is uid 1000, or the folder is
# open to them. MEASURED on a host whose user was another uid: every folder
# was writable by that user, nothing was said, and the core did not start
# ("mkdir /agentlog/gateway-incomplete: permission denied", #805). On other
# systems the runtime maps owners, and the question is this user's own.
#
# A folder that cannot be written is a warning, never a refusal: the stack
# starts and signs without it, and what goes missing is named here. The one
# exception is a folder given after --needed, which the core does not start
# without: that is refused here, before anything is started.
#
#   HOST_DIRS_SERVICE_UID   the services' uid. Default: 1000, the images'
#   HOST_DIRS_KERNEL        the host's kernel name. Default: uname -s
# Both are for the tests of this script.
#
# Exit status: 0, or 1 when a folder could not be made at all or a needed
# folder cannot be written.
set -u

service_uid="${HOST_DIRS_SERVICE_UID:-1000}"
kernel="${HOST_DIRS_KERNEL:-$(uname -s)}"

# services_can_write DIR: true when the services can write into DIR.
services_can_write() {
  if [ "${kernel}" != Linux ]; then
    [ -w "$1" ]
    return
  fi
  # Numeric owners and the mode string, the same on every system.
  # shellcheck disable=SC2012 # one folder, named by the caller
  read -r mode uid gid < <(ls -ldn -- "$1" 2>/dev/null | awk '{print $1, $3, $4}')
  [ -n "${gid:-}" ] || return 1
  if [ "${uid}" = "${service_uid}" ]; then
    [ "${mode:2:1}" = w ]
  elif [ "${gid}" = "${service_uid}" ]; then
    # The images' group has the same number as their user.
    [ "${mode:5:1}" = w ]
  else
    [ "${mode:8:1}" = w ]
  fi
}

status=0
needed=0
for dir in "$@"; do
  if [ "${dir}" = --needed ]; then
    needed=1
    continue
  fi
  need="${needed}"
  needed=0
  [ -n "${dir}" ] || continue
  if ! mkdir -p -- "${dir}" 2>/dev/null; then
    printf 'host-dirs: could not make %s\n' "${dir}" >&2
    status=1
    continue
  fi
  services_can_write "${dir}" && continue
  # shellcheck disable=SC2012
  owner="$(ls -ldn -- "${dir}" 2>/dev/null | awk '{print $3}')"
  if [ "${kernel}" = Linux ]; then
    who="the services (uid ${service_uid})"
    fix="sudo chown ${service_uid}:${service_uid} ${dir}"
  else
    who="$(id -un)"
    fix="sudo chown $(id -un):$(id -gn) ${dir}"
  fi
  if [ "${need}" -eq 1 ]; then
    printf 'REFUSED: %s is owned by uid %s and cannot be written by %s. The core does not start without it.\n' \
      "${dir}" "${owner:-unknown}" "${who}" >&2
    printf '         Fix: %s\n         Nothing was started.\n' "${fix}" >&2
    status=1
  else
    printf 'WARNING: %s is owned by uid %s and cannot be written by %s. Nothing the stack keeps there will land.\n' \
      "${dir}" "${owner:-unknown}" "${who}" >&2
    printf '         Fix: %s\n' "${fix}" >&2
  fi
done
exit "${status}"
