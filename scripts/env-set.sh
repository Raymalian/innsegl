#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Set one KEY=VALUE line in a settings file, and change nothing else (#770).
#
# WHY THIS EXISTS. The update decides what to do from the settings file: a
# file that differs is a deployment that may differ. A script that rewrote
# the file each time it ran, or moved its own line to the end, made a
# deployment look changed when no value had. So:
#
#   - the value the file already has leaves the file untouched: not rewritten
#     with the same bytes, not touched at all;
#   - a changed value is written where the line was; no other line moves;
#   - a key the file does not have is added at the end;
#   - a key that is there twice becomes one line, at the first.
#
# The file is replaced in one step, so a reader never sees half of it, and it
# keeps its mode. A comment (#KEY=) is not the key.
#
# USAGE
#   scripts/env-set.sh FILE KEY VALUE
#
# EXIT
#   0  the file has KEY=VALUE
#   1  the file could not be written
#   2  usage
set -uo pipefail

if [ $# -ne 3 ]; then
  echo "usage: env-set.sh FILE KEY VALUE" >&2
  exit 2
fi
file="$1"; key="$2"; value="$3"
case "${key}" in
  ''|[0-9]*|*[!A-Za-z0-9_]*) echo "env-set: \`${key}\` is not a setting's name" >&2; exit 2 ;;
esac
case "${value}" in
  *$'\n'*) echo "env-set: a value is one line" >&2; exit 2 ;;
esac

want="${key}=${value}"
if [ -f "${file}" ] && [ "$(grep -c "^${key}=" "${file}")" = 1 ] && grep -qxF -- "${want}" "${file}"; then
  exit 0
fi

tmp="$(mktemp "${file}.XXXXXX")" || { echo "env-set: cannot write beside ${file}" >&2; exit 1; }
trap 'rm -f -- "${tmp}"' EXIT
written=0
if [ -f "${file}" ]; then
  # The mode is kept: a settings file can hold what only its owner may read.
  chmod "$(stat -c '%a' "${file}" 2>/dev/null || stat -f '%Lp' "${file}")" "${tmp}" || exit 1
  while IFS= read -r line || [ -n "${line}" ]; do
    case "${line}" in
      "${key}="*)
        if [ "${written}" -eq 0 ]; then printf '%s\n' "${want}"; written=1; fi ;;
      *) printf '%s\n' "${line}" ;;
    esac
  done < "${file}" > "${tmp}" || exit 1
fi
if [ "${written}" -eq 0 ]; then
  printf '%s\n' "${want}" >> "${tmp}" || exit 1
fi
mv -- "${tmp}" "${file}" || { echo "env-set: cannot replace ${file}" >&2; exit 1; }
trap - EXIT
