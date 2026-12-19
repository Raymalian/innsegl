#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# update-step.sh: whether `make update` may skip one of its steps (ADR-0088).
#
# USAGE
#   scripts/update-step.sh unchanged <dir> <step> <fingerprint> <settled>
#   scripts/update-step.sh record    <dir> <step> <fingerprint> <settled>
#   scripts/update-step.sh forget    <dir> <step>
#
# <fingerprint> and <settled> are the two words `scripts/compose-up.py ...
# state` prints for the step. <dir> holds one file per step.
#
# A step is skipped only when the fingerprint is the one recorded after it
# last succeeded AND the step is settled. Everything else runs the step:
# no record, another fingerprint, a service down, a value that is not a
# fingerprint. Running is the default; a skip has to be earned.
#
# `record` writes only what a later skip may rest on, so it refuses an
# unsettled step and a value that is not a fingerprint. `forget` removes the
# record: a step that failed, or one the operator asked to run in full, has
# none.
#
# EXIT
#   unchanged   0 skip the step; 1 run it
#   record      0 recorded; 1 refused, nothing written
#   forget      0
#   2           this script's own command line was not understood

set -u

usage() {
  echo "usage: update-step.sh unchanged|record <dir> <step> <fingerprint> <settled>" >&2
  echo "       update-step.sh forget <dir> <step>" >&2
  exit 2
}

[ $# -ge 3 ] || usage
cmd="$1"; dir="$2"; step="$3"
case "${step}" in
  ''|*[!a-z0-9-]*) echo "update-step: \`${step}\` is not a step name" >&2; exit 2 ;;
esac
file="${dir}/${step}"

is_fingerprint() {
  case "$1" in
    *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -ge 32 ]
}

case "${cmd}" in
  unchanged)
    [ $# -eq 5 ] || usage
    fp="$4"; settled="$5"
    if ! is_fingerprint "${fp}"; then
      echo "update: ${step}: its inputs could not be read; it runs"; exit 1
    fi
    if [ "${settled}" != "settled" ]; then
      echo "update: ${step}: a service of it is not up; it runs"; exit 1
    fi
    if [ ! -f "${file}" ]; then
      echo "update: ${step}: no record of a finished run; it runs"; exit 1
    fi
    if [ "$(cat "${file}")" != "${fp}" ]; then
      echo "update: ${step}: what it reads has changed; it runs"; exit 1
    fi
    echo "update: ${step}: unchanged since it last ran, and up; skipped"
    exit 0
    ;;
  record)
    [ $# -eq 5 ] || usage
    fp="$4"; settled="$5"
    if ! is_fingerprint "${fp}" || [ "${settled}" != "settled" ]; then
      rm -f "${file}"
      echo "update: ${step}: not recorded (${settled:-no state}); it runs again next time" >&2
      exit 1
    fi
    mkdir -p "${dir}" || exit 1
    printf '%s\n' "${fp}" >"${file}.tmp.$$" && mv "${file}.tmp.$$" "${file}" || { rm -f "${file}.tmp.$$"; exit 1; }
    ;;
  forget)
    rm -f "${file}"
    ;;
  *) usage ;;
esac
