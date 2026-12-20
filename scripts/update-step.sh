#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# update-step.sh: whether `make update` may skip one of its steps (ADR-0088).
#
# USAGE
#   scripts/update-step.sh unchanged <dir> <step> <fingerprint> <settled>
#   scripts/update-step.sh record    <dir> <step> <fingerprint> <settled>
#   scripts/update-step.sh forget    <dir> <step>
#   scripts/update-step.sh replaced  <dir> <step>
#
# ONE INPUT A LINE (ADR-0092). `compose-up.py ... state` also writes the
# step's inputs, `<hash> <what>` a line, to <dir>/<step>.now, and its
# long-running containers to <dir>/<step>.running.now. `record` keeps the
# first as <dir>/<step>.inputs, so the next `unchanged` names the inputs
# that differ. `forget`, which the update runs before a step, keeps the
# second as <dir>/<step>.running.before; `replaced`, run after the step,
# says whether the containers are other ones now. Only then does a step
# make the steps after it run.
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
#   replaced    0 a long-running container of the step was replaced, or
#               that cannot be told; 1 they are the ones that were there
#   2           this script's own command line was not understood

set -u

usage() {
  echo "usage: update-step.sh unchanged|record <dir> <step> <fingerprint> <settled>" >&2
  echo "       update-step.sh forget|replaced <dir> <step>" >&2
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
      echo "update: ${step}: what it reads has changed; it runs"
      if [ -f "${file}.inputs" ] && [ -f "${file}.now" ]; then
        # The lines only one of the two has, by what they name.
        sort "${file}.inputs" "${file}.now" | uniq -u | cut -d' ' -f2- | sort -u | head -n 8 |
          sed "s/^/update: ${step}:   changed: /"
      fi
      exit 1
    fi
    echo "update: ${step}: unchanged since it last ran, and up; skipped"
    exit 0
    ;;
  record)
    [ $# -eq 5 ] || usage
    fp="$4"; settled="$5"
    if ! is_fingerprint "${fp}" || [ "${settled}" != "settled" ]; then
      rm -f "${file}" "${file}.inputs"
      echo "update: ${step}: not recorded (${settled:-no state}); it runs again next time" >&2
      exit 1
    fi
    mkdir -p "${dir}" || exit 1
    printf '%s\n' "${fp}" >"${file}.tmp.$$" && mv "${file}.tmp.$$" "${file}" || { rm -f "${file}.tmp.$$"; exit 1; }
    if [ -f "${file}.now" ]; then
      mv "${file}.now" "${file}.inputs" || exit 1
    else
      rm -f "${file}.inputs"
    fi
    ;;
  forget)
    rm -f "${file}" "${file}.running.before"
    if [ -f "${file}.running.now" ]; then
      mv "${file}.running.now" "${file}.running.before"
    fi
    ;;
  replaced)
    [ -s "${file}.running.before" ] && [ -s "${file}.running.now" ] || exit 0
    if cmp -s "${file}.running.before" "${file}.running.now"; then
      exit 1
    fi
    exit 0
    ;;
  *) usage ;;
esac
