#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# coverage-merge.sh: one coverage profile from the shards' profiles
# (RM-386, #739).
#
# USAGE
#   scripts/coverage-merge.sh <out> <count> <profile>...
#
# CI runs the suite in shards, each writing a profile with -coverpkg=./...,
# and the floors are enforced once on all of them together. The same block
# appears in every shard's profile; scripts/coverage-floors.sh and
# `go tool cover` both sum a block's counts, so the merge is the profiles one
# after another under a single mode line.
#
# What it refuses matters more than what it writes. A floor checked against
# three profiles of four can pass while a quarter of the suite contributed
# nothing, so the number of profiles is stated by the caller and held to, and
# each profile has to be a whole one of the same mode.
#
# EXIT
#   0   <out> written
#   1   refused; <out> is not written
#   2   this script's own command line was not understood

set -u

[ $# -ge 3 ] || { echo "usage: coverage-merge.sh <out> <count> <profile>..." >&2; exit 2; }
out="$1"; want="$2"; shift 2

refuse() { printf 'coverage-merge: %s\n' "$1" >&2; exit 1; }

case "${want}" in
  ''|*[!0-9]*) refuse "the profile count \`${want}\` is not a number" ;;
esac
[ "$#" -eq "${want}" ] || refuse "expected ${want} profile(s), got $#: a shard's profile is missing, or there is one too many"

mode=""
for p in "$@"; do
  [ -s "${p}" ] || refuse "${p} is missing or empty"
  first="$(head -1 "${p}")"
  case "${first}" in
    'mode: '*) : ;;
    *) refuse "${p} does not start with a mode line" ;;
  esac
  [ -n "${mode}" ] || mode="${first}"
  [ "${first}" = "${mode}" ] || refuse "${p} is \`${first}\`, the others are \`${mode}\`"
  [ "$(grep -vc '^mode:' "${p}")" -gt 0 ] || refuse "${p} covers nothing"
done

tmp="${out}.tmp.$$"
{
  printf '%s\n' "${mode}"
  for p in "$@"; do grep -v '^mode:' "${p}"; done
} >"${tmp}" || { rm -f "${tmp}"; refuse "could not write ${out}"; }
mv "${tmp}" "${out}" || { rm -f "${tmp}"; refuse "could not write ${out}"; }
printf 'coverage-merge: %s profile(s) into %s, %s\n' "$#" "${out}" "${mode}"
