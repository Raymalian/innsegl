#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Self-test for scripts/coverage-merge.sh (RM-386, #739).
#
# The coverage floors are enforced on the shards' profiles together. A shard
# whose profile went missing would lower nothing it did not cover alone and
# could pass unnoticed, so the merge is held to: every profile it was told to
# expect is there, each is a whole profile of the same mode, and no line of
# any of them is lost.

set -u

MERGE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)/coverage-merge.sh"

pass=0; fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"
        [ -n "${2:-}" ] && printf '        %s\n' "$2"; return 0; }

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

printf 'mode: atomic\nm/a/a.go:1.1,2.2 1 3\nm/b/b.go:1.1,2.2 2 0\n' >"${TMP}/one.out"
printf 'mode: atomic\nm/a/a.go:1.1,2.2 1 0\nm/b/b.go:1.1,2.2 2 5\n' >"${TMP}/two.out"
printf 'mode: set\nm/a/a.go:1.1,2.2 1 1\n' >"${TMP}/set.out"
printf 'm/a/a.go:1.1,2.2 1 1\n' >"${TMP}/headless.out"
: >"${TMP}/empty.out"
printf 'mode: atomic\n' >"${TMP}/bare.out"

printf '\ncoverage merge\n'

out="${TMP}/merged.out"
"${MERGE}" "${out}" 2 "${TMP}/one.out" "${TMP}/two.out" >/dev/null 2>&1; rc=$?
if [ "${rc}" -eq 0 ] && [ "$(head -1 "${out}")" = "mode: atomic" ] &&
   [ "$(grep -c '^mode:' "${out}")" -eq 1 ] && [ "$(grep -vc '^mode:' "${out}")" -eq 4 ]; then
  ok "two profiles become one, with one mode line and every block"
else
  bad "two profiles become one, with one mode line and every block" \
      "exit ${rc}: $(tr '\n' '|' <"${out}" 2>/dev/null)"
fi

refused() { # refused <id and name> <expected count> <profile>...
  name="$1"; shift
  rm -f "${TMP}/r.out"
  "${MERGE}" "${TMP}/r.out" "$@" >/dev/null 2>&1; rc=$?
  [ "${rc}" -ne 0 ] && [ ! -e "${TMP}/r.out" ] && ok "${name}" \
    || bad "${name}" "exit ${rc}; output written: $([ -e "${TMP}/r.out" ] && echo yes || echo no)"
}

refused "a shard's profile that is missing is refused" 2 "${TMP}/one.out"
refused "more profiles than shards is refused" 1 "${TMP}/one.out" "${TMP}/two.out"
refused "a profile that is not there is refused" 2 "${TMP}/one.out" "${TMP}/absent.out"
refused "an empty profile is refused" 2 "${TMP}/one.out" "${TMP}/empty.out"
refused "a profile with no mode line is refused" 2 "${TMP}/one.out" "${TMP}/headless.out"
refused "a profile of another mode is refused" 2 "${TMP}/one.out" "${TMP}/set.out"
refused "a profile that covers nothing is refused" 2 "${TMP}/one.out" "${TMP}/bare.out"
refused "a count that is not a number is refused" all "${TMP}/one.out" "${TMP}/two.out"

printf '\n%d passed, %d failed\n' "${pass}" "${fail}"
[ "${fail}" -eq 0 ]
