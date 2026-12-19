#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Self-test for scripts/test-suite.sh.
#
# The gate passes on this repository and is meant to, which is exactly when a
# gate can be worthless. So each way a wrapper reached a destructive package is
# reproduced in a fixture and the gate is required to go red — and the two cases
# that keep it honest, an ordinary package and a quiet host, are required to
# leave it green.
#
# THE CASE THAT MATTERS MOST IS THE LAST ONE. A gate that refused everything
# would pass every red case here and be indistinguishable from a working one
# until somebody tried to run the suite. #275 is not "stop the tests"; it is
# "stop reaching two of them while there is something to destroy".
#
# POSIX sh, for scripts/no-published-specs.sh's reason: the gate it tests runs
# from a Makefile, from CI and from a Go TestMain, and a selftest that needed a
# shell the gate does not need would be testing a different thing.

set -u

GATE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)/test-suite.sh"
REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"

pass=0; fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"
        [ -n "${2:-}" ] && printf '        %s\n' "$2"; return 0; }

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

# ---------------------------------------------------------------------------
# A HOST WITH NOTHING RUNNING. Both packages stay reachable, and the suite is
# the tree it always was.
# ---------------------------------------------------------------------------
printf '\nno deployment running\n'

out="$(INNSEGL_SUITE_STACK=absent "${GATE}" packages 2>/dev/null)"
[ "${out}" = "./..." ] && ok "the suite is \`./...\`, unchanged" \
  || bad "the suite is \`./...\`, unchanged" "got: ${out}"

INNSEGL_SUITE_STACK=absent "${GATE}" guard ./test/smoke >/dev/null 2>&1
[ $? -eq 0 ] && ok "test/smoke is not refused" \
  || bad "test/smoke is not refused" "this would be a ban, not a gate"

INNSEGL_SUITE_STACK=absent "${GATE}" guard ./test/failure >/dev/null 2>&1
[ $? -eq 0 ] && ok "test/failure is not refused" \
  || bad "test/failure is not refused" "this would be a ban, not a gate"

[ "$(INNSEGL_SUITE_STACK=absent "${GATE}" state)" = "absent" ] \
  && ok "state answers \`absent\`" \
  || bad "state answers \`absent\`" "got: $(INNSEGL_SUITE_STACK=absent "${GATE}" state)"

# ---------------------------------------------------------------------------
# A HOST WITH THE DEPLOYMENT UP. The three occurrences of #275, each as the
# command that produced it.
# ---------------------------------------------------------------------------
printf '\ndeployment up\n'

for pkg in test/smoke test/failure; do
  out="$(INNSEGL_SUITE_STACK=up "${GATE}" guard "./${pkg}" 2>&1)"; rc=$?
  if [ "${rc}" -eq 9 ] && printf '%s' "${out}" | grep -q "REFUSED"; then
    ok "${pkg} is refused, exit 9"
  else
    bad "${pkg} is refused, exit 9" "exit ${rc}: $(printf '%s' "${out}" | head -2)"
  fi

  # A REFUSAL THAT OFFERS NOTHING STRANDS THE WORK. Measured on this project:
  # a gate whose message named the wrong command left nineteen finished files
  # unsigned.
  if printf '%s' "${out}" | grep -q "TO RUN IT PROPERLY" &&
     printf '%s' "${out}" | grep -q "make innsegl-down" &&
     printf '%s' "${out}" | grep -q "INNSEGL_ALLOW_DESTRUCTIVE_TESTS=${pkg}"; then
    ok "  and it says how to run ${pkg} properly, and how to mean it"
  else
    bad "  and it says how to run ${pkg} properly, and how to mean it" \
        "a gate that blocks and offers nothing is worse than no gate"
  fi

  # And it names what is at risk rather than leaving the reader to remember.
  printf '%s' "${out}" | grep -q "What is running" \
    && ok "  and it names what is running" \
    || bad "  and it names what is running" "the refusal is unevidenced"
done

# THE WHOLE TREE AS ONE OPERAND — the shape every one of the five call sites had.
out="$(INNSEGL_SUITE_STACK=up "${GATE}" guard ./... 2>&1)"; rc=$?
if [ "${rc}" -eq 9 ] &&
   printf '%s' "${out}" | grep -q "test/smoke" &&
   printf '%s' "${out}" | grep -q "test/failure"; then
  ok "\`./...\` is refused, and names BOTH packages"
else
  bad "\`./...\` is refused, and names BOTH packages" "exit ${rc}"
fi

# THE CONTROL. An ordinary package must run with the deployment up, or this is a
# gate against testing rather than against two packages.
INNSEGL_SUITE_STACK=up "${GATE}" guard ./internal/ledger >/dev/null 2>&1
[ $? -eq 0 ] && ok "an ordinary package still runs with the deployment up" \
  || bad "an ordinary package still runs with the deployment up" \
         "the gate refuses the suite, not the two packages"

# THE NAMED OPT-OUT RELEASES EXACTLY WHAT IT NAMES. teardown-guard.sh measured
# the opposite on a real teardown: an opt-out listing three volumes released
# only one of them.
out="$(INNSEGL_SUITE_STACK=up INNSEGL_ALLOW_DESTRUCTIVE_TESTS=test/smoke \
  "${GATE}" guard ./test/smoke 2>&1)"; rc=$?
[ "${rc}" -eq 0 ] && ok "naming test/smoke releases test/smoke" \
  || bad "naming test/smoke releases test/smoke" "exit ${rc}: $(printf '%s' "${out}" | head -2)"

out="$(INNSEGL_SUITE_STACK=up INNSEGL_ALLOW_DESTRUCTIVE_TESTS=test/smoke \
  "${GATE}" guard ./test/failure 2>&1)"; rc=$?
[ "${rc}" -eq 9 ] && ok "and it does NOT release test/failure" \
  || bad "and it does NOT release test/failure" \
         "exit ${rc} — one keystroke would destroy the other package's target"

out="$(INNSEGL_SUITE_STACK=up INNSEGL_ALLOW_DESTRUCTIVE_TESTS='test/smoke,test/failure' \
  "${GATE}" guard ./... 2>&1)"; rc=$?
[ "${rc}" -eq 0 ] && ok "naming both releases both" \
  || bad "naming both releases both" "exit ${rc}"

# THE PACKAGE LIST. With the deployment up the suite is explicit and the two are
# gone — and everything else is still there, which is the half a `grep -v` gets
# wrong quietly.
listed="$(INNSEGL_SUITE_STACK=up "${GATE}" packages "${REPO}" 2>/dev/null)"
if printf '%s\n' "${listed}" | grep -qE '/test/smoke$|/test/failure$'; then
  bad "the explicit suite drops test/smoke and test/failure" "one of them is still in the list"
else
  ok "the explicit suite drops test/smoke and test/failure"
fi
if printf '%s\n' "${listed}" | grep -q '/internal/ledger$' &&
   printf '%s\n' "${listed}" | grep -q '/test/contract$'; then
  ok "  and keeps internal/ledger and test/contract"
else
  bad "  and keeps internal/ledger and test/contract" \
      "an exclusion that takes the suite with it is the worse failure"
fi

# Every destructive row explains itself, or the refusal prints a blank reason.
for pkg in $("${GATE}" destructive); do
  out="$(INNSEGL_SUITE_STACK=up "${GATE}" guard "${pkg}" 2>&1)"
  printf '%s' "${out}" | grep -q "^      [A-Za-z]" \
    && ok "${pkg} says what it does to a deployment" \
    || bad "${pkg} says what it does to a deployment" "the refusal has no reason in it"
done

# ---------------------------------------------------------------------------
# THE GATE ON WRAPPERS. The half that stops the sixth call site: documenting the
# rule did not work twice, so a wrapper that decides for itself fails a build.
# ---------------------------------------------------------------------------
printf '\nwrappers\n'

wrapper_fixture() {
  d="${TMP}/$1"; mkdir -p "${d}/scripts" "${d}/.github/workflows"
  printf '#!/bin/sh\n# a gate of its own\nexit 0\n' >"${d}/scripts/something.sh"
  printf 'all:\n\techo hi\n' >"${d}/Makefile"
  printf '%s' "${d}"
}

# A NEW WRAPPER THAT FORGETS — the exact line coverage-floors.sh carried.
d="$(wrapper_fixture forgot)"
printf '#!/bin/sh\ngo test ./... -race\n' >"${d}/scripts/new-gate.sh"
out="$("${GATE}" gate "${d}" 2>&1)"; rc=$?
if [ "${rc}" -eq 10 ] && printf '%s' "${out}" | grep -q "new-gate.sh"; then
  ok "a wrapper with a bare \`go test ./...\` is caught, and named"
else
  bad "a wrapper with a bare \`go test ./...\` is caught, and named" \
      "exit ${rc}: $(printf '%s' "${out}" | head -3)"
fi

# AND IT SAYS WHAT TO WRITE INSTEAD.
printf '%s' "${out}" | grep -q "scripts/test-suite.sh packages" \
  && ok "  and it says what to write instead" \
  || bad "  and it says what to write instead" "a gate that blocks and offers nothing"

# A MAKEFILE TARGET — the second and third occurrences were here.
d="$(wrapper_fixture makefile)"
printf 'test:\n\tgo test ./... -race\n' >"${d}/Makefile"
"${GATE}" gate "${d}" >/dev/null 2>&1
[ $? -eq 10 ] && ok "a Makefile target is caught too" \
  || bad "a Makefile target is caught too" "two of the five call sites were here"

# A CI WORKFLOW.
d="$(wrapper_fixture workflow)"
printf 'jobs:\n  test:\n    steps:\n      - run: go test ./... -race\n' \
  >"${d}/.github/workflows/ci.yml"
"${GATE}" gate "${d}" >/dev/null 2>&1
[ $? -eq 10 ] && ok "a CI workflow step is caught too" \
  || bad "a CI workflow step is caught too" "a runner is safe; the line gets copied"

# A COMMENT IS NOT A CALL SITE. If explaining the rule tripped the gate, nobody
# would explain the rule — and this file, and every header above, is explanation.
d="$(wrapper_fixture comment)"
printf '#!/bin/sh\n# this used to be `go test ./...` and that was the bug\nexit 0\n' \
  >"${d}/scripts/explained.sh"
"${GATE}" gate "${d}" >/dev/null 2>&1
[ $? -eq 0 ] && ok "a comment about \`go test ./...\` does NOT fire" \
  || bad "a comment about \`go test ./...\` does NOT fire" \
         "the gate would forbid its own documentation"

# A WRAPPER THAT ASKS. The shape every wrapper in this repository now has.
d="$(wrapper_fixture asks)"
cat >"${d}/scripts/good-gate.sh" <<'EOF'
#!/bin/sh
INNSEGL_SUITE_STACK="$(scripts/test-suite.sh state)"; export INNSEGL_SUITE_STACK
PKGS="$(scripts/test-suite.sh packages)" || exit 1
go test ${PKGS} -race
EOF
"${GATE}" gate "${d}" >/dev/null 2>&1
[ $? -eq 0 ] && ok "a wrapper that asks passes" \
  || bad "a wrapper that asks passes" "the gate would refuse the fix it demands"

# -coverpkg=./... SELECTS WHAT IS INSTRUMENTED, NOT WHAT RUNS.
d="$(wrapper_fixture coverpkg)"
printf '#!/bin/sh\ngo test ${PKGS} -coverpkg=./... -race\n' >"${d}/scripts/cov.sh"
"${GATE}" gate "${d}" >/dev/null 2>&1
[ $? -eq 0 ] && ok "\`-coverpkg=./...\` does NOT fire" \
  || bad "\`-coverpkg=./...\` does NOT fire" "it instruments packages; it does not run them"

# THE CONTROL THAT KEEPS ALL OF THE ABOVE HONEST: this repository passes.
out="$("${GATE}" gate "${REPO}" 2>&1)"; rc=$?
[ "${rc}" -eq 0 ] && ok "this repository has no wrapper that decides for itself" \
  || bad "this repository has no wrapper that decides for itself" \
         "$(printf '%s' "${out}" | head -6)"

# ---------------------------------------------------------------------------
# SHARDS (RM-386, #739). CI splits the suite across runners. A package that
# lands in no shard is a test that silently stopped running, so the split is
# held to: every package in exactly one shard, and a value that is not a shard
# is refused rather than read as "everything" or "nothing".
# ---------------------------------------------------------------------------
printf '\nshards\n'

# A module of its own, so the rows do not depend on this repository's packages.
shard_fixture() {
  d="${TMP}/shard-$1"; mkdir -p "${d}"
  printf 'module example.test/m\n\ngo 1.22\n' >"${d}/go.mod"
  for p in a b c d e; do
    mkdir -p "${d}/${p}"
    printf 'package %s\n' "${p}" >"${d}/${p}/${p}.go"
  done
  mkdir -p "${d}/test/smoke" "${d}/test/failure"
  printf '//go:build destructive\n\npackage smoke\n' >"${d}/test/smoke/s.go"
  printf '//go:build destructive\n\npackage failure\n' >"${d}/test/failure/f.go"
  # a and b are the heavy ones; e has no recorded weight at all.
  printf '# comment\nexample.test/m/a 100\nexample.test/m/b 100\nexample.test/m/c 1\nexample.test/m/d 1\n' \
    >"${d}/weights.txt"
  printf '%s' "${d}"
}
shard() { # shard <state> <i/n> <fixture>
  INNSEGL_SUITE_STACK="$1" INNSEGL_SUITE_SHARD="$2" INNSEGL_SUITE_WEIGHTS="$3/weights.txt" \
    "${GATE}" packages "$3" 2>/dev/null
}
union() { # union <state> <n> <fixture>: every shard's packages, one per line
  i=1
  while [ "${i}" -le "$2" ]; do shard "$1" "${i}/$2" "$3"; i=$((i + 1)); done
}

fx="$(shard_fixture main)"
whole="$(cd "${fx}" && go list -tags destructive ./... | sort)"
quiet="$(printf '%s\n' "${whole}" | grep -v '/test/')"

for n in 1 2 3 4; do
  got="$(union absent "${n}" "${fx}")"
  [ "$(printf '%s\n' "${got}" | sort)" = "${whole}" ] \
    && ok "${n} shard(s) together are the whole suite" \
    || bad "${n} shard(s) together are the whole suite" \
           "got: $(printf '%s' "${got}" | tr '\n' ' ')"
  [ -z "$(printf '%s\n' "${got}" | sort | uniq -d)" ] \
    && ok "no package is in two of ${n} shard(s)" \
    || bad "no package is in two of ${n} shard(s)" \
           "twice: $(printf '%s\n' "${got}" | sort | uniq -d | tr '\n' ' ')"
done

printf '%s\n' "$(union absent 3 "${fx}")" | grep -qx 'example.test/m/e' \
  && ok "a package with no recorded weight still runs" \
  || bad "a package with no recorded weight still runs"

one="$(shard absent 1/2 "${fx}")"; two="$(shard absent 2/2 "${fx}")"
if { printf '%s\n' "${one}" | grep -qx 'example.test/m/a' && printf '%s\n' "${two}" | grep -qx 'example.test/m/b'; } ||
   { printf '%s\n' "${one}" | grep -qx 'example.test/m/b' && printf '%s\n' "${two}" | grep -qx 'example.test/m/a'; }; then
  ok "the two heaviest packages are in different shards"
else
  bad "the two heaviest packages are in different shards" \
      "1/2: $(printf '%s' "${one}" | tr '\n' ' ') 2/2: $(printf '%s' "${two}" | tr '\n' ' ')"
fi

[ "$(shard absent 1/3 "${fx}")" = "$(shard absent 1/3 "${fx}")" ] && [ -n "$(shard absent 1/3 "${fx}")" ] \
  && ok "a shard is the same list every time it is asked for" \
  || bad "a shard is the same list every time it is asked for"

got="$(union up 3 "${fx}" | sort)"
[ "${got}" = "${quiet}" ] \
  && ok "with the deployment up, no shard holds a destructive package" \
  || bad "with the deployment up, no shard holds a destructive package" \
         "got: $(printf '%s' "${got}" | tr '\n' ' ')"

for v in 0/4 5/4 4 a/b 1/0 1/4/2 -1/4 '1 /4' /4 1/; do
  out="$(INNSEGL_SUITE_STACK=absent INNSEGL_SUITE_SHARD="${v}" INNSEGL_SUITE_WEIGHTS="${fx}/weights.txt" \
    "${GATE}" packages "${fx}" 2>/dev/null)"; rc=$?
  [ "${rc}" -eq 2 ] && [ -z "${out}" ] \
    && ok "\`${v}\` is refused, and names no package" \
    || bad "\`${v}\` is refused, and names no package" "exit ${rc}, printed: ${out}"
done

# More shards than packages: an empty operand list would make `go test` run
# the current directory alone and report success.
out="$(shard absent 9/9 "${fx}")"; rc=$?
[ "${rc}" -eq 2 ] && [ -z "${out}" ] \
  && ok "a shard that would be empty is refused" \
  || bad "a shard that would be empty is refused" "exit ${rc}, printed: ${out}"

out="$(INNSEGL_SUITE_STACK=absent INNSEGL_SUITE_SHARD= "${GATE}" packages "${fx}" 2>/dev/null)"
[ "${out}" = "./..." ] \
  && ok "with no shard asked for, the suite is \`./...\`, unchanged" \
  || bad "with no shard asked for, the suite is \`./...\`, unchanged" "got: ${out}"

out="$(INNSEGL_SUITE_STACK=absent INNSEGL_SUITE_SHARD=1/2 INNSEGL_SUITE_WEIGHTS="${fx}/absent.txt" \
  "${GATE}" packages "${fx}" 2>/dev/null)"; rc=$?
[ "${rc}" -eq 2 ] && [ -z "${out}" ] \
  && ok "a weights file that is not there is refused" \
  || bad "a weights file that is not there is refused" "exit ${rc}, printed: ${out}"

# THE WORKFLOW HAS TO ASK FOR EVERY SHARD. `3/4` left out of a matrix is a
# quarter of the suite that no runner was ever given.
d="$(wrapper_fixture shards-short)"
printf 'jobs:\n  t:\n    strategy:\n      matrix:\n        shard: ["1/4", "2/4", "4/4"]\n' \
  >"${d}/.github/workflows/ci.yml"
out="$("${GATE}" gate "${d}" 2>&1)"; rc=$?
[ "${rc}" -eq 10 ] && printf '%s' "${out}" | grep -q '3/4' \
  && ok "a workflow that leaves a shard out is caught, and the shard named" \
  || bad "a workflow that leaves a shard out is caught, and the shard named" \
         "exit ${rc}: $(printf '%s' "${out}" | head -3)"

d="$(wrapper_fixture shards-mixed)"
printf 'jobs:\n  t:\n    strategy:\n      matrix:\n        shard: ["1/2", "2/3"]\n' \
  >"${d}/.github/workflows/ci.yml"
"${GATE}" gate "${d}" >/dev/null 2>&1
[ $? -eq 10 ] && ok "a matrix that mixes shard counts is caught" \
  || bad "a matrix that mixes shard counts is caught"

d="$(wrapper_fixture shards-whole)"
printf 'jobs:\n  t:\n    strategy:\n      matrix:\n        shard: ["1/3", "2/3", "3/3"]\n' \
  >"${d}/.github/workflows/ci.yml"
"${GATE}" gate "${d}" >/dev/null 2>&1
[ $? -eq 0 ] && ok "a workflow that asks for every shard passes" \
  || bad "a workflow that asks for every shard passes"

# This repository's own weights name only packages that exist: a renamed
# package would otherwise keep a weight nothing reads.
stale=""
while read -r pkg _; do
  case "${pkg}" in ''|'#'*) continue ;; esac
  [ -d "${REPO}/${pkg#innsegl.dev/innsegl/}" ] || stale="${stale} ${pkg}"
done <"${REPO}/scripts/test-suite-weights.txt"
[ -z "${stale}" ] && ok "every recorded weight names a package that exists" \
  || bad "every recorded weight names a package that exists" "gone:${stale}"

printf '\n%d passed, %d failed\n' "${pass}" "${fail}"
[ "${fail}" -eq 0 ]
