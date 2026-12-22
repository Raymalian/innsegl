#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/pull-test-images.sh, driven against scratch trees and a stand-in
# `docker` that can be told to fail a number of pulls.
#
# Each case changes one thing. A script that pulled nothing, retried nothing
# or passed on a pull that never worked fails here.
set -uo pipefail

PULL="${INNSEGL_PULL_TEST_IMAGES:-$(cd "$(dirname "$0")" && pwd)/pull-test-images.sh}"
pass=0
fail=0
ok()  { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1" >&2; [ -z "${2-}" ] || printf '%s\n' "$2" | sed 's/^/        | /' >&2; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

DIGEST="sha256:$(printf '%064d' 1)"

# A stand-in docker: `docker pull IMAGE` fails while $WORK/fail/<n> says so,
# and records every call.
mkdir -p "$WORK/bin" "$WORK/fail"
cat > "$WORK/bin/docker" <<SH
#!/bin/sh
[ "\$1" = pull ] || { echo "unexpected docker \$*" >&2; exit 2; }
for a in "\$@"; do image="\$a"; done
key="\$(printf '%s' "\$image" | tr '/:@' '___')"
echo "\$image" >> "$WORK/calls"
left="\$(cat "$WORK/fail/\$key" 2>/dev/null || echo 0)"
if [ "\$left" -gt 0 ]; then
  echo \$((left - 1)) > "$WORK/fail/\$key"
  echo "failed to copy: httpReadSeeker: failed open: failed to do request: EOF" >&2
  exit 1
fi
echo "pulled \$image"
SH
chmod +x "$WORK/bin/docker"
fails() { printf '%s' "$2" > "$WORK/fail/$(printf '%s' "$1" | tr '/:@' '___')"; }

# tree <name> — compose files and Go files naming four images, one of them
# built locally and so never pulled.
tree() {
  local r="$WORK/$1"
  mkdir -p "$r/deploy/compose" "$r/internal/x" "$r/.worktrees/other/internal/y"
  printf 'x-images:\n  a: &a\n    registry.test/one:1.0@%s\nservices:\n  s:\n    image: two:2@%s\n  t:\n    image: ${INNSEGL_IMAGE:-innsegl:local}\n' \
    "$DIGEST" "$DIGEST" > "$r/deploy/compose/stack.yml"
  printf 'package x\n\nconst (\n\tthreeImage = "registry.test/three:v3"\n\tbuiltImage = "innsegl-test-built:abc"\n\taddr = "localhost:8080"\n)\n' > "$r/internal/x/x_test.go"
  printf 'package y\n\nconst strayImage = "registry.test/stray:1"\n' > "$r/.worktrees/other/internal/y/y_test.go"
  printf '%s' "$r"
}
run() { : > "$WORK/calls"; PATH="$WORK/bin:$PATH" INNSEGL_PULL_WAIT=0 "$PULL" "$@" 2>&1; }

r="$(tree list)"
out="$("$PULL" --list "$r" 2>&1)"; rc=$?
want="registry.test/one:1.0@${DIGEST}
registry.test/three:v3
two:2@${DIGEST}"
if [ "$rc" -eq 0 ] && [ "$out" = "$want" ]; then
  ok "the list is every image a compose file pins and every image constant in Go, once, and nothing built here"
else
  bad "the list is wrong (rc=$rc)" "$out"
fi

out="$(run "$r")"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(sort -u "$WORK/calls")" = "$want" ] && [ "$(wc -l < "$WORK/calls" | tr -d ' ')" -eq 3 ]; then
  ok "every image is pulled once when every pull works"
else
  bad "a clean run did not pull each image once (rc=$rc)" "$out"
fi

fails "registry.test/three:v3" 2
out="$(run "$r")"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(grep -c '^registry.test/three:v3$' "$WORK/calls")" -eq 3 ] &&
   printf '%s' "$out" | grep -q 'registry.test/three:v3.*attempt 3'; then
  ok "a pull that fails twice is tried a third time, and the run passes and says so"
else
  bad "a pull that failed twice was not retried to success (rc=$rc)" "$out"
fi

fails "two:2@${DIGEST}" 99
out="$(run "$r")"; rc=$?
if [ "$rc" -eq 1 ] && [ "$(grep -c '^two:2@' "$WORK/calls")" -eq 4 ] &&
   printf '%s' "$out" | grep -q "two:2@${DIGEST} could not be pulled in 4 attempts" &&
   printf '%s' "$out" | grep -q 'failed to do request: EOF' &&
   [ "$(grep -c '^registry.test/one:1.0@' "$WORK/calls")" -eq 1 ]; then
  ok "a pull that never works fails the run after 4 attempts, names the image and the last error, and the others are still pulled"
else
  bad "a pull that never works was not refused as it should be (rc=$rc)" "$out"
fi
fails "two:2@${DIGEST}" 0

out="$(INNSEGL_PULL_ATTEMPTS=2 run "$r" >/dev/null; fails "registry.test/one:1.0@${DIGEST}" 2; INNSEGL_PULL_ATTEMPTS=2 run "$r")"; rc=$?
if [ "$rc" -eq 1 ] && [ "$(grep -c '^registry.test/one:1.0@' "$WORK/calls")" -eq 2 ]; then
  ok "the number of attempts is a setting"
else
  bad "INNSEGL_PULL_ATTEMPTS was not honoured (rc=$rc)" "$out"
fi
fails "registry.test/one:1.0@${DIGEST}" 0

mkdir -p "$WORK/empty/deploy/compose"
out="$(run "$WORK/empty")"; rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -q 'no image'; then
  ok "a tree that names no image is refused, not passed on nothing"
else
  bad "an empty tree passed (rc=$rc)" "$out"
fi

out="$(INNSEGL_PULL_ATTEMPTS=0 run "$r")"; rc=$?
if [ "$rc" -eq 2 ]; then ok "an attempt count of 0 is a usage error"; else bad "0 attempts was accepted (rc=$rc)" "$out"; fi

echo
echo "pull-test-images-selftest: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
