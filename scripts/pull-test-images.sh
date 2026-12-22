#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Pull every image the tests start, before any test runs, and try again when
# a pull fails.
#
# MEASURED on two CI runs a day apart: a registry closed the connection in
# the middle of a pull ("failed to do request: ... EOF"). The test that
# happened to need that image first reported that its stack did not come up,
# every test sharing the stack failed with it, and nothing in the code was
# wrong. A pull is the one step here where trying again is right: the image
# is named by the tree, a second attempt asks for the same bytes, and an
# image pinned by digest is checked against it whichever attempt fetches it.
# Nothing a test asserts is retried.
#
# The images are read from the tree, so a new one needs no entry here:
#   - every image a file under deploy/compose pins by digest
#   - every Go constant or variable whose name holds "Image"
# An image this repository builds (its name starts with "innsegl") is never
# pulled.
#
# USAGE
#   scripts/pull-test-images.sh [--list] [<repository root>]
#
#   --list   print the images, one a line, and pull nothing
#
# SETTINGS
#   INNSEGL_PULL_ATTEMPTS   attempts per image (default 4, at least 1)
#   INNSEGL_PULL_WAIT       seconds before the second attempt; doubled before
#                           each one after it (default 5)
#   INNSEGL_PULL_PARALLEL   images pulled at a time (default 4, at least 1)
#
# EXIT
#   0  every image is present
#   1  an image could not be pulled in the attempts allowed, or the tree
#      names no image
#   2  usage
set -uo pipefail

list_only=0
one=""
ROOT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --list) list_only=1 ;;
    --one) one="${2-}"; shift ;;   # internal: one image, as the parallel run calls it
    -*) echo "pull-test-images: unknown option $1" >&2; exit 2 ;;
    *) ROOT="$1" ;;
  esac
  shift
done
ROOT="${ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"

attempts="${INNSEGL_PULL_ATTEMPTS:-4}"
wait_first="${INNSEGL_PULL_WAIT:-5}"
parallel="${INNSEGL_PULL_PARALLEL:-4}"
for pair in "INNSEGL_PULL_ATTEMPTS:${attempts}:1" "INNSEGL_PULL_WAIT:${wait_first}:0" "INNSEGL_PULL_PARALLEL:${parallel}:1"; do
  name="${pair%%:*}"; rest="${pair#*:}"; value="${rest%%:*}"; floor="${rest##*:}"
  case "${value}" in
    ''|*[!0-9]*) echo "pull-test-images: ${name} is ${value}, not a whole number" >&2; exit 2 ;;
  esac
  if [ "${value}" -lt "${floor}" ]; then
    echo "pull-test-images: ${name} is ${value}; the least is ${floor}" >&2; exit 2
  fi
done

images() {
  {
    find "$ROOT" \( -name .git -o -name .worktrees -o -name node_modules -o -name vendor \) -prune -o \
      -type f -name '*.go' -print0 2>/dev/null |
      xargs -0 grep -hoE '[A-Za-z0-9_]*Image[A-Za-z0-9_]* *= *"[^"]+"' 2>/dev/null |
      sed -E 's/^[^"]*"([^"]+)"$/\1/'
    if [ -d "$ROOT/deploy/compose" ]; then
      find "$ROOT/deploy/compose" -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 2>/dev/null |
        xargs -0 grep -hoE '[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' 2>/dev/null
    fi
  } | grep -E '^[a-z0-9][a-z0-9./_-]*(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?$' | grep -v '^innsegl' | sort -u
}

pull_one() {
  local image="$1" n=1 pause="${wait_first}" err
  while :; do
    if err="$(docker pull --quiet "${image}" 2>&1 >/dev/null)"; then
      if [ "${n}" -gt 1 ]; then
        echo "pull-test-images: ${image} pulled on attempt ${n}"
      fi
      return 0
    fi
    if [ "${n}" -ge "${attempts}" ]; then
      echo "pull-test-images: ${image} could not be pulled in ${attempts} attempts; the last error: $(printf '%s' "${err}" | tail -n 1)" >&2
      return 1
    fi
    echo "pull-test-images: ${image} attempt ${n} failed ($(printf '%s' "${err}" | tail -n 1)); trying again in ${pause}s"
    sleep "${pause}"
    pause=$((pause * 2))
    n=$((n + 1))
  done
}

if [ -n "${one}" ]; then
  pull_one "${one}"
  exit $?
fi

found="$(images)"
if [ -z "${found}" ]; then
  echo "pull-test-images: found no image under ${ROOT}; refusing to pass on nothing" >&2
  exit 1
fi
if [ "${list_only}" -eq 1 ]; then
  printf '%s\n' "${found}"
  exit 0
fi

count="$(printf '%s\n' "${found}" | wc -l | tr -d ' ')"
# xargs ends 123 when any of its commands failed; every image is still tried.
if printf '%s\n' "${found}" | xargs -P "${parallel}" -I{} "$0" --one {} "$ROOT"; then
  echo "pull-test-images: all ${count} images are present"
  exit 0
fi
echo "pull-test-images: not every image could be pulled; see above" >&2
exit 1
