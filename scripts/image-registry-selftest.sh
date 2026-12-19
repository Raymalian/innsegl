#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/image-registry.sh, watched failing before it existed (ADR-0087).
#
# WHY THIS EXISTS. CI publishes one image per input commit and signs it. The
# name an image is published under is the name a host later asks for, so it
# is computed in one place; and CI must not rebuild and move a name that is
# already published and signed.
#
# WHAT IS STUBBED. `docker` and the verifier are fakes on PATH, and
# image-bundle.sh is replaced by a fake that records the build. No daemon, no
# registry, no network.
#
# CASES
#   names    1. a clean checkout             -> the three names, each carrying
#               the commits of its own inputs and the platform
#            2. no registry named            -> refused
#            3. a registry in capitals       -> refused
#            4. a dirty input commit         -> refused
#   publish  5. nothing published yet        -> built once, three pushed, three
#               `name@digest` lines written
#            6. all three published, signed  -> nothing built, nothing pushed,
#               an empty list
#            7. one not signed               -> built, only that one pushed
#            8. a dirty checkout             -> refused, nothing built
#            9. a push that fails            -> fails, and its line is not written
#           10. no output file               -> usage, exit 2
#
# USAGE
#   scripts/image-registry-selftest.sh

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
REGISTRY="$ROOT/scripts/image-registry.sh"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2" >&2; return 0; }

if [ ! -x "$REGISTRY" ]; then
  echo "image-registry-selftest: $REGISTRY is missing or not executable" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"
export CALLS="$TMP/calls"

# docker: version, tag, push, inspect. A pushed name gets a digest made from
# the name, so each line written can be told apart.
cat > "$TMP/bin/docker" <<'SH'
#!/usr/bin/env bash
case "$1" in
  version) echo "linux/amd64" ;;
  tag) echo "tag $2 $3" >> "$CALLS" ;;
  push)
    echo "push $2" >> "$CALLS"
    case "$2" in *"${PUSH_FAILS:-no-such}"*) exit 1 ;; esac ;;
  inspect)
    ref="${*: -1}"
    printf '%s@sha256:%064d\n' "${ref%:*}" "$(printf '%s' "$ref" | cksum | cut -d' ' -f1)" ;;
  *) echo "unexpected docker $*" >&2; exit 1 ;;
esac
SH
# The verifier: `verify ... <name>` succeeds for a name listed in SIGNED.
cat > "$TMP/bin/fake-cosign" <<'SH'
#!/usr/bin/env bash
ref="${*: -1}"
echo "verify $ref" >> "$CALLS"
case " ${SIGNED:-} " in *" $ref "*) exit 0 ;; esac
exit 1
SH
cat > "$TMP/bin/fake-bundle" <<'SH'
#!/usr/bin/env bash
echo "bundle $* platform=${INNSEGL_IMAGE_PLATFORM:-}" >> "$CALLS"
exit "${BUILD_RC:-0}"
SH
chmod +x "$TMP/bin/"*

export PATH="$TMP/bin:$PATH"
export COSIGN="$TMP/bin/fake-cosign"
export INNSEGL_IMAGE_BUNDLE_SCRIPT="$TMP/bin/fake-bundle"
export INNSEGL_IMAGE_SIGNER="https://example.test/workflow@refs/heads/main"
export INNSEGL_IMAGE_ISSUER="https://issuer.example.test"
export INNSEGL_IMAGE_REGISTRY="registry.example.test/org/name"
export INNSEGL_DEPLOY_COMMIT=aaaaaaaaaaaa
export INNSEGL_GO_IMAGE_COMMIT=bbbbbbbbbbbb
export INNSEGL_UI_IMAGE_COMMIT=cccccccccccc
export INNSEGL_BACKUP_IMAGE_COMMIT=dddddddddddd

R="registry.example.test/org/name"
N_RT="$R/innsegl:bbbbbbbbbbbb-linux-amd64"
N_API="$R/innsegl-api:bbbbbbbbbbbb-cccccccccccc-linux-amd64"
N_BK="$R/innsegl-backup:dddddddddddd-linux-amd64"

run() {  # run <args...>: sets rc and out
  : > "$CALLS"
  out="$("$REGISTRY" "$@" 2>&1)"
  rc=$?
}
count() { grep -c "$1" "$CALLS" || true; }

run names
want="innsegl:bundle|$N_RT
innsegl-api:bundle|$N_API
innsegl-backup:bundle|$N_BK"
if [ "$rc" = 0 ] && [ "$out" = "$want" ]; then
  ok "1. each name carries the commits of its own inputs and the platform"
else
  bad "1. each name carries the commits of its own inputs and the platform" "rc=$rc $out"
fi

INNSEGL_IMAGE_REGISTRY='' run names
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'INNSEGL_IMAGE_REGISTRY'; then
  ok "2. no registry named is refused"
else
  bad "2. no registry named is refused" "rc=$rc $out"
fi

INNSEGL_IMAGE_REGISTRY='registry.example.test/Org/name' run names
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'lower case'; then
  ok "3. a registry in capitals is refused"
else
  bad "3. a registry in capitals is refused" "rc=$rc $out"
fi

INNSEGL_GO_IMAGE_COMMIT=bbbbbbbbbbbb-dirty run names
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'dirty'; then
  ok "4. a dirty input commit is refused"
else
  bad "4. a dirty input commit is refused" "rc=$rc $out"
fi

list="$TMP/list"
run publish "$list"
if [ "$rc" = 0 ] && [ "$(count '^bundle build')" = 1 ] && [ "$(count '^push ')" = 3 ] &&
  [ "$(wc -l < "$list" | tr -d ' ')" = 3 ] &&
  grep -q "^$R/innsegl@sha256:[0-9a-f]\{64\}$" "$list" &&
  grep -q "^$R/innsegl-api@sha256:[0-9a-f]\{64\}$" "$list" &&
  grep -q "^$R/innsegl-backup@sha256:[0-9a-f]\{64\}$" "$list" &&
  grep -q 'platform=linux/amd64' "$CALLS"; then
  ok "5. nothing published: built once, three pushed, three digests written"
else
  bad "5. nothing published: built once, three pushed, three digests written" "rc=$rc $out $(cat "$CALLS" "$list" 2>&1)"
fi

SIGNED="$N_RT $N_API $N_BK" run publish "$list"
if [ "$rc" = 0 ] && [ "$(count '^bundle')" = 0 ] && [ "$(count '^push ')" = 0 ] && [ ! -s "$list" ] && [ -e "$list" ]; then
  ok "6. all three published and signed: nothing built or pushed"
else
  bad "6. all three published and signed: nothing built or pushed" "rc=$rc $out $(cat "$CALLS")"
fi

SIGNED="$N_RT $N_BK" run publish "$list"
if [ "$rc" = 0 ] && [ "$(count '^bundle build')" = 1 ] && [ "$(count '^push ')" = 1 ] &&
  grep -q "^push $N_API$" "$CALLS" && [ "$(wc -l < "$list" | tr -d ' ')" = 1 ] &&
  grep -q "^$R/innsegl-api@sha256:" "$list"; then
  ok "7. one not signed: only that one is pushed"
else
  bad "7. one not signed: only that one is pushed" "rc=$rc $out $(cat "$CALLS")"
fi

INNSEGL_DEPLOY_COMMIT=aaaaaaaaaaaa-dirty run publish "$list"
if [ "$rc" = 1 ] && [ "$(count '^bundle')" = 0 ] && [ "$(count '^push ')" = 0 ]; then
  ok "8. a dirty checkout is refused before anything is built"
else
  bad "8. a dirty checkout is refused before anything is built" "rc=$rc $out"
fi

PUSH_FAILS="innsegl-api:" run publish "$list"
if [ "$rc" != 0 ] && ! grep -q "innsegl-api@" "$list"; then
  ok "9. a push that fails stops, and its line is not written"
else
  bad "9. a push that fails stops, and its line is not written" "rc=$rc $out $(cat "$list")"
fi

run publish
if [ "$rc" = 2 ]; then
  ok "10. no output file is a usage error"
else
  bad "10. no output file is a usage error" "rc=$rc $out"
fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
