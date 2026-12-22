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
#   names    1. a clean checkout             -> the four names, each carrying
#               the commits of its own inputs and the platform
#            2. no registry named            -> refused
#            3. a registry in capitals       -> refused
#            4. a dirty input commit         -> refused
#   publish  5. nothing published yet        -> built once, four pushed, four
#               `name@digest` lines written
#            6. all four published, signed  -> nothing built, nothing pushed,
#               an empty list
#            7. one not signed               -> built, only that one pushed
#            8. a dirty checkout             -> refused, nothing built
#            9. a push that fails            -> fails, and its line is not written
#           10. no output file               -> usage, exit 2
#           28. built, and the secret check refuses -> nothing pushed, no line
#               written; the check saw the four built images before any push
#   fetch   11. four names, each signed by the fixed identity at a commit in
#               this checkout's history       -> each pulled by digest, checked,
#               and only then given the name compose runs
#           12. a name that is not published  -> refused: says so, and that CI
#               may still be building it; nothing pulled or named
#           13. published, no signature the verifier accepts -> refused
#           14. signed, at a commit this checkout's history does not hold
#                                             -> refused
#           15. a label that is not this checkout's -> refused, nothing named
#           16. an image for another platform  -> refused, nothing named
#           17. a pull that fails              -> refused, nothing named
#           18. a signer or issuer set on the host -> ignored: the verifier is
#               asked for the identity fixed in the script
#           19. a dirty checkout               -> refused, nothing asked
#           20. the verifier's answer names no digest -> refused, nothing pulled
#           21. no registry named              -> refused
#   source  22. no registry named              -> build
#           23. a registry named               -> registry
#           24. a registry, and INNSEGL_IMAGE_SOURCE=build -> build
#           25. INNSEGL_IMAGE_SOURCE is anything else -> refused
#   prune   26. pulled images of this registry that are not the four in use
#                                              -> removed; the four in use,
#               and images of other registries, are kept
#           27. a dirty checkout, or no registry -> removes nothing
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

# docker: version, tag, push, inspect, and for fetch: manifest inspect, pull
# and image inspect. A pushed name gets a digest made from the name, so each
# line written can be told apart.
cat > "$TMP/bin/docker" <<'SH'
#!/usr/bin/env bash
case "$1" in
  version) echo "linux/amd64" ;;
  tag) echo "tag $2 $3" >> "$CALLS" ;;
  manifest)
    echo "manifest $3" >> "$CALLS"
    # A name in MANIFEST_SLOW takes MANIFEST_SLOW_FOR seconds to answer.
    case " ${MANIFEST_SLOW:-} " in *" $3 "*) sleep "${MANIFEST_SLOW_FOR:-0}" ;; esac
    case " ${PUBLISHED:-} " in *" $3 "*) exit 0 ;; esac
    # A name in LATE is published from the ask after LATE_AFTER of them.
    case " ${LATE:-} " in *" $3 "*)
      [ "$(grep -c "^manifest $3\$" "$CALLS")" -gt "${LATE_AFTER:-0}" ] && exit 0 ;;
    esac
    exit 1 ;;
  pull)
    echo "pull $2" >> "$CALLS"
    case "$2" in *"${PULL_FAILS:-no-such}"*) exit 1 ;; esac ;;
  images) printf '%s\n' "${IMAGES_LIST:-}" ;;
  rmi) echo "rmi $2" >> "$CALLS" ;;
  image)
    fmt="$4"; name="$5"
    case "$fmt" in
      *.Id*) echo "sha256:current-$name" ;;
      *.Os*) echo "${IMG_PLATFORM:-linux/amd64}" ;;
      *ui-commit*) echo "${IMG_UI:-cccccccccccc}" ;;
      *dev.innsegl.commit*)
        case "$name" in
          */innsegl-backup@*) echo "${IMG_BK:-dddddddddddd}" ;;
          *) echo "${IMG_GO:-bbbbbbbbbbbb}" ;;
        esac ;;
    esac ;;
  push)
    echo "push $2" >> "$CALLS"
    case "$2" in *"${PUSH_FAILS:-no-such}"*) echo "unknown blob" >&2; exit 1 ;; esac
    # A name in PUSH_FLAKY fails its first PUSH_FLAKY_TIMES pushes.
    case "$2" in *"${PUSH_FLAKY:-no-such}"*)
      [ "$(grep -c "^push $2\$" "$CALLS")" -gt "${PUSH_FLAKY_TIMES:-0}" ] || { echo "unknown blob" >&2; exit 1; } ;;
    esac ;;
  inspect)
    ref="${*: -1}"
    printf '%s@sha256:%064d\n' "${ref%:*}" "$(printf '%s' "$ref" | cksum | cut -d' ' -f1)" ;;
  *) echo "unexpected docker $*" >&2; exit 1 ;;
esac
SH
# The verifier: `verify ... <name>` succeeds for a name listed in SIGNED. Asked
# for a signing commit, it also needs that commit to be in SIGNED_AT, and
# then prints the digest it verified, as the real one does.
cat > "$TMP/bin/fake-cosign" <<'SH'
#!/usr/bin/env bash
ref="${*: -1}"; id=""; iss=""; sha=""
while [ $# -gt 1 ]; do
  case "$1" in
    --certificate-identity) id="$2"; shift ;;
    --certificate-oidc-issuer) iss="$2"; shift ;;
    --certificate-github-workflow-sha) sha="$2"; shift ;;
  esac
  shift
done
echo "verify id=$id iss=$iss sha=$sha $ref" >> "$CALLS"
# A name in SIGNED_LATE is signed from the ask after SIGNED_LATE_AFTER of them
# at one signing commit: each round of asks tries several commits.
late=0
case " ${SIGNED_LATE:-} " in *" $ref "*)
  [ "$(grep -c "^verify .* sha=$sha $ref\$" "$CALLS")" -gt "${SIGNED_LATE_AFTER:-0}" ] && late=1 ;;
esac
if [ "$late" = 0 ]; then case " ${SIGNED:-} " in *" $ref "*) ;; *) exit 1 ;; esac; fi
[ -z "$sha" ] && exit 0
case " ${SIGNED_AT:-} " in *" $sha "*) ;; *) exit 1 ;; esac
if [ -n "${DIGEST_OUT+x}" ]; then printf '%s\n' "$DIGEST_OUT"; exit 0; fi
printf '[{"critical":{"identity":{"docker-reference":"%s"},"image":{"docker-manifest-digest":"sha256:%064d"},"type":"x"},"optional":{}}]\n' \
  "$ref" "$(printf '%s' "$ref" | cksum | cut -d' ' -f1)"
SH
cat > "$TMP/bin/fake-bundle" <<'SH'
#!/usr/bin/env bash
echo "bundle $* platform=${INNSEGL_IMAGE_PLATFORM:-}" >> "$CALLS"
exit "${BUILD_RC:-0}"
SH
cat > "$TMP/bin/fake-secrets" <<'SH'
#!/usr/bin/env bash
echo "secrets $*" >> "$CALLS"
exit "${SECRETS_RC:-0}"
SH
chmod +x "$TMP/bin/"*

export PATH="$TMP/bin:$PATH"
export INNSEGL_IMAGE_SECRETS_SCRIPT="$TMP/bin/fake-secrets"
export COSIGN="$TMP/bin/fake-cosign"
export INNSEGL_IMAGE_BUNDLE_SCRIPT="$TMP/bin/fake-bundle"
export INNSEGL_IMAGE_SIGNER="https://example.test/workflow@refs/heads/main"
export INNSEGL_IMAGE_ISSUER="https://issuer.example.test"
export INNSEGL_PUSH_WAIT=0
export INNSEGL_IMAGE_REGISTRY="registry.example.test/org/name"
# The cases before 29 are about a refusal, not about the wait for one.
export INNSEGL_IMAGE_WAIT=0
export INNSEGL_DEPLOY_COMMIT=aaaaaaaaaaaa
export INNSEGL_GO_IMAGE_COMMIT=bbbbbbbbbbbb
export INNSEGL_UI_IMAGE_COMMIT=cccccccccccc
export INNSEGL_BACKUP_IMAGE_COMMIT=dddddddddddd

R="registry.example.test/org/name"
N_RT="$R/innsegl:bbbbbbbbbbbb-linux-amd64"
N_API="$R/innsegl-api:bbbbbbbbbbbb-cccccccccccc-linux-amd64"
N_BK="$R/innsegl-backup:dddddddddddd-linux-amd64"
N_CB="$R/innsegl-ca-bootstrap:bbbbbbbbbbbb-linux-amd64"

run() {  # run <args...>: sets rc and out
  : > "$CALLS"
  out="$("$REGISTRY" "$@" 2>&1)"
  rc=$?
}
count() { grep -c "$1" "$CALLS" || true; }

run names
want="innsegl:bundle|$N_RT
innsegl-api:bundle|$N_API
innsegl-backup:bundle|$N_BK
innsegl-ca-bootstrap:bundle|$N_CB"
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
if [ "$rc" = 0 ] && [ "$(count '^bundle build')" = 1 ] && [ "$(count '^push ')" = 4 ] &&
  [ "$(wc -l < "$list" | tr -d ' ')" = 4 ] &&
  grep -q "^$R/innsegl@sha256:[0-9a-f]\{64\}$" "$list" &&
  grep -q "^$R/innsegl-api@sha256:[0-9a-f]\{64\}$" "$list" &&
  grep -q "^$R/innsegl-backup@sha256:[0-9a-f]\{64\}$" "$list" &&
  grep -q "^$R/innsegl-ca-bootstrap@sha256:[0-9a-f]\{64\}$" "$list" &&
  grep -q 'platform=linux/amd64' "$CALLS"; then
  ok "5. nothing published: built once, four pushed, four digests written"
else
  bad "5. nothing published: built once, four pushed, four digests written" "rc=$rc $out $(cat "$CALLS" "$list" 2>&1)"
fi

SIGNED="$N_RT $N_API $N_BK $N_CB" run publish "$list"
if [ "$rc" = 0 ] && [ "$(count '^bundle')" = 0 ] && [ "$(count '^push ')" = 0 ] && [ ! -s "$list" ] && [ -e "$list" ]; then
  ok "6. all four published and signed: nothing built or pushed"
else
  bad "6. all four published and signed: nothing built or pushed" "rc=$rc $out $(cat "$CALLS")"
fi

SIGNED="$N_RT $N_BK $N_CB" run publish "$list"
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
if [ "$rc" != 0 ] && ! grep -q "innsegl-api@" "$list" && [ "$(count '^push .*innsegl-api:')" = 4 ] &&
   printf '%s' "$out" | grep -q 'could not be pushed in 4 attempts' && printf '%s' "$out" | grep -q 'unknown blob'; then
  ok "9. a push that never works stops after 4 attempts, says the registry's words, and its line is not written"
else
  bad "9. a push that never works stops after 4 attempts, says the registry's words, and its line is not written" "rc=$rc $out $(cat "$list")"
fi

# MEASURED on a main run: the registry answered one push with "unknown blob"
# after taking eight layers. The build of one platform failed, nothing of
# that commit was signed, and a second run pushed the same image untouched.
PUSH_FLAKY="innsegl-api:" PUSH_FLAKY_TIMES=2 run publish "$list"
if [ "$rc" = 0 ] && [ "$(count '^push .*innsegl-api:')" = 3 ] && [ "$(count '^push ')" = 6 ] &&
   [ "$(grep -c '@sha256:' "$list")" = 4 ] && printf '%s' "$out" | grep -q 'innsegl-api:.*attempt 3'; then
  ok "33. a push the registry refuses twice is tried a third time, and all four are published"
else
  bad "33. a push the registry refuses twice is tried a third time, and all four are published" "rc=$rc $out $(cat "$CALLS" "$list" 2>&1)"
fi
PUSH_FAILS="innsegl-api:" INNSEGL_PUSH_ATTEMPTS=2 run publish "$list"
if [ "$rc" != 0 ] && [ "$(count '^push .*innsegl-api:')" = 2 ]; then
  ok "34. the number of push attempts is a setting"
else
  bad "34. the number of push attempts is a setting" "rc=$rc $out"
fi
INNSEGL_PUSH_ATTEMPTS=0 run publish "$list"
if [ "$rc" = 2 ] && [ "$(count '^push ')" = 0 ]; then
  ok "35. 0 push attempts is a usage error, before anything is built"
else
  bad "35. 0 push attempts is a usage error, before anything is built" "rc=$rc $out"
fi

SECRETS_RC=1 run publish "$list"
if [ "$rc" != 0 ] && [ "$(count '^push ')" = 0 ] && [ ! -s "$list" ] &&
  grep -q '^secrets innsegl:bundle innsegl-api:bundle innsegl-backup:bundle innsegl-ca-bootstrap:bundle$' "$CALLS"; then
  ok "28. the secret check refuses: nothing is pushed"
else
  bad "28. the secret check refuses: nothing is pushed" "rc=$rc $out $(cat "$CALLS")"
fi
run publish "$list"
if [ "$(sed -n '/^secrets /=' "$CALLS")" -lt "$(sed -n '/^push /=' "$CALLS" | head -n 1)" ] 2>/dev/null; then
  ok "28. the check runs on the built images before the first push"
else
  bad "28. the check runs on the built images before the first push" "$(cat "$CALLS")"
fi

run publish
if [ "$rc" = 2 ]; then
  ok "10. no output file is a usage error"
else
  bad "10. no output file is a usage error" "rc=$rc $out"
fi

# --- fetch ------------------------------------------------------------------
# A throwaway checkout: the history the signing commit must be in.
REPO="$TMP/repo"
git init -q "$REPO"
git -C "$REPO" -c user.name=t -c user.email=t@example.test commit -q --allow-empty -m one
git -C "$REPO" -c user.name=t -c user.email=t@example.test commit -q --allow-empty -m two
C1="$(git -C "$REPO" rev-parse HEAD~1)"
C2="$(git -C "$REPO" rev-parse HEAD)"
OTHER=0123456789abcdef0123456789abcdef01234567
export INNSEGL_BUNDLE_REPO="$REPO"
export INNSEGL_GO_IMAGE_COMMIT="${C1:0:12}" INNSEGL_UI_IMAGE_COMMIT="${C1:0:12}" INNSEGL_BACKUP_IMAGE_COMMIT="${C1:0:12}"
export INNSEGL_DEPLOY_COMMIT="${C2:0:12}"
export IMG_GO="${C1:0:12}" IMG_UI="${C1:0:12}" IMG_BK="${C1:0:12}"
F_RT="$R/innsegl:${C1:0:12}-linux-amd64"
F_API="$R/innsegl-api:${C1:0:12}-${C1:0:12}-linux-amd64"
F_BK="$R/innsegl-backup:${C1:0:12}-linux-amd64"
F_CB="$R/innsegl-ca-bootstrap:${C1:0:12}-linux-amd64"
ALL="$F_RT $F_API $F_BK $F_CB"
FIXED_ID="https://github.com/Raymalian/innsegl/.github/workflows/images.yml@refs/heads/main"
FIXED_ISS="https://token.actions.githubusercontent.com"
tagged() { count '^tag '; }
pulled() { count '^pull '; }

PUBLISHED="$ALL" SIGNED="$ALL" SIGNED_AT="$C2" run fetch
if [ "$rc" = 0 ] && [ "$(pulled)" = 4 ] && [ "$(grep -c '^pull .*@sha256:[0-9a-f]\{64\}$' "$CALLS")" = 4 ] &&
  [ "$(tagged)" = 4 ] && grep -q "^tag $R/innsegl@sha256:[0-9a-f]* innsegl:local$" "$CALLS" &&
  grep -q "^tag $R/innsegl-api@sha256:[0-9a-f]* innsegl-api:local$" "$CALLS" &&
  grep -q "^tag $R/innsegl-backup@sha256:[0-9a-f]* innsegl-backup:local$" "$CALLS" &&
  grep -q "^tag $R/innsegl-ca-bootstrap@sha256:[0-9a-f]* innsegl-ca-bootstrap:local$" "$CALLS" &&
  ! grep '^verify ' "$CALLS" | grep -v "id=$FIXED_ID iss=$FIXED_ISS sha=[0-9a-f]\{40\} " | grep -q . &&
  [ "$(sed -n '/^tag /=' "$CALLS" | head -n 1)" -gt "$(sed -n '/^pull /=' "$CALLS" | tail -n 1)" ]; then
  ok "11. four signed names are pulled by digest, checked, then named"
else
  bad "11. four signed names are pulled by digest, checked, then named" "rc=$rc $out $(cat "$CALLS")"
fi

PUBLISHED="$F_RT $F_BK" SIGNED="$ALL" SIGNED_AT="$C2" run fetch
if [ "$rc" = 1 ] && [ "$(pulled)" = 0 ] && [ "$(tagged)" = 0 ] &&
  printf '%s' "$out" | grep -q "innsegl-api:.* is not published" && printf '%s' "$out" | grep -q 'still be building'; then
  ok "12. a name that is not published is refused, and says CI may still be building it"
else
  bad "12. a name that is not published is refused" "rc=$rc $out"
fi

# The wait (cases 29 to 32): CI publishes a merge's images some minutes after
# the merge, and an update asked for in between waits for them.
INNSEGL_IMAGE_WAIT=60 INNSEGL_IMAGE_WAIT_STEP=0 PUBLISHED="$F_RT $F_BK $F_CB" LATE="$F_API" LATE_AFTER=2 \
  SIGNED="$ALL" SIGNED_AT="$C2" run fetch
if [ "$rc" = 0 ] && [ "$(pulled)" = 4 ] && [ "$(tagged)" = 4 ] && [ "$(grep -c "^manifest $F_API\$" "$CALLS")" = 3 ] &&
  printf '%s' "$out" | grep -q "innsegl-api:.* is not published yet; waiting"; then
  ok "29. a name published while the update waits is fetched, and the wait is said"
else
  bad "29. a name published while the update waits is fetched" "rc=$rc $out"
fi

INNSEGL_IMAGE_WAIT=60 INNSEGL_IMAGE_WAIT_STEP=0 PUBLISHED="$ALL" SIGNED="$F_RT $F_API $F_CB" SIGNED_LATE="$F_BK" \
  SIGNED_LATE_AFTER=1 SIGNED_AT="$C2" run fetch
if [ "$rc" = 0 ] && [ "$(pulled)" = 4 ] && [ "$(tagged)" = 4 ] &&
  printf '%s' "$out" | grep -q "innsegl-backup:.* is not signed yet; waiting"; then
  ok "30. a name signed while the update waits is fetched, verified as any other"
else
  bad "30. a name signed while the update waits is fetched" "rc=$rc $out"
fi

INNSEGL_IMAGE_WAIT=1 INNSEGL_IMAGE_WAIT_STEP=1 PUBLISHED="$F_RT $F_BK" SIGNED="$ALL" SIGNED_AT="$C2" run fetch
if [ "$rc" = 1 ] && [ "$(pulled)" = 0 ] && [ "$(tagged)" = 0 ] &&
  printf '%s' "$out" | grep -q "innsegl-api:.* is not published" && printf '%s' "$out" | grep -q 'after waiting'; then
  ok "31. a name still not published when the wait ends is refused, and nothing is pulled"
else
  bad "31. a name still not published when the wait ends is refused" "rc=$rc $out"
fi

# MEASURED on a CI run: case 31 failed because the checks of the first name
# had used up the one second before the missing name was asked for. It was
# then refused without any wait, and without the words that say there was
# one. Here the first name is slow on purpose, so the budget is always gone.
INNSEGL_IMAGE_WAIT=1 INNSEGL_IMAGE_WAIT_STEP=1 PUBLISHED="$F_RT $F_BK" SIGNED="$ALL" SIGNED_AT="$C2" \
  MANIFEST_SLOW="$F_RT" MANIFEST_SLOW_FOR=2 run fetch
if [ "$rc" = 1 ] && [ "$(pulled)" = 0 ] && printf '%s' "$out" | grep -q "innsegl-api:.* is not published yet; waiting" &&
  printf '%s' "$out" | grep -q 'after waiting'; then
  ok "36. a missing name is waited for once even when the names before it used the time up"
else
  bad "36. a missing name is waited for once even when the names before it used the time up" "rc=$rc $out"
fi
INNSEGL_IMAGE_WAIT=1 INNSEGL_IMAGE_WAIT_STEP=1 PUBLISHED="$ALL" SIGNED="$F_RT $F_API $F_CB" SIGNED_LATE="$F_BK" SIGNED_LATE_AFTER=1 SIGNED_AT="$C2" \
  MANIFEST_SLOW="$F_RT" MANIFEST_SLOW_FOR=2 run fetch
if [ "$rc" = 0 ] && [ "$(pulled)" = 4 ] && printf '%s' "$out" | grep -q "innsegl-backup:.* is not signed yet; waiting"; then
  ok "37. a name not yet signed is asked once more even when the names before it used the time up"
else
  bad "37. a name not yet signed is asked once more even when the names before it used the time up" "rc=$rc $out"
fi
INNSEGL_IMAGE_WAIT=0 PUBLISHED="$F_RT $F_BK" SIGNED="$ALL" SIGNED_AT="$C2" run fetch
if [ "$rc" = 1 ] && ! printf '%s' "$out" | grep -q 'waiting'; then
  ok "38. with a wait of 0 a missing name is refused at once"
else
  bad "38. with a wait of 0 a missing name is refused at once" "rc=$rc $out"
fi

INNSEGL_IMAGE_WAIT=1 INNSEGL_IMAGE_WAIT_STEP=1 PUBLISHED="$ALL" SIGNED="$F_RT $F_API" SIGNED_AT="$C2" run fetch
if [ "$rc" = 1 ] && [ "$(pulled)" = 0 ] && [ "$(tagged)" = 0 ] && printf '%s' "$out" | grep -q 'no signature'; then
  ok "32. a name with no accepted signature when the wait ends is refused: the wait skips no check"
else
  bad "32. a name with no accepted signature when the wait ends is refused" "rc=$rc $out"
fi

INNSEGL_IMAGE_WAIT=soon PUBLISHED="$ALL" SIGNED="$ALL" SIGNED_AT="$C2" run fetch
if [ "$rc" = 1 ] && [ "$(pulled)" = 0 ] && printf '%s' "$out" | grep -q 'INNSEGL_IMAGE_WAIT'; then
  ok "33. a wait that is not a number of seconds is refused"
else
  bad "33. a wait that is not a number of seconds is refused" "rc=$rc $out"
fi

PUBLISHED="$ALL" SIGNED="$F_RT $F_API" SIGNED_AT="$C2" run fetch
if [ "$rc" = 1 ] && [ "$(pulled)" = 0 ] && [ "$(tagged)" = 0 ] && printf '%s' "$out" | grep -q 'no signature'; then
  ok "13. a published name with no accepted signature is refused"
else
  bad "13. a published name with no accepted signature is refused" "rc=$rc $out"
fi

PUBLISHED="$ALL" SIGNED="$ALL" SIGNED_AT="$OTHER" run fetch
if [ "$rc" = 1 ] && [ "$(pulled)" = 0 ] && [ "$(tagged)" = 0 ] && ! grep -q "sha=$OTHER" "$CALLS"; then
  ok "14. a signature made at a commit outside this history is refused"
else
  bad "14. a signature made at a commit outside this history is refused" "rc=$rc $out"
fi

PUBLISHED="$ALL" SIGNED="$ALL" SIGNED_AT="$C2" IMG_GO=eeeeeeeeeeee run fetch
if [ "$rc" = 1 ] && [ "$(tagged)" = 0 ] && printf '%s' "$out" | grep -q 'dev.innsegl.commit=eeeeeeeeeeee'; then
  ok "15. a label that is not this checkout's is refused, and nothing is named"
else
  bad "15. a label that is not this checkout's is refused" "rc=$rc $out"
fi

PUBLISHED="$ALL" SIGNED="$ALL" SIGNED_AT="$C2" IMG_PLATFORM=linux/arm64 run fetch
if [ "$rc" = 1 ] && [ "$(tagged)" = 0 ] && printf '%s' "$out" | grep -q 'linux/arm64'; then
  ok "16. an image for another platform is refused, and nothing is named"
else
  bad "16. an image for another platform is refused" "rc=$rc $out"
fi

PUBLISHED="$ALL" SIGNED="$ALL" SIGNED_AT="$C2" PULL_FAILS="innsegl-backup@" run fetch
if [ "$rc" = 1 ] && [ "$(tagged)" = 0 ]; then
  ok "17. a pull that fails is refused, and nothing is named"
else
  bad "17. a pull that fails is refused" "rc=$rc $out"
fi

PUBLISHED="$ALL" SIGNED="$ALL" SIGNED_AT="$C2" INNSEGL_IMAGE_SIGNER="https://evil.example.test/w" \
  INNSEGL_IMAGE_ISSUER="https://evil.example.test" run fetch
if [ "$rc" = 0 ] && ! grep -q 'evil' "$CALLS" && grep -q "id=$FIXED_ID iss=$FIXED_ISS" "$CALLS"; then
  ok "18. a signer set on the host is ignored: the fixed identity is asked for"
else
  bad "18. a signer set on the host is ignored" "rc=$rc $out $(grep verify "$CALLS" | head -2)"
fi

PUBLISHED="$ALL" SIGNED="$ALL" SIGNED_AT="$C2" INNSEGL_GO_IMAGE_COMMIT="${C1:0:12}-dirty" run fetch
if [ "$rc" = 1 ] && [ ! -s "$CALLS" ]; then
  ok "19. a dirty checkout is refused before anything is asked"
else
  bad "19. a dirty checkout is refused before anything is asked" "rc=$rc $out $(cat "$CALLS")"
fi

PUBLISHED="$ALL" SIGNED="$ALL" SIGNED_AT="$C2" DIGEST_OUT='[{"critical":{}}]' run fetch
if [ "$rc" = 1 ] && [ "$(pulled)" = 0 ] && [ "$(tagged)" = 0 ] && printf '%s' "$out" | grep -q 'digest'; then
  ok "20. an answer that names no digest is refused, and nothing is pulled"
else
  bad "20. an answer that names no digest is refused" "rc=$rc $out"
fi

INNSEGL_IMAGE_WAIT=0 PUBLISHED="$F_RT $F_API $F_BK" SIGNED="$ALL" SIGNED_AT="$C2" run fetch
if [ "$rc" = 1 ] && [ "$(pulled)" = 0 ] && [ "$(tagged)" = 0 ] &&
  printf '%s' "$out" | grep -q "innsegl-ca-bootstrap:.* is not published"; then
  ok "39. a commit published without the CA bootstrap image is refused, and nothing is pulled or built"
else
  bad "39. a commit published without the CA bootstrap image is refused" "rc=$rc $out"
fi

INNSEGL_IMAGE_REGISTRY='' run fetch
if [ "$rc" = 1 ] && [ ! -s "$CALLS" ]; then
  ok "21. no registry named is refused"
else
  bad "21. no registry named is refused" "rc=$rc $out"
fi

LIST="$R/innsegl@sha256:aaa sha256:current-innsegl:local
$R/innsegl@sha256:old1 sha256:gone1
$R/innsegl-api@sha256:old2 sha256:gone2
$R/innsegl-backup@sha256:bbb sha256:current-innsegl-backup:local
$R/innsegl-ca-bootstrap@sha256:ccc sha256:current-innsegl-ca-bootstrap:local
$R/innsegl-ca-bootstrap@sha256:old4 sha256:gone4
other.example.test/x/innsegl@sha256:zzz sha256:gone3"
IMAGES_LIST="$LIST" run prune
if [ "$rc" = 0 ] && [ "$(count '^rmi ')" = 3 ] && grep -q "^rmi $R/innsegl@sha256:old1$" "$CALLS" &&
  grep -q "^rmi $R/innsegl-ca-bootstrap@sha256:old4$" "$CALLS" &&
  grep -q "^rmi $R/innsegl-api@sha256:old2$" "$CALLS"; then
  ok "26. pulled images no longer in use are removed, and only those"
else
  bad "26. pulled images no longer in use are removed, and only those" "rc=$rc $out $(cat "$CALLS")"
fi
IMAGES_LIST="$LIST" INNSEGL_DEPLOY_COMMIT="${C2:0:12}-dirty" run prune; r1="$rc$(count '^rmi ')"
IMAGES_LIST="$LIST" INNSEGL_IMAGE_REGISTRY='' run prune; r2="$rc$(count '^rmi ')"
if [ "$r1" = 00 ] && [ "$r2" = 00 ]; then
  ok "27. a dirty checkout, or no registry, removes nothing"
else
  bad "27. a dirty checkout, or no registry, removes nothing" "$r1 $r2"
fi

INNSEGL_IMAGE_REGISTRY='' run source
if [ "$rc" = 0 ] && [ "$out" = build ]; then ok "22. no registry named: the host builds"; else bad "22. no registry named: the host builds" "rc=$rc $out"; fi
run source
if [ "$rc" = 0 ] && [ "$out" = registry ]; then ok "23. a registry named: the images come from it"; else bad "23. a registry named: the images come from it" "rc=$rc $out"; fi
INNSEGL_IMAGE_SOURCE=build run source
if [ "$rc" = 0 ] && [ "$out" = build ]; then ok "24. a build asked for by name is a build"; else bad "24. a build asked for by name is a build" "rc=$rc $out"; fi
INNSEGL_IMAGE_SOURCE=skip run source
if [ "$rc" = 1 ]; then ok "25. any other source is refused"; else bad "25. any other source is refused" "rc=$rc $out"; fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
