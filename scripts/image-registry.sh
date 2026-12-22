#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# image-registry — the published images: what each is called, and how CI
# publishes one (ADR-0087).
#
#   names           print `<staging tag>|<published name>` for the four
#                   images of this checkout, one per line
#   publish <file>  build and push each image that is not yet published and
#                   signed, and write `<repository>@<digest>` for each one
#                   pushed into <file>, one per line. The image workflow signs
#                   exactly those lines. Nothing to do writes an empty file.
#   fetch           on a deployment host: take the four images of this
#                   checkout from the registry, each only after it is
#                   verified, and give them the names compose runs.
#   source          print where this host's images come from when no bundle
#                   is there: `registry` when INNSEGL_IMAGE_REGISTRY is set,
#                   `build` when it is not or INNSEGL_IMAGE_SOURCE=build
#   prune           remove the images pulled from the registry that are no
#                   longer one of the four in use. Run after a good update.
#
# WHAT fetch CHECKS, for each image, before it names anything (decision 6):
#   - the name is published;
#   - the verifier accepts a signature over it made by SIGNER, through
#     ISSUER, at a commit that is in this checkout's first-parent history and
#     holds every input commit of the image. Those two values are fixed
#     below. Nothing on the host, and nothing in the registry, changes them;
#   - the image is pulled by the digest the verifier checked, never by name;
#   - its platform is the host's and its labels are the commits this
#     checkout computes.
# Any failure is a refusal: nothing is named, nothing is built instead, and
# no setting skips a check.
#
# THE NAME. One image per input commit (decision 2), per platform:
#
#   <registry>/innsegl:<go commit>-<os>-<arch>
#   <registry>/innsegl-api:<go commit>-<ui commit>-<os>-<arch>
#   <registry>/innsegl-backup:<backup commit>-<os>-<arch>
#   <registry>/innsegl-ca-bootstrap:<go commit>-<os>-<arch>
#
# The fourth is the CA bootstrap (#622). Nothing published, built or loaded
# it before, so a host ran whichever one it had built first.
#
# The commits are the ones the Makefile computes and the image's labels carry
# (ADR-0070), so a change that touches none of an image's inputs gives the
# name that is already there, and nothing is built for it.
#
# PUBLISHED AND SIGNED means the verifier accepts the name for the signer and
# issuer given. A name that is there without a signature is pushed again: a
# run that stopped between the push and the signature must not leave a name
# no later run would ever sign.
#
#   INNSEGL_IMAGE_REGISTRY   where the images are, lower case, no scheme
#   INNSEGL_IMAGE_PLATFORM   default: the container runtime's own
#   INNSEGL_IMAGE_SIGNER     publish only: the signing identity to look for
#   INNSEGL_IMAGE_ISSUER     publish only: its identity provider
#   INNSEGL_PUSH_ATTEMPTS    publish only: attempts per push (default 4)
#   INNSEGL_PUSH_WAIT        publish only: seconds before the second attempt,
#                            doubled before each one after it (default 5)
#   COSIGN                   the verifier. Default cosign
#   INNSEGL_*_COMMIT         as scripts/image-bundle.sh; run this through make
#
# INNSEGL_IMAGE_BUNDLE_SCRIPT replaces scripts/image-bundle.sh,
# INNSEGL_IMAGE_SECRETS_SCRIPT replaces scripts/image-secrets-check.sh, and
# INNSEGL_BUNDLE_REPO names the checkout whose history is read, for the
# self-test only.
#
# Exit status: 0 done, 1 refused or failed, 2 usage.

set -euo pipefail

# Byte order for patterns: in other locales [a-z] also matches capitals.
export LC_ALL=C

HERE="$(cd -- "$(dirname -- "$0")" && pwd -P)"
BUNDLE="${INNSEGL_IMAGE_BUNDLE_SCRIPT:-$HERE/image-bundle.sh}"
SECRETS="${INNSEGL_IMAGE_SECRETS_SCRIPT:-$HERE/image-secrets-check.sh}"
COSIGN="${COSIGN:-cosign}"
REPO="${INNSEGL_BUNDLE_REPO:-$(cd -- "$HERE/.." && pwd -P)}"

# Who signs the published images: this repository's image workflow on main,
# through the CI's identity provider. A host verifies against these and
# nothing else (ADR-0087 decision 6).
readonly SIGNER="https://github.com/Raymalian/innsegl/.github/workflows/images.yml@refs/heads/main"
readonly ISSUER="https://token.actions.githubusercontent.com"
# How many commits of history are tried as the signing commit.
readonly SIGNING_COMMITS_MAX=200
# How long fetch waits for a name CI has not published or signed yet, and how
# often it asks again, in seconds. CI builds a merge's images some minutes
# after the merge; an update asked for in between waits here, before anything
# is pulled or started. The wait changes when the checks are made and none of
# what they are: a name is pulled only by a digest the verifier named.
WAIT="${INNSEGL_IMAGE_WAIT:-900}"
WAIT_STEP="${INNSEGL_IMAGE_WAIT_STEP:-15}"

refuse() {
  echo "image-registry: refused — $*" >&2
  exit 1
}

usage() {
  echo "usage: image-registry.sh names | publish <file> | fetch | source | prune" >&2
  exit 2
}

# need_inputs — the registry is named and every commit is clean. A dirty
# tree's images are built from sources no commit names, so they have no name
# here either.
need_inputs() {
  local name value
  REGISTRY="${INNSEGL_IMAGE_REGISTRY:-}"
  [ -n "$REGISTRY" ] || refuse "INNSEGL_IMAGE_REGISTRY is not set"
  case "$REGISTRY" in
    *[!a-z0-9./:_-]*) refuse "INNSEGL_IMAGE_REGISTRY must be lower case with no scheme, like registry.example/org/name (got $REGISTRY)" ;;
  esac
  for name in INNSEGL_DEPLOY_COMMIT INNSEGL_GO_IMAGE_COMMIT INNSEGL_UI_IMAGE_COMMIT INNSEGL_BACKUP_IMAGE_COMMIT; do
    value="${!name:-}"
    [ -n "$value" ] || refuse "$name is not set; run this through make"
    case "$value" in
      *-dirty) refuse "the checkout is dirty ($name=$value); only a clean commit's images have a name" ;;
    esac
  done
  PLATFORM="${INNSEGL_IMAGE_PLATFORM:-}"
  if [ -z "$PLATFORM" ]; then
    PLATFORM="$(docker version -f '{{.Server.Os}}/{{.Server.Arch}}')" ||
      refuse "cannot ask the container runtime for its platform"
  fi
}

cmd_names() {
  local suffix
  need_inputs
  suffix="$(printf '%s' "$PLATFORM" | tr '/' '-')"
  printf 'innsegl:bundle|%s/innsegl:%s-%s\n' "$REGISTRY" "$INNSEGL_GO_IMAGE_COMMIT" "$suffix"
  printf 'innsegl-api:bundle|%s/innsegl-api:%s-%s-%s\n' "$REGISTRY" "$INNSEGL_GO_IMAGE_COMMIT" "$INNSEGL_UI_IMAGE_COMMIT" "$suffix"
  printf 'innsegl-backup:bundle|%s/innsegl-backup:%s-%s\n' "$REGISTRY" "$INNSEGL_BACKUP_IMAGE_COMMIT" "$suffix"
  printf 'innsegl-ca-bootstrap:bundle|%s/innsegl-ca-bootstrap:%s-%s\n' "$REGISTRY" "$INNSEGL_GO_IMAGE_COMMIT" "$suffix"
}

# push_with_retry <name> — push, and try again when the registry refuses.
#
# MEASURED on a main run: the registry answered one push with "unknown blob"
# after taking eight layers. One platform's build failed, nothing of that
# commit was signed, and the next run pushed the same image untouched. A
# push is safe to repeat: the image is already built and looked through for
# secrets, a second attempt sends the same bytes under the same name, and
# layers the registry already holds are not sent again. Nothing is rebuilt
# and no check is repeated or skipped.
push_with_retry() {
  local ref="$1" n=1 pause="$PUSH_WAIT" err
  while :; do
    if err="$(docker push "$ref" 2>&1)"; then
      [ "$n" -eq 1 ] || echo "image-registry: $ref pushed on attempt $n"
      return 0
    fi
    if [ "$n" -ge "$PUSH_ATTEMPTS" ]; then
      refuse "$ref could not be pushed in $PUSH_ATTEMPTS attempts; the registry's last words: $(printf '%s' "$err" | tail -n 1)"
    fi
    echo "image-registry: pushing $ref failed on attempt $n ($(printf '%s' "$err" | tail -n 1)); trying again in ${pause}s"
    sleep "$pause"
    pause=$((pause * 2))
    n=$((n + 1))
  done
}

cmd_publish() {
  PUSH_ATTEMPTS="${INNSEGL_PUSH_ATTEMPTS:-4}"
  PUSH_WAIT="${INNSEGL_PUSH_WAIT:-5}"
  case "$PUSH_ATTEMPTS" in ''|*[!0-9]*|0) echo "image-registry: INNSEGL_PUSH_ATTEMPTS is $PUSH_ATTEMPTS; it is a whole number, at least 1" >&2; exit 2 ;; esac
  case "$PUSH_WAIT" in ''|*[!0-9]*) echo "image-registry: INNSEGL_PUSH_WAIT is $PUSH_WAIT, not a number of seconds" >&2; exit 2 ;; esac
  local out="${1:-}" names staging ref repo digest line
  local -a missing
  [ -n "$out" ] || usage
  names="$(cmd_names)"
  [ -n "${INNSEGL_IMAGE_SIGNER:-}" ] || refuse "INNSEGL_IMAGE_SIGNER is not set"
  [ -n "${INNSEGL_IMAGE_ISSUER:-}" ] || refuse "INNSEGL_IMAGE_ISSUER is not set"
  need_inputs

  missing=()
  while IFS='|' read -r staging ref; do
    if "$COSIGN" verify --certificate-identity "$INNSEGL_IMAGE_SIGNER" \
      --certificate-oidc-issuer "$INNSEGL_IMAGE_ISSUER" "$ref" >/dev/null 2>&1; then
      echo "image-registry: $ref is published and signed"
    else
      echo "image-registry: $ref is not published and signed yet"
      missing+=("$staging|$ref")
    fi
  done <<< "$names"

  : > "$out"
  if [ "${#missing[@]}" -eq 0 ]; then
    echo "image-registry: nothing to publish"
    return 0
  fi

  # The four share their layers, so they are built together even when one
  # name is already there; only the missing ones are pushed.
  INNSEGL_IMAGE_PLATFORM="$PLATFORM" "$BUNDLE" build

  # The registry is public and a pushed image cannot be called back, so all
  # four are looked through before the first push.
  "$SECRETS" innsegl:bundle innsegl-api:bundle innsegl-backup:bundle innsegl-ca-bootstrap:bundle ||
    refuse "an image holds something that looks like a secret; nothing was pushed"

  for line in "${missing[@]}"; do
    staging="${line%%|*}"
    ref="${line#*|}"
    repo="${ref%:*}"
    docker tag "$staging" "$ref"
    push_with_retry "$ref"
    digest="$(docker inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" | grep -E "^${repo}@sha256:[0-9a-f]{64}$" | head -n 1)" || true
    [ -n "$digest" ] || refuse "the container runtime reports no digest for $ref after the push"
    printf '%s\n' "$digest" >> "$out"
    echo "image-registry: pushed $ref as $digest"
  done
}

# image_facts <staging tag> — sets FINAL (the name compose runs), INPUTS (the
# input commits) and LABELS ("label value" lines the image must carry).
image_facts() {
  case "$1" in
    innsegl:bundle)
      FINAL="${INNSEGL_IMAGE:-innsegl:local}"
      INPUTS="$INNSEGL_GO_IMAGE_COMMIT"
      LABELS="dev.innsegl.commit $INNSEGL_GO_IMAGE_COMMIT" ;;
    innsegl-api:bundle)
      FINAL="${INNSEGL_API_IMAGE:-innsegl-api:local}"
      INPUTS="$INNSEGL_GO_IMAGE_COMMIT $INNSEGL_UI_IMAGE_COMMIT"
      LABELS="dev.innsegl.commit $INNSEGL_GO_IMAGE_COMMIT
dev.innsegl.ui-commit $INNSEGL_UI_IMAGE_COMMIT" ;;
    innsegl-backup:bundle)
      FINAL="${INNSEGL_BACKUP_IMAGE:-innsegl-backup:local}"
      INPUTS="$INNSEGL_BACKUP_IMAGE_COMMIT"
      LABELS="dev.innsegl.commit $INNSEGL_BACKUP_IMAGE_COMMIT" ;;
    innsegl-ca-bootstrap:bundle)
      FINAL="${INNSEGL_CA_BOOTSTRAP_IMAGE:-innsegl-ca-bootstrap:local}"
      INPUTS="$INNSEGL_GO_IMAGE_COMMIT"
      LABELS="dev.innsegl.commit $INNSEGL_GO_IMAGE_COMMIT" ;;
  esac
}

# signing_commits <input commit>... — the commits the image may have been
# signed at: those of this checkout's first-parent history that hold every
# input commit, oldest first. The workflow runs on a push to main, so it
# signs at a commit of that line; the first one that holds the inputs is the
# usual answer.
signing_commits() {
  local candidate input holds n=0 list=""
  while read -r candidate; do
    holds=1
    for input in "$@"; do
      git -C "$REPO" merge-base --is-ancestor "$input" "$candidate" 2>/dev/null || { holds=0; break; }
    done
    [ "$holds" = 1 ] || break
    list="$candidate
$list"
    n=$((n + 1))
    [ "$n" -lt "$SIGNING_COMMITS_MAX" ] || break
  done < <(git -C "$REPO" rev-list --first-parent HEAD)
  printf '%s' "$list"
}

cmd_fetch() {
  local names staging ref repo answer digest commit verified platform image_platform label value actual
  local failures=0 line deadline said left
  local -a pulls
  need_inputs
  case "$WAIT$WAIT_STEP" in
    *[!0-9]*|'') refuse "INNSEGL_IMAGE_WAIT and INNSEGL_IMAGE_WAIT_STEP are whole numbers of seconds" ;;
  esac
  deadline=$((SECONDS + WAIT))
  # The host's own platform, whatever INNSEGL_IMAGE_PLATFORM says: it is the
  # one the containers will run on.
  PLATFORM="$(docker version -f '{{.Server.Os}}/{{.Server.Arch}}')" ||
    refuse "cannot ask the container runtime for its platform"
  platform="$PLATFORM"
  names="$(INNSEGL_IMAGE_PLATFORM="$PLATFORM" cmd_names)"

  pulls=()
  while IFS='|' read -r staging ref; do
    repo="${ref%:*}"
    image_facts "$staging"
    said=""
    # The time is one budget for all names, and the checks of the names
    # before this one count against it. So a name that is missing is still
    # waited for once when a wait was asked for: on a CI run the first name's
    # checks used the budget up, and the next was refused with no wait at all.
    until docker manifest inspect "$ref" >/dev/null 2>&1; do
      if [ "$SECONDS" -ge "$deadline" ] && { [ -n "$said" ] || [ "$WAIT" -eq 0 ]; }; then
        refuse "$ref is not published${said:+ after waiting ${WAIT}s}. CI may still be building it: wait for the image workflow of this commit and run the update again. Nothing was changed"
      fi
      left=$((deadline - SECONDS)); [ "$left" -gt 0 ] || left="$WAIT_STEP"
      [ -n "$said" ] || echo "image-registry: $ref is not published yet; waiting up to ${left}s for CI to build it"
      said=1
      sleep "$WAIT_STEP"
    done
    verified=""
    said=""
    while :; do
      while read -r commit; do
        [ -n "$commit" ] || continue
        # shellcheck disable=SC2086 # INPUTS is a list of commits
        if answer="$("$COSIGN" verify --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" \
          --certificate-github-workflow-sha "$commit" "$ref" 2>/dev/null)"; then
          verified="$commit"
          break
        fi
      done < <(signing_commits $INPUTS)
      # CI signs a name a moment after it publishes it.
      [ -z "$verified" ] || break
      # As above: asked once more even when the budget is already gone.
      { [ "$SECONDS" -lt "$deadline" ] || { [ -z "$said" ] && [ "$WAIT" -gt 0 ]; }; } || break
      left=$((deadline - SECONDS)); [ "$left" -gt 0 ] || left="$WAIT_STEP"
      [ -n "$said" ] || echo "image-registry: $ref is not signed yet; waiting up to ${left}s for CI to sign it"
      said=1
      sleep "$WAIT_STEP"
    done
    [ -n "$verified" ] ||
      refuse "$ref has no signature by $SIGNER made at a commit in this checkout's history. Nothing was changed"
    digest="$(printf '%s' "$answer" | grep -o '"docker-manifest-digest":"sha256:[0-9a-f]\{64\}"' | sort -u | sed 's/.*"\(sha256:[0-9a-f]*\)"/\1/')" || true
    case "$digest" in
      sha256:*[!0-9a-f]*|'') refuse "the verifier named no single digest for $ref. Nothing was changed" ;;
    esac
    [ "${#digest}" -eq 71 ] || refuse "the verifier named no single digest for $ref. Nothing was changed"
    echo "image-registry: $ref is $digest, signed at ${verified:0:12}"
    pulls+=("$staging|$repo@$digest")
  done <<< "$names"

  for line in "${pulls[@]}"; do
    ref="${line#*|}"
    docker pull "$ref" >/dev/null || refuse "could not pull $ref. Nothing was named or started"
  done

  for line in "${pulls[@]}"; do
    staging="${line%%|*}"
    ref="${line#*|}"
    image_facts "$staging"
    image_platform="$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$ref")" || refuse "cannot inspect $ref"
    if [ "$image_platform" != "$platform" ]; then
      echo "image-registry: $ref is for $image_platform; this host runs $platform" >&2
      failures=$((failures + 1))
    fi
    while read -r label value; do
      actual="$(docker image inspect -f "{{index .Config.Labels \"$label\"}}" "$ref")" || refuse "cannot inspect $ref"
      if [ "$actual" != "$value" ]; then
        echo "image-registry: $ref has $label=${actual:-<none>}; this checkout needs $value" >&2
        failures=$((failures + 1))
      fi
    done <<< "$LABELS"
  done
  [ "$failures" -eq 0 ] ||
    refuse "a published image is not this checkout's ($INNSEGL_DEPLOY_COMMIT); nothing was named or started"

  for line in "${pulls[@]}"; do
    staging="${line%%|*}"
    ref="${line#*|}"
    image_facts "$staging"
    docker tag "$ref" "$FINAL"
    echo "image-registry: $FINAL <- $ref (verified)"
  done
}

# source: a host builds only when it named no registry, or when the operator
# asks for a build by name (decision 5). Nothing else is a source.
cmd_source() {
  case "${INNSEGL_IMAGE_SOURCE:-}" in
    build) echo build; return 0 ;;
    '') ;;
    *) refuse "INNSEGL_IMAGE_SOURCE is '$INNSEGL_IMAGE_SOURCE'; the only value is build" ;;
  esac
  if [ -n "${INNSEGL_IMAGE_REGISTRY:-}" ]; then echo registry; else echo build; fi
}

# prune: the images this registry gave an earlier update stay on the host by
# digest. Those that are not one of the four in use are removed (decision
# 8). A dirty checkout or no registry removes nothing, and an image a
# container still uses is left by the runtime itself.
cmd_prune() {
  local staging ref id keep="" line
  [ -n "${INNSEGL_IMAGE_REGISTRY:-}" ] || return 0
  case "${INNSEGL_DEPLOY_COMMIT:-}" in
    ''|*-dirty) echo "image-registry: the checkout is ${INNSEGL_DEPLOY_COMMIT:-unknown}; no image is removed"; return 0 ;;
  esac
  for staging in innsegl:bundle innsegl-api:bundle innsegl-backup:bundle innsegl-ca-bootstrap:bundle; do
    image_facts "$staging"
    id="$(docker image inspect -f '{{.Id}}' "$FINAL" 2>/dev/null)" || continue
    keep="$keep $id"
  done
  while read -r ref id; do
    case "$ref" in
      "$INNSEGL_IMAGE_REGISTRY"/innsegl@sha256:*|"$INNSEGL_IMAGE_REGISTRY"/innsegl-api@sha256:*|"$INNSEGL_IMAGE_REGISTRY"/innsegl-backup@sha256:*|"$INNSEGL_IMAGE_REGISTRY"/innsegl-ca-bootstrap@sha256:*) ;;
      *) continue ;;
    esac
    case " $keep " in *" $id "*) continue ;; esac
    if docker rmi "$ref" >/dev/null 2>&1; then
      echo "image-registry: removed $ref: it is no longer in use"
    fi
  done < <(docker images --digests --no-trunc --format '{{.Repository}}@{{.Digest}} {{.ID}}')
}

case "${1:-}" in
  names) cmd_names ;;
  fetch) cmd_fetch ;;
  source) cmd_source ;;
  prune) cmd_prune ;;
  publish) shift; cmd_publish "$@" ;;
  *) usage ;;
esac
