#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# image-registry — the published images: what each is called, and how CI
# publishes one (ADR-0087).
#
#   names           print `<staging tag>|<published name>` for the three
#                   images of this checkout, one per line
#   publish <file>  build and push each image that is not yet published and
#                   signed, and write `<repository>@<digest>` for each one
#                   pushed into <file>, one per line. The image workflow signs
#                   exactly those lines. Nothing to do writes an empty file.
#
# THE NAME. One image per input commit (decision 2), per platform:
#
#   <registry>/innsegl:<go commit>-<os>-<arch>
#   <registry>/innsegl-api:<go commit>-<ui commit>-<os>-<arch>
#   <registry>/innsegl-backup:<backup commit>-<os>-<arch>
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
#   INNSEGL_IMAGE_SIGNER     publish: the signing identity to look for
#   INNSEGL_IMAGE_ISSUER     publish: its identity provider
#   COSIGN                   the verifier. Default cosign
#   INNSEGL_*_COMMIT         as scripts/image-bundle.sh; run this through make
#
# INNSEGL_IMAGE_BUNDLE_SCRIPT replaces scripts/image-bundle.sh, for the
# self-test only.
#
# Exit status: 0 done, 1 refused or failed, 2 usage.

set -euo pipefail

# Byte order for patterns: in other locales [a-z] also matches capitals.
export LC_ALL=C

HERE="$(cd -- "$(dirname -- "$0")" && pwd -P)"
BUNDLE="${INNSEGL_IMAGE_BUNDLE_SCRIPT:-$HERE/image-bundle.sh}"
COSIGN="${COSIGN:-cosign}"

refuse() {
  echo "image-registry: refused — $*" >&2
  exit 1
}

usage() {
  echo "usage: image-registry.sh names | publish <file>" >&2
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
}

cmd_publish() {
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

  # The three share their layers, so they are built together even when one
  # name is already there; only the missing ones are pushed.
  INNSEGL_IMAGE_PLATFORM="$PLATFORM" "$BUNDLE" build

  for line in "${missing[@]}"; do
    staging="${line%%|*}"
    ref="${line#*|}"
    repo="${ref%:*}"
    docker tag "$staging" "$ref"
    docker push "$ref"
    digest="$(docker inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" | grep -E "^${repo}@sha256:[0-9a-f]{64}$" | head -n 1)" || true
    [ -n "$digest" ] || refuse "the container runtime reports no digest for $ref after the push"
    printf '%s\n' "$digest" >> "$out"
    echo "image-registry: pushed $ref as $digest"
  done
}

case "${1:-}" in
  names) cmd_names ;;
  publish) shift; cmd_publish "$@" ;;
  *) usage ;;
esac
