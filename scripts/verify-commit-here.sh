#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# verify-commit-here — verify one commit of this checkout with the image the
# running core was started from.
#
#   scripts/verify-commit-here.sh <commit>
#
# WHY NOT `go run`. A host that takes published images holds no Go toolchain
# it can be asked to keep current. Measured 2026-12-20: a host whose Go was
# older than go.mod asks for could not start the verifier, and the host
# update command refused every update. The image of the running core is a
# verifier this host already has, and it was itself verified before it ran.
#
# The container gets the checkout read-only, the core's own network and
# volumes (read-only), and the core's verifier settings: the certificate
# authority, the log, the issuer and the trust history. It runs as the user
# who runs this script, so git reads a checkout that user owns.
#
#   INNSEGL_STACK_PREFIX   the stack's container prefix. Default: innsegl
#   INNSEGL_VERIFY_REPO    the checkout. Default: this script's own
#
# Exit status: the verifier's own (0 verified; see `innsegl verify -h`),
# 2 usage, 4 when the core is not running.

set -euo pipefail

[ $# -eq 1 ] || { echo "usage: verify-commit-here.sh <commit>" >&2; exit 2; }
commit="$1"

HERE="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
repo="${INNSEGL_VERIFY_REPO:-$HERE}"
core="${INNSEGL_STACK_PREFIX:-innsegl}-core"

if [ "$(docker inspect -f '{{.State.Running}}' "$core" 2>/dev/null || true)" != true ]; then
  echo "verify-commit-here: $core is not running, so there is no verifier here. Start the stack first." >&2
  exit 4
fi
image="$(docker inspect -f '{{.Image}}' "$core")"

args=()
while IFS= read -r kv; do
  case "$kv" in
    INNSEGL_FULCIO_URL=*|INNSEGL_REKOR_URL=*|INNSEGL_OIDC_ISSUER=*|INNSEGL_TRUST_HISTORY=*)
      args+=(--env "$kv") ;;
  esac
done < <(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$core")

exec docker run --rm \
  --network "container:$core" \
  --volumes-from "$core:ro" \
  --volume "$repo:/repo:ro" \
  --user "$(id -u):$(id -g)" \
  --env HOME=/tmp \
  ${args[@]+"${args[@]}"} \
  "$image" verify "$commit" -repo /repo
