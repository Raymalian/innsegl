#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# client-pull — move a workstation checkout forward to the newest commit of
# origin/main it may run. It is the first step of `innsegl update client`.
#
#   scripts/client-pull.sh
#
# On a workstation with a client approvers file,
# $HOME/.innsegl/client/approvers (git's allowed-signers format, as on a
# host), that is the newest commit an approver signed for (ADR-0089): the
# checkout stops there, and when nothing new is approved it is refused and
# does not move. With no such file it is the head of origin/main, and this
# says so. Either way the move is a fast-forward only.
#
# Exit status: 0 moved or nothing to do, 1 refused.

set -euo pipefail

HERE="$(cd -- "$(dirname -- "$0")" && pwd -P)"
export INNSEGL_APPROVAL_FOR=client

git fetch -q origin main
local_head="$(git rev-parse HEAD)"
remote_head="$(git rev-parse origin/main)"
if [ -z "$(git rev-list -1 "$local_head..$remote_head")" ]; then
  echo "client-pull: nothing new on origin/main"
  exit 0
fi

if "$HERE/deploy-approval.sh" required; then
  target="$("$HERE/deploy-approval.sh" newest "$local_head" "$remote_head")" || {
    echo "client-pull: refused — nothing new on origin/main is approved. Approve it with \`innsegl update server\`." >&2
    exit 1
  }
  echo "client-pull: moving to $(git rev-parse --short=12 "$target"), the newest approved commit"
else
  target="$remote_head"
  echo "client-pull: approval is not enforced on this workstation (no $HOME/.innsegl/client/approvers); moving to $(git rev-parse --short=12 "$target")"
fi

git merge -q --ff-only "$target" || {
  echo "client-pull: refused — the checkout cannot be fast-forwarded to $(git rev-parse --short=12 "$target")" >&2
  exit 1
}
