#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# deploy — approve a commit and update the deployment host, in one command
# from the approver's machine (ADR-0090). It is what `innsegl update server`
# runs (ADR-0091).
#
#   scripts/deploy.sh [<commit>]
#
# It does two things, in this order, and nothing else:
#   1. scripts/deploy-approval.sh approve [<commit>] — the approver confirms
#      and signs; the default commit is the head of origin/main;
#   2. ssh <host> bash -lc 'innsegl-update --yes' — the host's own update
#      command, which checks the approval itself before it changes anything.
#      A login shell, so the command has the environment the operator has
#      when they type it there.
# The confirmation is the one the approval asks for, so the host is not asked
# again. This script holds no authority of its own: a host that was reached
# without a valid approval refuses, exactly as it does by hand.
#
#   INNSEGL_DEPLOY_HOST   the host, as ssh names it. Default: git config
#                         innsegl.deployHost
#
# INNSEGL_DEPLOY_APPROVAL_SCRIPT replaces scripts/deploy-approval.sh, for the
# self-test only.
#
# Exit status: 0 deployed, 1 refused or failed, 2 usage.

set -euo pipefail

HERE="$(cd -- "$(dirname -- "$0")" && pwd -P)"
APPROVAL="${INNSEGL_DEPLOY_APPROVAL_SCRIPT:-$HERE/deploy-approval.sh}"

refuse() {
  echo "deploy: refused — $*" >&2
  exit 1
}

[ $# -le 1 ] || { echo "usage: deploy.sh [<commit>]" >&2; exit 2; }

host="${INNSEGL_DEPLOY_HOST-$(git config --get innsegl.deployHost 2>/dev/null || true)}"
[ -n "$host" ] ||
  refuse "no host: set INNSEGL_DEPLOY_HOST, or git config innsegl.deployHost, to the deployment host as ssh names it"
case "$host" in
  -*|*[!A-Za-z0-9@._-]*) refuse "the host '$host' is not a host name" ;;
esac

"$APPROVAL" approve "$@"

echo "deploy: updating $host"
if ! ssh -t "$host" "bash -lc 'innsegl-update --yes'"; then
  echo "deploy: the update on $host failed or was refused. The approval stands: fix the cause and run the update on the host again." >&2
  exit 1
fi
echo "deploy: $host is updated"
