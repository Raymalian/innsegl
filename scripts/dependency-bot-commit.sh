#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# dependency-bot-commit — says whether one commit is a dependency update the
# hosting platform signed. ADR-0101.
#
# WHY THIS EXISTS. A dependency update is written by the dependency bot and
# signed by the hosting platform. It makes no attribution claim, so
# `innsegl verify` rightly calls it UNATTRIBUTED, and the update, which
# admitted only VERIFIED, refused every update from the first such commit on.
# MEASURED: four dependency updates on main, and a host that could not move.
#
# WHAT IT CHECKS, all of it, for exit 0:
#
#   * the author is the dependency bot and the committer is the hosting
#     platform, both by exact name and address;
#   * the commit carries a good signature from a key in the pinned key file.
#
# The pinned key file is the one in the checkout this script is in: the one
# already deployed. A commit being judged cannot bring its own key.
#
# The signed text is taken from git itself (`git verify-commit`). MEASURED: a
# dependency update's message ends without a newline; a line tool that
# rebuilds the text adds one, and a good signature then reads as bad.
#
# USAGE
#   dependency-bot-commit.sh <repository> <commit>
#
# EXIT STATUS
#   0  it is a dependency update with a good pinned signature
#   1  it is not; the reason is on standard error
#   2  usage
#
# Needs git and gpgv. gpgv checks a signature against a key file and nothing
# else: no keyring of the user, no trust database, no network.
#
# TESTING HOOK
#   INNSEGL_UPDATE_BOT_SIGNER   the pinned key file. Default:
#                               deploy/trust/dependency-bot-signer.asc of this
#                               checkout. scripts/innsegl-update-selftest.sh
#                               sets it to a throwaway key.

set -euo pipefail

[ $# -eq 2 ] || { echo "usage: dependency-bot-commit.sh <repository> <commit>" >&2; exit 2; }
repo="$1"
commit="$2"

HERE="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
signer="${INNSEGL_UPDATE_BOT_SIGNER:-}"
[ -n "$signer" ] || signer="$HERE/deploy/trust/dependency-bot-signer.asc"

readonly BOT_AUTHOR='dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>'
readonly PLATFORM_COMMITTER='GitHub <noreply@github.com>'

no() { echo "dependency-bot-commit: $*" >&2; exit 1; }

# Read from the commit object itself: the header ends at the first empty line.
header="$(git -C "$repo" cat-file commit "$commit" 2>/dev/null | sed '/^$/q')" || no "$commit is not a commit here"
[ -n "$header" ] || no "$commit is not a commit here"
author="$(printf '%s\n' "$header" | sed -n 's/^author \(.*\) [0-9]* [+-][0-9]*$/\1/p')"
committer="$(printf '%s\n' "$header" | sed -n 's/^committer \(.*\) [0-9]* [+-][0-9]*$/\1/p')"
if [ "$author" != "$BOT_AUTHOR" ] || [ "$committer" != "$PLATFORM_COMMITTER" ]; then
  no "not written by the dependency bot (author $author, committer $committer)"
fi

command -v gpgv >/dev/null 2>&1 ||
  no "gpgv is not installed, so a dependency update's signature cannot be checked. Install the gpgv package"
[ -r "$signer" ] || no "the pinned key file $signer is missing"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# gpgv reads a binary key file. The pinned file is text, so a reviewer can
# read a change to it; this takes the text wrapping off.
awk '/^-----/ || /^$/ || /^=/ || /:/ { next } { print }' "$signer" | base64 -d > "$work/signer.gpg" 2>/dev/null ||
  no "the pinned key file $signer is not a text-wrapped public key"

# git hands its signature program the signature as a file and the signed text
# on standard input. This one answers with gpgv and the pinned key only.
cat > "$work/check" <<EOT
#!/bin/sh
sig=""
while [ \$# -gt 0 ]; do
  case "\$1" in --verify) sig="\$2"; shift ;; esac
  shift
done
exec gpgv --status-fd=1 --keyring "$work/signer.gpg" "\$sig" -
EOT
chmod +x "$work/check"

status="$(git -C "$repo" -c gpg.program="$work/check" -c gpg.openpgp.program="$work/check" verify-commit --raw "$commit" 2>&1)" ||
  no "no good signature from a pinned key on $commit"
case "$status" in
  *"[GNUPG:] GOODSIG "*"[GNUPG:] VALIDSIG "*) ;;
  *) no "no good signature from a pinned key on $commit" ;;
esac

echo "dependency-bot-commit: $commit is a dependency update with a good signature from a pinned key"
