#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# deploy-approval — a deployment host deploys only a commit an approver
# signed for (ADR-0089).
#
#   approve [--yes] [<commit>]  on the approver's machine: sign a tag
#                               deploy/<commit> for the head of origin/main,
#                               or the commit named, and push it
#   check <commit>              on the host: exit 0 when the commit is
#                               approved, or when no approvers file exists
#   newest <from> <to>          on the host: print the newest approved commit
#                               of the first-parent line from..to. With no
#                               approvers file, that is <to>
#   required                    exit 0 when this host has an approvers file
#
# THE APPROVAL is an annotated tag, deploy/<full commit>, signed with an SSH
# key. It says one thing: this commit may be deployed. It is made on the
# approver's machine, where the key is, and travels through the repository
# like any tag. Whoever can push to the repository can push or delete a tag;
# they cannot make one that verifies.
#
# THE APPROVERS FILE is $HOME/.innsegl/approvers on the host, in git's
# allowed-signers format, one approver a line:
#
#   <name> <key type> <public key>
#
# It is outside the checkout, so no merge can change who may approve. When it
# exists, approval is enforced; an empty file approves nobody. No setting
# turns the check off. A workstation client's file is
# $HOME/.innsegl/client/approvers, read when INNSEGL_APPROVAL_FOR=client
# (scripts/client-pull.sh); nothing reads any other path.
#
# WHAT check REFUSES: no tag for the commit; a tag with no signature; a
# signature by a key that is not in the file; and a signed tag for another
# commit that was pushed under this commit's name.
#
#   INNSEGL_APPROVER_KEY    approve only: the approver's key, a file path. A
#                           public key file is enough when the private key
#                           is held by an agent. Default: git config
#                           innsegl.approverKey
#   INNSEGL_APPROVER_AGENT  approve only: the socket of the SSH agent that
#                           holds the key, when it is not the session's own.
#                           Default: git config innsegl.approverAgent
#
# Exit status: 0 done or approved, 1 refused or not approved, 2 usage.

set -euo pipefail

# A host and a workstation client each have their own file, so the check on
# what a client pulls does not also gate a development stack on the same
# machine. The role picks one of two fixed paths; it is never a path itself.
case "${INNSEGL_APPROVAL_FOR:-host}" in
  host) APPROVERS="$HOME/.innsegl/approvers" ;;
  client) APPROVERS="$HOME/.innsegl/client/approvers" ;;
  *) echo "deploy-approval: INNSEGL_APPROVAL_FOR is host or client" >&2; exit 2 ;;
esac

refuse() {
  echo "deploy-approval: refused — $*" >&2
  exit 1
}

usage() {
  echo "usage: deploy-approval.sh approve [--yes] [<commit>] | check <commit> | newest <from> <to> | required" >&2
  exit 2
}

full_commit() {  # full_commit <commit>: the 40-character id, or nothing
  git rev-parse -q --verify "$1^{commit}" 2>/dev/null || true
}

# approved <full commit> — 0 when a tag deploy/<commit>, signed by a listed
# approver, names exactly that commit. Says why not on stderr.
approved() {
  local commit="$1" tag="deploy/$1" target
  if ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null 2>&1; then
    git fetch -q origin "refs/tags/$tag:refs/tags/$tag" >/dev/null 2>&1 || true
  fi
  if ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null 2>&1; then
    echo "deploy-approval: ${commit:0:12} is not approved: there is no tag $tag" >&2
    return 1
  fi
  if [ "$(git cat-file -t "refs/tags/$tag")" != tag ]; then
    echo "deploy-approval: ${commit:0:12} is not approved: $tag is not a signed tag" >&2
    return 1
  fi
  target="$(git rev-parse -q --verify "refs/tags/$tag^{commit}" 2>/dev/null || true)"
  if [ "$target" != "$commit" ]; then
    echo "deploy-approval: ${commit:0:12} is not approved: $tag approves ${target:0:12}, another commit" >&2
    return 1
  fi
  if ! git -c gpg.format=ssh -c "gpg.ssh.allowedSignersFile=$APPROVERS" verify-tag "refs/tags/$tag" >/dev/null 2>&1; then
    echo "deploy-approval: ${commit:0:12} is not approved: the signature on $tag is not by an approver in $APPROVERS" >&2
    return 1
  fi
  return 0
}

cmd_required() {
  [ -f "$APPROVERS" ]
}

cmd_check() {
  local commit
  [ $# -eq 1 ] || usage
  commit="$(full_commit "$1")"
  [ -n "$commit" ] || refuse "$1 is not a commit here"
  if ! cmd_required; then
    echo "deploy-approval: approval is not enforced on this host (no $APPROVERS)"
    return 0
  fi
  approved "$commit" || exit 1
  echo "deploy-approval: ${commit:0:12} is approved"
}

cmd_newest() {
  local from to commit
  [ $# -eq 2 ] || usage
  from="$(full_commit "$1")"
  to="$(full_commit "$2")"
  [ -n "$from" ] && [ -n "$to" ] || refuse "$1..$2 is not a range of commits here"
  if ! cmd_required; then
    printf '%s\n' "$to"
    return 0
  fi
  while read -r commit; do
    if approved "$commit" 2>/dev/null; then
      printf '%s\n' "$commit"
      return 0
    fi
  done < <(git rev-list --first-parent "$from..$to")
  echo "deploy-approval: no commit of ${from:0:12}..${to:0:12} is approved" >&2
  exit 1
}

cmd_approve() {
  local yes=0 commit="" key tag answer agent existing
  while [ $# -gt 0 ]; do
    case "$1" in
      --yes) yes=1 ;;
      -*) usage ;;
      *) [ -z "$commit" ] || usage; commit="$1" ;;
    esac
    shift
  done
  key="${INNSEGL_APPROVER_KEY-$(git config --get innsegl.approverKey 2>/dev/null || true)}"
  [ -n "$key" ] ||
    refuse "no approver key: set INNSEGL_APPROVER_KEY, or git config innsegl.approverKey, to your SSH key file"
  [ -f "$key" ] || refuse "the approver key $key is not a file"
  agent="${INNSEGL_APPROVER_AGENT-$(git config --get innsegl.approverAgent 2>/dev/null || true)}"
  if [ -n "$agent" ]; then
    [ -S "$agent" ] || refuse "the approver agent $agent is not a socket"
    export SSH_AUTH_SOCK="$agent"
  fi

  git fetch -q origin main || refuse "git fetch origin main failed"
  commit="$(full_commit "${commit:-origin/main}")"
  [ -n "$commit" ] || refuse "that is not a commit here"
  git merge-base --is-ancestor "$commit" origin/main ||
    refuse "${commit:0:12} is not on origin/main; only a merged commit can be approved"
  tag="deploy/$commit"

  echo "deploy-approval: approving ${commit:0:12} for deployment"
  git --no-pager log -1 --format='  %h  %s  (%cd)' --date=short "$commit"
  # An approval origin already holds is the approval: a second signing of it
  # is a different tag under the same name, and origin rejects the push.
  existing="$(git ls-remote origin "refs/tags/$tag")" || refuse "could not ask origin for $tag"
  if [ -n "$existing" ]; then
    git fetch -q origin "+refs/tags/$tag:refs/tags/$tag" || refuse "could not fetch $tag from origin"
    [ "$(git cat-file -t "refs/tags/$tag")" = tag ] &&
      [ "$(git rev-parse -q --verify "refs/tags/$tag^{commit}")" = "$commit" ] ||
      refuse "origin holds a $tag that does not approve ${commit:0:12}; it has to be removed there first"
    echo "deploy-approval: ${commit:0:12} is already approved: origin holds $tag, and nothing is signed again"
    return 0
  fi

  if [ "$yes" != 1 ]; then
    [ -t 0 ] || refuse "no --yes, and no terminal to confirm on"
    printf 'Sign and push %s? [y/N] ' "$tag"
    read -r answer || answer=""
    case "$answer" in y|Y|yes|YES) ;; *) refuse "not confirmed" ;; esac
  fi

  git -c gpg.format=ssh -c "user.signingkey=$key" tag -s -f -m "approved for deployment: $commit" "$tag" "$commit" ||
    refuse "could not sign $tag with $key"
  git push -q origin "refs/tags/$tag" || refuse "could not push $tag"
  echo "deploy-approval: pushed $tag"
}

case "${1:-}" in
  approve) shift; cmd_approve "$@" ;;
  check) shift; cmd_check "$@" ;;
  newest) shift; cmd_newest "$@" ;;
  required) cmd_required ;;
  *) usage ;;
esac
