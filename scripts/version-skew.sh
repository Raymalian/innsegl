#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# A client and a core of different versions (OPS-236).
#
# A workstation's client and the core are updated by separate commands, so
# for a while one runs newer code than the other. This runs both orders on
# a DEVELOPMENT stack of its own (ADR-0072):
#
#   1. the core of the previous commit, the client of this one
#   2. the core of this commit, the client of the previous one
#
# "The client of a commit" is that commit's own test/devstack run: it
# enrols a machine, starts the client service, reads the core through it,
# renews the certificate and unlocks the key store; then a session of that
# machine is recorded by the core and its commit signed and verified, with
# a stand-in for the model.
#
#   scripts/version-skew.sh <previous-commit>
#
# It works in two clones under a temporary directory, with a home of its
# own, and removes what it started. It refuses to start when a development
# stack is already up, and it never names a live stack.
#
# Exit status: 0 both orders passed; 1 one failed; 2 it could not run.
set -eu

say() { echo "version-skew: $*"; }
refuse() {
  echo "version-skew: $*" >&2
  exit 2
}

[ $# -eq 1 ] || refuse "usage: scripts/version-skew.sh <previous-commit>"
root=$(cd "$(dirname "$0")/.." && pwd)
old=$(git -C "$root" rev-parse --verify --quiet "$1^{commit}") ||
  refuse "$1 is not a commit of this repository"
new=$(git -C "$root" rev-parse HEAD)
for tool in docker go age-keygen; do
  command -v "$tool" >/dev/null 2>&1 || refuse "$tool is not installed"
done
if [ "$old" = "$new" ]; then
  say "the previous commit is this one; nothing to compare"
  exit 0
fi
[ -z "$(docker ps -aq --filter name=innsegl-dev)" ] ||
  refuse "a development stack is already up; this run would replace it. Take it down first."

# What must not move with the home directory.
docker_host=${DOCKER_HOST:-$(docker context inspect -f '{{.Endpoints.docker.Host}}' 2>/dev/null || true)}
docker_config=${DOCKER_CONFIG:-$HOME/.docker}
gocache=$(go env GOCACHE)
gomodcache=$(go env GOMODCACHE)
gopath=$(go env GOPATH)

work=$(mktemp -d /tmp/innsegl-skew.XXXXXX)
# The tests' temporary directory, as short as it can be: the client
# service's socket lives under it, and a socket's path is limited to about
# a hundred characters. Measured: under "$work/tmp" the service never
# answered on macOS.
short=$(mktemp -d /tmp/sk.XXXXXX)

home="$work/home"
state="$work/state"
# in_dev DIR COMMAND...: run in a clone, as a development stack, under the
# throwaway home. Every make and every go test below goes through it.
in_dev() {
  dir=$1
  shift
  (cd "$dir" && env HOME="$home" TMPDIR="$short" INNSEGL_STACK=dev INNSEGL_IMAGE_SOURCE=build \
    DOCKER_HOST="$docker_host" DOCKER_CONFIG="$docker_config" \
    GOCACHE="$gocache" GOMODCACHE="$gomodcache" GOPATH="$gopath" \
    INNSEGL_DEVSTACK_E2E=1 INNSEGL_DEVSTACK_STATE="$state" \
    INNSEGL_DEVSTACK_IDENTITY="$work/identity.txt" "$@")
}

# The services run as uid 1000 and write to folders under the home, which
# make creates as the user running it. On a Linux host where that user is
# not uid 1000 the core cannot write them and does not start (measured on a
# CI runner: "mkdir /agentlog/gateway-incomplete: permission denied"). The
# home here is thrown away, so there the stack's folders are made writable
# by anyone. On macOS the runtime maps ownership and nothing is changed.
stack_umask=$(umask)
if [ "$(uname -s)" = Linux ] && [ "$(id -u)" != 1000 ]; then
  stack_umask=000
  say "this user is not uid 1000: the throwaway home is made writable by the services"
fi

# down: remove the development stack, by its own targets and then by name.
down() {
  for clone in "$work/old" "$work/new"; do
    [ -d "$clone" ] || continue
    for target in innsegl-purge sigstore-down spire-down; do
      in_dev "$clone" make "$target" >/dev/null 2>&1 || true
    done
  done
  ids=$(docker ps -aq --filter name=innsegl-dev)
  # shellcheck disable=SC2086 # a list of ids
  [ -z "$ids" ] || docker rm -f $ids >/dev/null 2>&1 || true
  ids=$(docker volume ls -q --filter name=innsegl-dev)
  # shellcheck disable=SC2086
  [ -z "$ids" ] || docker volume rm $ids >/dev/null 2>&1 || true
  ids=$(docker network ls -q --filter name=innsegl-dev)
  # shellcheck disable=SC2086
  [ -z "$ids" ] || docker network rm $ids >/dev/null 2>&1 || true
}
cleanup() {
  down
  # A file a service wrote as its own user may not be removable here.
  rm -rf "$work" "$short" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

clone_at() {
  git clone -q "$root" "$2"
  git -C "$2" checkout -q --detach "$1"
}
clone_at "$old" "$work/old"
clone_at "$new" "$work/new"

failed=""
# pair CORE CLIENT LABEL: the core of one clone, the client of the other.
pair() {
  core=$1
  client=$2
  label=$3
  log="$work/$label"
  say "$label: starting"
  # A home of its own for each round: the services of the round before
  # wrote files there as their own user, which this user may not remove.
  home="$work/home.$label"
  state="$work/state.$label"
  mkdir -p "$home" "$state"
  rm -f "$work/identity.txt"
  age-keygen -o "$work/identity.txt" 2>/dev/null
  recipient=$(age-keygen -y "$work/identity.txt")
  # A hosted core with key custody on: what an enrolled client talks to.
  printf 'INNSEGL_GATEWAY_CLIENT_AUTH=spiffe\nINNSEGL_CA_CUSTODY=on\nINNSEGL_CA_CUSTODY_RECIPIENTS=%s\n' \
    "$recipient" >>"$core/deploy/compose/.env"
  if ! (umask "$stack_umask" && in_dev "$core" make start) >"$log.start.log" 2>&1 ||
    ! (umask "$stack_umask" && in_dev "$core" make update) >"$log.update.log" 2>&1; then
    say "$label: FAILED, the core did not start"
    tail -n 40 "$log.start.log" "$log.update.log" 2>/dev/null || true
    failed="$failed $label"
    down
    return 0
  fi
  if in_dev "$client" go test ./test/devstack/ -run OPS209 -count=1 -p 1 -v >"$log.client.log" 2>&1; then
    say "$label: passed"
    grep -E 'the client says|innsegl status says|the client renewed|the client signed|the ledger recorded' "$log.client.log" | cut -c1-240 || true
  else
    say "$label: FAILED"
    tail -n 60 "$log.client.log"
    failed="$failed $label"
  fi
  down
}

pair "$work/old" "$work/new" "previous-core-new-client"
pair "$work/new" "$work/old" "new-core-previous-client"

if [ -n "$failed" ]; then
  say "failed:$failed"
  exit 1
fi
say "both orders passed"
