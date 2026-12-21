#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The one way out for an encrypted backup: a proxy that lets a connection
# through to the bucket's host, on the bucket's port, and refuses every other
# (ADR-0095).
#
# WHY. The uploader (scripts/backup-upload.sh) has to reach a bucket outside
# the host, and a container runtime's network is all or nothing: a network
# that is not internal reaches everywhere. So the uploader's own network IS
# internal, and its one neighbour is this gate, which is on a second network
# that does reach out. The uploader cannot resolve or reach anything itself;
# what it asks this gate for is checked against one name.
#
# THE RULE IS THE ENDPOINT'S HOST AND PORT, read from the same setting the
# uploader is given, so the two cannot disagree. A request for any other
# host is refused with 403 and logged, and so is a tunnel to that host on
# any other port. (The port binds tunnels, which is every https endpoint; a
# plain http endpoint is held to its host.) With no endpoint set nothing is
# allowed at all. Changing the endpoint is a
# change to this service's environment, so it is recreated with the new rule.
#
# USAGE
#   scripts/backup-egress.sh [--endpoint URL] [--port N] [--print]
#
#   --endpoint  the bucket's endpoint (default $INNSEGL_BACKUP_REMOTE_ENDPOINT)
#   --port      the port to listen on (default 8888)
#   --print     print the proxy's configuration and its one rule, and exit
#   -h, --help  this text
#
# EXIT STATUS
#   2  usage, or an endpoint that is not http(s)://host[:port]
#   otherwise the proxy's own; it does not return while it runs
#
# Portability: bash, and tinyproxy. Runs in the backup's image.
set -uo pipefail

endpoint="${INNSEGL_BACKUP_REMOTE_ENDPOINT:-}"
listen=8888
print=0

usage() { sed -n '/^# USAGE/,/^# Portability/p' "$0" | sed 's/^# \{0,1\}//' >&2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --endpoint) endpoint="${2-}"; shift 2 || true ;;
    --port)     listen="${2-}"; shift 2 || true ;;
    --print)    print=1; shift ;;
    -h|--help)  usage; exit 0 ;;
    *) printf 'backup-egress: unknown argument %s\n' "$1" >&2; usage; exit 2 ;;
  esac
done

host=""; port=""
if [ -n "${endpoint}" ]; then
  case "${endpoint}" in
    https://*) rest="${endpoint#https://}"; port=443 ;;
    http://*)  rest="${endpoint#http://}"; port=80 ;;
    *) printf 'backup-egress: the endpoint %s is not http(s)://host[:port]\n' "${endpoint}" >&2; exit 2 ;;
  esac
  rest="${rest%%/*}"
  host="${rest%%:*}"
  [ "${rest}" = "${host}" ] || port="${rest##*:}"
  case "${host}" in
    ''|*[!A-Za-z0-9.-]*) printf 'backup-egress: %s names no host this gate can allow\n' "${endpoint}" >&2; exit 2 ;;
  esac
  case "${port}" in
    ''|*[!0-9]*) printf 'backup-egress: %s names no port this gate can allow\n' "${endpoint}" >&2; exit 2 ;;
  esac
fi

dir="$(mktemp -d "${TMPDIR:-/tmp}/backup-egress.XXXXXX")"
# One line, the whole name, dots literal. With no endpoint: a pattern no
# host name can match, so the default below refuses everything.
if [ -n "${host}" ]; then
  printf '^%s$\n' "$(printf '%s' "${host}" | sed 's/\./\\./g')" >"${dir}/filter"
else
  printf '^$\n' >"${dir}/filter"
fi
{
  printf 'Port %s\n' "${listen}"
  printf 'Listen 0.0.0.0\n'
  printf 'Timeout 600\n'
  printf 'MaxClients 20\n'
  # Refuse what the filter does not name, and match the whole host name.
  printf 'FilterDefaultDeny Yes\n'
  printf 'FilterType ere\n'
  printf 'FilterCaseSensitive Off\n'
  printf 'Filter "%s"\n' "${dir}/filter"
  # A tunnel only to the bucket's port. With no endpoint the filter already
  # refuses every host; port 1 is named so that no tunnel port is open.
  printf 'ConnectPort %s\n' "${port:-1}"
  printf 'DisableViaHeader Yes\n'
  printf 'LogLevel Connect\n'
} >"${dir}/tinyproxy.conf"

if [ "${print}" -eq 1 ]; then
  cat "${dir}/tinyproxy.conf"
  printf 'rule: '; cat "${dir}/filter"
  rm -rf "${dir}"
  exit 0
fi

if [ -n "${host}" ]; then
  printf 'backup-egress: allowing %s on port %s, and nothing else\n' "${host}" "${port}"
else
  printf 'backup-egress: no bucket endpoint is set; allowing nothing\n'
fi
exec tinyproxy -d -c "${dir}/tinyproxy.conf"
