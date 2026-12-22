#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Put the encrypted backups that are queued in the outbox into an
# S3-compatible bucket (ADR-0095).
#
# WHY THIS IS NOT PART OF THE BACKUP. The backup reads the ledger, and its
# service is on internal networks only: it has no route outside the host, and
# giving it one would put the one process that holds a whole plaintext dump
# on a network that reaches everywhere. So the work is split in three:
#
#   - the backup (scripts/backup-ledger.sh) encrypts a verified dump and its
#     report to a public key and leaves the two files in an outbox;
#   - this script, in a second service, READS the outbox and puts what it
#     finds in the bucket. The outbox is mounted read-only: it changes
#     nothing there. It has no ledger network, no object-store network, no
#     credential volume and no dump; what it can read is ciphertext, and the
#     bucket's credentials, which the backup hands it as .credentials in the
#     outbox;
#   - it has no route out of its own either. Its one network is internal and
#     its one neighbour is an egress gate (scripts/backup-egress.sh) that
#     lets a connection through to the bucket's host and to nothing else.
#
# WHAT A PASS DOES. Every innsegl-*.dump.age in the outbox that this script
# has not already put, oldest first, is put with its report. A file counts as
# put only when the bucket then says it holds as many bytes as were sent; its
# name then goes into `uploaded` in the state folder, which is this script's
# own and the only place it writes. The backup reads that list and removes
# those files from the outbox on its next run. The verdict goes into
# .remote-upload in the state folder, which the readiness report reads
# (scripts/backup-freshness.sh): `ok <dump>` for the newest one put, or
# `failed <why>`. A file that could not be put is tried again on the next
# pass.
#
# WHERE A FILE GOES IN THE BUCKET. Under the year, month and day its name
# carries: innsegl-20261221T205234Z.dump.age is put as
# 2026/12/21/innsegl-20261221T205234Z.dump.age. The name is kept whole, so a
# file fetched on its own still says what it is and when it was taken.
# MEASURED on a running host: every copy lay at the top of the bucket, one
# long line a file, and with a copy a day that is a list nobody reads. The
# top also holds README.txt, a plain note put by this script: what the files
# are, how the time in a name reads, and how one is opened. It is the only
# thing here that is not encrypted, and it holds nothing that needs to be:
# no key, no credential, and no name of a host or of where the bucket is. It
# is put again only when its text has changed.
#
# Nothing is ever removed from the bucket from here: how long a copy stays is
# the bucket's own rule, so credentials taken from this host cannot shorten
# it. The secret is read by the client from the credentials file and is on no
# command line.
#
# USAGE
#   scripts/backup-upload.sh --outbox DIR --state DIR [--endpoint URL]
#                            [--bucket NAME] [--credentials FILE]
#                            [--every SECONDS]
#
#   --outbox       the folder the backup queues into; only read
#                  (default $INNSEGL_BACKUP_REMOTE_OUTBOX)
#   --state        this script's own folder: the list of what it has put, and
#                  its verdict (default $INNSEGL_BACKUP_UPLOAD_STATE)
#   --endpoint     the bucket's endpoint (default $INNSEGL_BACKUP_REMOTE_ENDPOINT)
#   --bucket       the bucket (default $INNSEGL_BACKUP_REMOTE_BUCKET)
#   --credentials  an AWS shared-credentials file (default OUTBOX/.credentials)
#   --every        do not exit: make a pass every SECONDS (at least 5). After a
#                  failed pass the wait doubles, to at most
#                  $INNSEGL_BACKUP_UPLOAD_RETRY_MAX seconds (default 900)
#   -h, --help     this text
#
#   $INNSEGL_BACKUP_REMOTE_REGION  the region the client signs for
#                                  (default auto)
#   $HTTPS_PROXY, $HTTP_PROXY      the egress gate, when there is one; the
#                                  client reads them itself
#
# EXIT STATUS (one pass)
#   0  nothing was waiting, or everything waiting is in the bucket
#   1  something waiting could not be put; it is tried again
#   2  usage
#
# Portability: bash, and the aws client. Runs in the backup's image.
set -uo pipefail

outbox="${INNSEGL_BACKUP_REMOTE_OUTBOX:-}"
state="${INNSEGL_BACKUP_UPLOAD_STATE:-}"
endpoint="${INNSEGL_BACKUP_REMOTE_ENDPOINT:-}"
bucket="${INNSEGL_BACKUP_REMOTE_BUCKET:-}"
region="${INNSEGL_BACKUP_REMOTE_REGION:-auto}"
retry_max="${INNSEGL_BACKUP_UPLOAD_RETRY_MAX:-900}"
credentials=""
every=""

usage() { sed -n '/^# USAGE/,/^# Portability/p' "$0" | sed 's/^# \{0,1\}//' >&2; }
log() { printf 'backup-upload: %s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --outbox)      outbox="${2-}"; shift 2 || true ;;
    --state)       state="${2-}"; shift 2 || true ;;
    --endpoint)    endpoint="${2-}"; shift 2 || true ;;
    --bucket)      bucket="${2-}"; shift 2 || true ;;
    --credentials) credentials="${2-}"; shift 2 || true ;;
    --every)       every="${2-}"; shift 2 || true ;;
    -h|--help)     usage; exit 0 ;;
    *) printf 'backup-upload: unknown argument %s\n' "$1" >&2; usage; exit 2 ;;
  esac
done

[ -n "${outbox}" ] || { printf 'backup-upload: no outbox named (--outbox)\n' >&2; exit 2; }
[ -n "${state}" ] || { printf 'backup-upload: no state folder named (--state)\n' >&2; exit 2; }
[ -n "${credentials}" ] || credentials="${outbox}/.credentials"
for pair in "--every:${every}" "INNSEGL_BACKUP_UPLOAD_RETRY_MAX:${retry_max}"; do
  case "${pair##*:}" in
    *[!0-9]*) printf 'backup-upload: %s is %s, not a number of seconds\n' "${pair%:*}" "${pair##*:}" >&2; exit 2 ;;
  esac
done
if [ -n "${every}" ] && [ "${every}" -lt 5 ]; then
  printf 'backup-upload: --every is %ss; the floor is 5s\n' "${every}" >&2; exit 2
fi

marker="${state}/.remote-upload"
uploaded="${state}/uploaded"
errlog="${TMPDIR:-/tmp}/backup-upload.$$.log"
trap 'rm -f -- "${errlog}"' EXIT

record() {
  { printf '%s %s\n' "$(date -u +%s)" "$*" >"${marker}.$$" && mv -- "${marker}.$$" "${marker}"; } 2>/dev/null ||
    log "could not record the verdict in ${marker}"
}

failed() {
  log "REMOTE COPY FAILED -- $*"
  record "failed $*"
}

s3() {
  AWS_SHARED_CREDENTIALS_FILE="${credentials}" AWS_DEFAULT_REGION="${region}" \
  AWS_REQUEST_CHECKSUM_CALCULATION=when_required AWS_RESPONSE_CHECKSUM_VALIDATION=when_required \
    aws --endpoint-url "${endpoint}" "$@"
}

# key_for NAME -- where NAME goes in the bucket: under the day its name
# carries. A name that carries no day stays at the top.
key_for() {
  local name="$1" stamp="${1#innsegl-}"
  case "${stamp}" in
    [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T*)
      printf '%s/%s/%s/%s' "${stamp:0:4}" "${stamp:4:2}" "${stamp:6:2}" "${name}" ;;
    *) printf '%s' "${name}" ;;
  esac
}

put_as() {  # put_as FILE KEY -- fails unless the bucket then holds it whole
  local file="$1" key="$2" size held
  s3 s3 cp --only-show-errors "${file}" "s3://${bucket}/${key}" >"${errlog}" 2>&1 || return 1
  size="$(wc -c < "${file}" | tr -d ' ')"
  held="$(s3 s3api head-object --bucket "${bucket}" --query ContentLength --output text \
    --key "${key}" 2>>"${errlog}")" || return 1
  if [ "${held}" != "${size}" ]; then
    printf 'the bucket holds %s bytes of %s, %s were sent\n' "${held}" "${key}" "${size}" >>"${errlog}"
    return 1
  fi
}

put() { put_as "$1" "$(key_for "${1##*/}")"; }

# The note at the top of the bucket. Plain text on purpose: it is what
# someone reads who finds these files and does not know what made them.
note_text() {
  cat <<'NOTE'
ENCRYPTED BACKUPS OF AN INNSEGL LEDGER

What is here
  YYYY/MM/DD/innsegl-<time>.dump.age
      One backup of the ledger database: a PostgreSQL custom-format dump,
      encrypted.
  YYYY/MM/DD/innsegl-<time>.dump.verify.txt.age
      The report of the check that dump passed before it was sent,
      encrypted the same way.

  The folders are the year, month and day the dump was taken. The time in
  a name is when the dump was taken, in UTC:
  20261221T205234Z is 2026-12-21 20:52:34 UTC.

How these were made
  The ledger's host takes a dump, restores it into an empty database,
  checks the hash chain of every event in it and compares it with the
  sealed segments in the object store. Only a dump that passes is
  encrypted and sent here. The report beside each dump is the output of
  that check.

  Each file is encrypted with age (https://age-encryption.org) to a public
  key. The host holds no key that opens them, and neither does this
  bucket. Only the holder of the matching private key can read them.

How to open one
  age -d -i <private key file> -o innsegl.dump innsegl-<time>.dump.age
  pg_restore --no-owner --dbname <an empty database> innsegl.dump

  The report opens the same way:
  age -d -i <private key file> innsegl-<time>.dump.verify.txt.age

How long a file stays is this bucket's own rule. Nothing that writes here
removes anything.
NOTE
}

# put_note -- put README.txt at the top, unless the bucket was already given
# this text. What was put is remembered by its checksum in the state folder.
put_note() {
  local file="${TMPDIR:-/tmp}/backup-upload.$$.note" sum
  note_text >"${file}" 2>/dev/null || return 1
  sum="$(cksum < "${file}")"
  if [ "$(cat "${state}/.readme-put" 2>/dev/null)" = "${sum}" ]; then
    rm -f -- "${file}"; return 0
  fi
  if ! put_as "${file}" README.txt; then
    rm -f -- "${file}"; return 1
  fi
  rm -f -- "${file}"
  printf '%s\n' "${sum}" >"${state}/.readme-put" 2>/dev/null || true
  log "the note README.txt is at the top of the bucket ${bucket}"
}

why() { tail -n 1 "${errlog}" 2>/dev/null || true; }

is_uploaded() { [ -f "${uploaded}" ] && grep -qxF -- "$1" "${uploaded}"; }

# The list holds only names still in the outbox: once the backup has removed
# a file it put, its line has nothing left to say.
trim_uploaded() {
  local name
  [ -f "${uploaded}" ] || return 0
  while IFS= read -r name; do
    [ -n "${name}" ] && [ -f "${outbox}/${name}" ] && printf '%s\n' "${name}"
  done <"${uploaded}" >"${uploaded}.$$"
  mv -- "${uploaded}.$$" "${uploaded}"
}

one_pass() {
  local f report dump last="" waiting=0
  trim_uploaded 2>/dev/null || true
  for f in "${outbox}"/innsegl-*.dump.age; do
    [ -f "${f}" ] && ! is_uploaded "${f##*/}" && waiting=$((waiting + 1))
  done
  [ "${waiting}" -gt 0 ] || return 0
  if [ -z "${endpoint}" ] || [ -z "${bucket}" ]; then
    failed "the endpoint or the bucket is not set (INNSEGL_BACKUP_REMOTE_ENDPOINT, INNSEGL_BACKUP_REMOTE_BUCKET)"
    return 1
  fi
  if [ ! -r "${credentials}" ]; then
    failed "the credentials file ${credentials} cannot be read"
    return 1
  fi
  if ! put_note; then
    failed "could not put README.txt: $(why)"
    return 1
  fi
  for f in "${outbox}"/innsegl-*.dump.age; do
    [ -f "${f}" ] || continue
    is_uploaded "${f##*/}" && continue
    dump="${f##*/}"; dump="${dump%.age}"
    report="${f%.age}.verify.txt.age"
    if [ -f "${report}" ] && ! put "${report}"; then
      failed "could not put ${report##*/}: $(why)"
      return 1
    fi
    if ! put "${f}"; then
      failed "could not put ${dump}.age: $(why)"
      return 1
    fi
    if ! printf '%s\n' "${f##*/}" >>"${uploaded}"; then
      failed "put ${dump}.age and could not record it in ${uploaded}"
      return 1
    fi
    last="${dump}"
    log "${dump} is in the bucket ${bucket} as $(key_for "${dump}.age"), encrypted"
  done
  record "ok ${last}"
  return 0
}

if [ -z "${every}" ]; then
  one_pass
  exit $?
fi

# The loop is a container's first process, which ignores a signal it has no
# handler for: without this a stop waits out the runtime's grace period.
trap 'exit 0' TERM INT
log "a pass every ${every}s; a failed pass is retried, backing off to at most ${retry_max}s"
wait_for="${every}"
while :; do
  if one_pass; then
    wait_for="${every}"
    rm -f -- "${state}/.next-attempt" 2>/dev/null || true
  else
    wait_for=$((wait_for * 2))
    [ "${wait_for}" -le "${retry_max}" ] || wait_for="${retry_max}"
    log "next attempt in ${wait_for}s"
    # When that is, for the freshness report: a failure it shows is as old
    # as the last attempt, and reads as broken while this is only waiting.
    { printf '%s\n' "$(( $(date -u +%s) + wait_for ))" >"${state}/.next-attempt.$$" &&
        mv -- "${state}/.next-attempt.$$" "${state}/.next-attempt"; } 2>/dev/null || true
  fi
  sleep "${wait_for}" &
  wait $! || true
done
