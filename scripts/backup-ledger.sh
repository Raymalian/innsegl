#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Take a verified backup of the ledger hot tier (issue #160, RM-099).
#
# WHAT THIS IS FOR
# ----------------
# runbooks/index-rebuild.md §0: a sealed segment adjudicates a backup, it does
# not supply one -- "there is no rebuild-from-segments-alone". If every
# Postgres backup is gone, the event bodies (agent_type, task_ref, run_id,
# every tool_call and its digest) are gone with them, and nothing in this
# repository recovers them. So a backup nobody has checked against the sealed
# segments is not evidence, it is a file that looks like evidence.
#
# This script takes that check at BACKUP time rather than only at restore
# time, per the issue: "A backup nobody has verified is the same shape as a
# gate nobody has watched fail." It does four things, in order:
#
#   1. pg_dump the whole `innsegl` schema OVER THE NETWORK, as a role that
#      can read it and cannot write it.
#   2. Restore that dump into a private Postgres this run starts and stops --
#      never the ledger's server (runbooks/index-rebuild.md §2.2, RM-356) --
#      which proves the dump actually restores rather than merely that pg_dump
#      exited 0. The backup role needs no CREATEDB for it.
#   3. Extract the restored event_hash column, in chain_position order.
#   4. Adjudicate it against the sealed segments with the gate this repository
#      already ships and already self-tests: runbooks/verify-rebuilt-index.sh.
#      This script does not re-implement that check; a second implementation
#      of "does the index match the segments" is a second thing that can
#      disagree with the first (doc 04 §5.4).
#
# WHAT IS IN THE DUMP
# --------------------
# The whole `innsegl` schema, not a two-table extract of innsegl.events and
# innsegl.chain. A restore per runbooks/index-rebuild.md §4 loads the dump into
# a FRESH database and expects the schema -- the append-only triggers, the
# chain-link trigger, the CHECK constraints -- to come back with it, not to be
# re-applied from migrations by hand. It also expects innsegl.idempotency
# (migration 0002): without it a resumed MCP would be unable to tell a retried
# request from a new one and could re-append an event a client believes it
# already sent. The evidence lives in two tables; a *usable* restore needs the
# schema that enforces what the evidence means.
#
# WHERE THE DUMP GOES
# --------------------
# A local path, by default $INNSEGL_BACKUP_DIR or ./backups. doc 05 §2 already
# specifies WORM object storage with a lock for segments, and the issue names
# it as the eventual home for this dump too -- but this script does not upload
# anywhere. Shipping a cloud upload path here would mean this repository
# holding credentials for a bucket it does not operate, for a destination the
# maintainer has not chosen. A local path is the smallest correct default: it
# works with no configuration, on the laptop this is most likely to be run
# from first, and moving the file to WORM storage afterwards is one `aws s3 cp`
# regardless of which bucket is decided on.
#
# WHAT "VERIFIED" MEANS WHEN THE SEGMENTS ARE MISSING
# ----------------------------------------------------
# A backup taken with no sealed segments to check it against is not called
# good. It is not refused either -- refusing to write the dump because the
# object store is unreachable would leave an operator with nothing at all
# during exactly the outage this exists for. So the dump is always written and
# always kept; what changes is the exit status and the words printed. Loud and
# unverified beats quiet and unverified, which is the whole argument of §0.
#
# THE TWO WAYS A BACKUP FAILS MEAN OPPOSITE THINGS (RM-163, #267)
# ----------------------------------------------------------------
# Until this issue both of them exited 5, and a caller that could not tell them
# apart had one sensible response left: treat every failure as final and wait.
# That is what happened on the day #267 records -- the ledger was unreachable
# for about two minutes during a database restart, and the next attempt was a
# day later.
#
#   COULD NOT REACH THE LEDGER (exit 6). Nothing was dumped, so nothing has been
#   learned about the ledger or about any dump. This says nothing bad about the
#   backup; it says the ledger did not answer. Worth trying again shortly.
#
#   A DUMP WAS PRODUCED AND DOES NOT VERIFY (exit 5, exit 3). The ledger
#   answered. What came back is empty, or will not restore, or restores and
#   disagrees with a sealed segment. Retrying that in seconds produces a second
#   bad dump; exit 3 in particular is an integrity incident and wants a person.
#
# Which one a mid-run failure was is decided by ASKING THE LEDGER AGAIN, not by
# reading the client's error text. A message is a string that changes between
# client versions; a connection either opens or it does not.
#
# WHAT A FAILURE SAYS ABOUT WHAT IS AT RISK. "FAILED" does not say what is
# unprotected. Every failing run measures two numbers -- how long since the last
# dump that actually verified, and how many events have been appended above it
# -- prints them, and leaves them in $out_dir/.exposure for the scheduler to
# repeat. They are cleared at the start of every run, so a stale number is never
# reported as a current one, and a run that succeeds leaves none behind.
#
# EXIT STATUS (does not reuse verify-rebuilt-index.sh's numbers on purpose --
# this is a different contract with an extra failure mode of its own)
#   0  the dump was taken, restores, and matches every sealed segment it covers
#   2  the command line was not understood
#   3  the dump was taken and restores, but disagrees with a sealed segment --
#      an integrity incident, not a backup. Do not rely on it.
#   4  the dump was taken and restores, but no sealed segments were available
#      to adjudicate it against. It is kept, and it is unverified.
#   5  a dump was produced and is not usable: it is empty, it does not restore,
#      or the restore could not be read back. The ledger answered.
#   6  the ledger could not be reached, so no usable dump was produced and none
#      was judged. Transient until shown otherwise.
#
# Portability: bash 3.2 (macOS), the same discipline as verify-rebuilt-index.sh
# and the scripts/*.sh gates. No mapfile, no arrays, no ${var,,}.

set -euo pipefail

# RM-349: dumps hold the whole ledger and are for the operator alone (CLI-040).
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
GATE="${REPO_ROOT}/runbooks/verify-rebuilt-index.sh"

readonly EXIT_OK=0
readonly EXIT_USAGE=2
readonly EXIT_MISMATCH=3
readonly EXIT_UNVERIFIED=4
readonly EXIT_DUMP_FAILED=5
readonly EXIT_UNREACHABLE=6


usage() {
  cat <<'USAGE'
backup-ledger.sh - take a pg_dump of the innsegl ledger and verify it against
                    the sealed segments before calling it good

Usage:
  scripts/backup-ledger.sh [options]

Options:
  --out DIR               directory to write the dump and its verification
                          report into (default: $INNSEGL_BACKUP_DIR or
                          ./backups)
  --postgres-host H       ledger host to connect to (default: $PGHOST or
                          postgres). A NETWORK client: this script holds no
                          container-runtime socket and launches no container.
  --postgres-port P       (default: $PGPORT or 5432)
  --database NAME         database to dump (default: innsegl)
  --role NAME             database role to connect as (default:
                          $INNSEGL_BACKUP_ROLE or innsegl_backup). Its password
                          comes from the file $INNSEGL_BACKUP_PASSWORD_FILE
                          names, or from $INNSEGL_BACKUP_PASSWORD; never an
                          argument, so it cannot reach a process listing.
  --segments DIR          a directory of already-fetched sealed segment
                          objects (see runbooks/index-rebuild.md §6.1). Skips
                          fetching from object storage -- use this for a
                          restore you already staged, or in a test.
  --object-store-endpoint host:port of the object store's S3 GATEWAY. Not the
                          Filer or the volume server: those have one route in
                          and it is the gateway (doc 05 §1)
                          (default: innsegl-s3:8333)
  --object-store-bucket NAME   segment bucket (default: innsegl-segments)
  --object-store-prefix P      key prefix segments are stored under, matching
                          $INNSEGL_OBJECT_STORE_PREFIX on the sealer
                          (default: segments/, deploy/compose/innsegl.yml's
                          default -- the innsegl binary's own default is "")
  --object-store-access-key K  (default: innsegl)
  --object-store-secret-key-file F
                          a file holding the secret key (default: the file
                          $INNSEGL_OBJECT_STORE_SECRET_KEY_FILE names, or
                          $INNSEGL_OBJECT_STORE_SECRET_KEY). There is no
                          default value (ADR-0078)
  --object-store-secret-key K  the secret key itself; visible in a process
                          listing, so prefer the file
  --copy-to DIR           after a backup VERIFIES, also copy the dump and its
                          report here (default: $INNSEGL_BACKUP_COPY_DIR). The
                          deployment points it at a host folder bind-mounted
                          from outside the container runtime (RM-190). A copy
                          that fails is logged and recorded in .host-copy
                          under --out; it does not un-verify the backup
  --remote-outbox DIR     after a backup VERIFIES, also encrypt the dump and its
                          report into this folder (default:
                          $INNSEGL_BACKUP_REMOTE_OUTBOX), where
                          scripts/backup-upload.sh finds them and puts them
                          in an S3-compatible bucket. This script reaches no
                          bucket itself. Needs the settings below. A dump is
                          never queued unencrypted, and a failure is logged
                          and recorded in .remote-copy in the outbox; it does
                          not un-verify the backup. The outbox keeps the
                          newest --keep queued backups
  --remote-state DIR      the uploader's own folder, only read here (default:
                          $INNSEGL_BACKUP_UPLOAD_STATE). What its `uploaded`
                          list names is removed from the outbox
  --remote-endpoint URL   the bucket's endpoint
                          (default: $INNSEGL_BACKUP_REMOTE_ENDPOINT)
  --remote-bucket NAME    the bucket (default: $INNSEGL_BACKUP_REMOTE_BUCKET)
  --remote-recipient KEY  the age public key the copy is encrypted to
                          (default: $INNSEGL_BACKUP_REMOTE_RECIPIENT). Its
                          private key is what a restore needs and is kept off
                          this host
  --remote-credentials F  an AWS shared-credentials file for the bucket
                          (default: $INNSEGL_BACKUP_REMOTE_CREDENTIALS_FILE).
                          It is handed to the uploader as .credentials in the
                          outbox, mode 0600
  --keep N                after a backup VERIFIES, keep the newest N verified
                          backups under --out and under --copy-to and remove
                          the older ones (default: $INNSEGL_BACKUP_KEEP, or
                          14). 0 removes nothing. A backup that mismatched is
                          never removed
  --quiet                 print less on success; failures are always reported
  -h, --help              this text

Exit status: see the header comment of this script. In short: 0 verified,
3 disagrees with a sealed segment, 4 kept but unadjudicated, 5 a dump that is
not usable, 6 the ledger could not be reached.
USAGE
}

# ---------------------------------------------------------------------------
# Arguments.
# ---------------------------------------------------------------------------

out_dir="${INNSEGL_BACKUP_DIR:-${REPO_ROOT}/backups}"
pg_host="${PGHOST:-postgres}"
pg_port="${PGPORT:-5432}"
database="${PGDATABASE:-innsegl}"
role="${INNSEGL_BACKUP_ROLE:-innsegl_backup}"
segments_dir=""
object_store_endpoint="innsegl-s3:8333"
object_store_bucket="innsegl-segments"
object_store_prefix="segments/"
object_store_access_key="innsegl"
object_store_secret_key="${INNSEGL_OBJECT_STORE_SECRET_KEY:-}"
object_store_secret_key_file="${INNSEGL_OBJECT_STORE_SECRET_KEY_FILE:-}"
object_store_region="${INNSEGL_OBJECT_STORE_REGION:-us-east-1}"
copy_dir="${INNSEGL_BACKUP_COPY_DIR:-}"
keep="${INNSEGL_BACKUP_KEEP:-14}"
remote_endpoint="${INNSEGL_BACKUP_REMOTE_ENDPOINT:-}"
remote_bucket="${INNSEGL_BACKUP_REMOTE_BUCKET:-}"
remote_recipient="${INNSEGL_BACKUP_REMOTE_RECIPIENT:-}"
remote_credentials="${INNSEGL_BACKUP_REMOTE_CREDENTIALS_FILE:-}"
remote_outbox="${INNSEGL_BACKUP_REMOTE_OUTBOX:-}"
remote_state="${INNSEGL_BACKUP_UPLOAD_STATE:-}"
quiet=0

while [ $# -gt 0 ]; do
  case "$1" in
    --out)                     out_dir="${2-}"; shift 2 || true ;;
    --postgres-host)           pg_host="${2-}"; shift 2 || true ;;
    --postgres-port)           pg_port="${2-}"; shift 2 || true ;;
    --database)                database="${2-}"; shift 2 || true ;;
    --role)                    role="${2-}"; shift 2 || true ;;
    --segments)                segments_dir="${2-}"; shift 2 || true ;;
    --object-store-endpoint)   object_store_endpoint="${2-}"; shift 2 || true ;;
    --object-store-bucket)     object_store_bucket="${2-}"; shift 2 || true ;;
    --object-store-prefix)     object_store_prefix="${2-}"; shift 2 || true ;;
    --object-store-access-key) object_store_access_key="${2-}"; shift 2 || true ;;
    --object-store-secret-key) object_store_secret_key="${2-}"; object_store_secret_key_file=""; shift 2 || true ;;
    --object-store-secret-key-file) object_store_secret_key_file="${2-}"; object_store_secret_key=""; shift 2 || true ;;
    --copy-to)                 copy_dir="${2-}"; shift 2 || true ;;
    --keep)                    keep="${2-}"; shift 2 || true ;;
    --remote-endpoint)         remote_endpoint="${2-}"; shift 2 || true ;;
    --remote-bucket)           remote_bucket="${2-}"; shift 2 || true ;;
    --remote-recipient)        remote_recipient="${2-}"; shift 2 || true ;;
    --remote-credentials)      remote_credentials="${2-}"; shift 2 || true ;;
    --remote-outbox)           remote_outbox="${2-}"; shift 2 || true ;;
    --remote-state)            remote_state="${2-}"; shift 2 || true ;;
    --quiet)                   quiet=1; shift ;;
    -h|--help)                 usage; exit "${EXIT_OK}" ;;
    *)
      printf 'backup-ledger: unknown argument %s\n\n' "$1" >&2
      usage >&2
      exit "${EXIT_USAGE}"
      ;;
  esac
done

case "${keep}" in
  ''|*[!0-9]*)
    printf 'backup-ledger: --keep takes a whole number of backups, not "%s"\n\n' "${keep}" >&2
    usage >&2
    exit "${EXIT_USAGE}"
    ;;
esac

if [ ! -x "${GATE}" ]; then
  printf 'backup-ledger: %s is missing or not executable\n' "${GATE}" >&2
  exit "${EXIT_USAGE}"
fi
# ADR-0078: the stack hands both credentials over as files.
if [ -n "${INNSEGL_BACKUP_PASSWORD_FILE:-}" ]; then
  if [ ! -s "${INNSEGL_BACKUP_PASSWORD_FILE}" ]; then
    printf 'backup-ledger: INNSEGL_BACKUP_PASSWORD_FILE names %s, which is missing or empty\n' "${INNSEGL_BACKUP_PASSWORD_FILE}" >&2
    exit "${EXIT_USAGE}"
  fi
  INNSEGL_BACKUP_PASSWORD="$(head -n 1 "${INNSEGL_BACKUP_PASSWORD_FILE}")"
fi
if [ -n "${object_store_secret_key_file}" ]; then
  if [ ! -s "${object_store_secret_key_file}" ]; then
    printf 'backup-ledger: the object store secret key file %s is missing or empty\n' "${object_store_secret_key_file}" >&2
    exit "${EXIT_USAGE}"
  fi
  object_store_secret_key="$(head -n 1 "${object_store_secret_key_file}")"
fi
if [ -z "${INNSEGL_BACKUP_PASSWORD:-}" ]; then
  printf 'backup-ledger: INNSEGL_BACKUP_PASSWORD is unset. This connects over the network as\n' >&2
  printf '  %s and needs its password; it is never an argument, because an argument\n' "${role}" >&2
  printf '  is visible in a process listing to everything else on the machine.\n' >&2
  exit "${EXIT_USAGE}"
fi
if [ -n "${segments_dir}" ] && [ ! -d "${segments_dir}" ]; then
  printf 'backup-ledger: --segments %s is not a directory\n' "${segments_dir}" >&2
  exit "${EXIT_USAGE}"
fi
export PGPASSWORD="${INNSEGL_BACKUP_PASSWORD}"

say()  { [ "${quiet}" -eq 1 ] || printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }

mkdir -p "${out_dir}"

# THE LEDGER IS ONLY EVER READ. pg_ro is the backup role as it is:
# internal/api/readonly.sql leaves it with default_transaction_read_only = on
# and no CREATEDB (RM-356, #604), and the dump needs neither.
pg_ro() {
  cmd="$1"; shift
  "${cmd}" -h "${pg_host}" -p "${pg_port}" -U "${role}" "$@"
}

# THE RESTORE RUNS ON A SERVER OF ITS OWN (RM-356, #604). Proving a dump
# restores needs a database to restore it into. That used to be a throwaway
# database on the ledger's own server, so the backup's credential -- the one
# that leaves the core every night -- could create databases there. Now the
# check starts a private Postgres in this run's work directory: no TCP
# listener, a Unix socket in a directory only this user can open, stopped and
# removed when the run ends. The ledger's server is never written.
local_pg_dir=""
local_pg_started=""
pg_local() {
  cmd="$1"; shift
  "${cmd}" -h "${local_pg_dir}" -p 5432 -U innsegl_restore "$@"
}
local_pg_stop() {
  if [ -n "${local_pg_started}" ]; then
    pg_ctl -D "${local_pg_dir}/data" -m immediate -w stop >/dev/null 2>&1 || true
    local_pg_started=""
  fi
}
for tool in pg_dump pg_restore psql initdb pg_ctl; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    printf 'backup-ledger: %s is not on PATH. The dump is proven by restoring it into a\n' "${tool}" >&2
    printf '  private Postgres this run starts, so the server tools are needed as well.\n' >&2
    exit "${EXIT_USAGE}"
  fi
done

# ---------------------------------------------------------------------------
# What is at risk while this keeps failing (RM-163, #267).
#
# "FAILED" names the fault and not the cost. The cost is two numbers, and both
# were worked out by hand after the fact on the day #267 records: how long ago
# the last dump that ACTUALLY VERIFIED was taken, and how many events have been
# appended above it. Neither needs anything this script does not already hold.
# ---------------------------------------------------------------------------

# Set once a dump is attempted. The exposure must never count the dump this run
# just produced -- on a mismatch that file exists, has a report beside it, and
# is precisely the one thing that has been shown not to be a backup.
dumpfile=""
exposure_file="${out_dir}/.exposure"

# CLEARED AT THE START OF EVERY RUN. A number left over from yesterday's failure
# reported as today's is worse than no number: it reads as a measurement.
#
# `|| true` because a backup directory that has gone READ-ONLY is one of the
# failures this script exists to report, and `set -e` would turn it into a
# silent exit 1 here -- before the run that would have said so.
rm -f "${exposure_file}" 2>/dev/null || true

ledger_reachable() {
  psql -X -q -A -t -h "${pg_host}" -p "${pg_port}" -U "${role}" -d "${database}" \
    -c 'SELECT 1' >/dev/null 2>&1
}

# ledger_last_position prints the highest chain position in the live ledger,
# or nothing when it cannot be read.
ledger_last_position() {
  n=""
  n="$(pg_ro psql -d "${database}" -X -q -A -t \
        -c 'SELECT coalesce(max(chain_position), 0) FROM innsegl.events' 2>/dev/null | tr -d ' \r\n')" || n=""
  case "${n}" in ''|*[!0-9]*) n="" ;; esac
  printf '%s' "${n}"
}

ledger_event_count() {
  n=""
  n="$(pg_ro psql -d "${database}" -X -q -A -t \
        -c 'SELECT count(*) FROM innsegl.events' 2>/dev/null | tr -d ' \r\n')" || n=""
  case "${n}" in ''|*[!0-9]*) n="" ;; esac
  printf '%s' "${n}"
}

# A DUMP IS "USABLE" IF IT HAS A VERIFICATION REPORT BESIDE IT, because that
# report is only written after the dump has been restored into a throwaway
# database and put to the gate. A `.dump` on its own may be the truncated
# remains of a run that died at step 1, which is exactly the file that must not
# be counted as protection. Nothing is deleted to establish this: the test is
# what is there, not what is removed.
#
# The glob is already in lexical order and the names are fixed-width UTC
# stamps, so the last one that qualifies is the newest.
last_usable_dump() {
  best=""
  for f in "${out_dir}"/innsegl-*.dump; do
    [ -f "${f}" ] || continue
    if [ "${f}" != "${dumpfile}" ] && [ -f "${f}.verify.txt" ]; then
      best="${f}"
    fi
  done
  printf '%s' "${best}"
}

stamp_to_iso() {
  printf '%s' "$1" | sed 's/^\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3T\4:\5:\6Z/'
}

# Both spellings, because this runs in two places: the deployment's image, whose
# date is BusyBox and takes -d, and a maintainer's machine, whose date is BSD
# and takes -j -f. Neither is asked to parse the compact form directly.
stamp_to_epoch() {
  d="$(printf '%s' "$1" | sed 's/^\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3 \4:\5:\6/')"
  [ "${d}" != "$1" ] || { printf ''; return 0; }
  date -u -d "${d}" +%s 2>/dev/null && return 0
  date -u -j -f '%Y-%m-%d %H:%M:%S' "${d}" +%s 2>/dev/null && return 0
  printf ''
}

human_age() {
  secs="$1"
  d=$((secs / 86400)); h=$(((secs % 86400) / 3600)); m=$(((secs % 3600) / 60))
  if   [ "${d}" -gt 0 ]; then printf '%dd %dh' "${d}" "${h}"
  elif [ "${h}" -gt 0 ]; then printf '%dh %dm' "${h}" "${m}"
  elif [ "${m}" -gt 0 ]; then printf '%dm' "${m}"
  else printf '%ds' "${secs}"; fi
}

# report_exposure reachable|unreachable
#
# The caller says whether the ledger is answering, because that decides whether
# the second number can be taken at all. An unreachable ledger gets the words
# "not counted" and never a guess: a backup report that invents a number is the
# same failure as a backup nobody checked.
report_exposure() {
  reach="$1"
  now_s="$(date -u +%s)"
  best="$(last_usable_dump)"
  dumped=""

  if [ -n "${best}" ]; then
    stamp="${best##*/innsegl-}"; stamp="${stamp%.dump}"
    iso="$(stamp_to_iso "${stamp}")"
    then_s="$(stamp_to_epoch "${stamp}")"
    if [ -n "${then_s}" ] && [ "${now_s}" -ge "${then_s}" ]; then
      when_line="$(printf '%-18s %s (%s ago)' 'last usable dump' "${iso}" "$(human_age $((now_s - then_s)))")"
    else
      when_line="$(printf '%-18s %s' 'last usable dump' "${iso}")"
    fi
    dumped="$(awk '$1 == "events" { print $2; exit }' "${best}.verify.txt" 2>/dev/null || true)"
    case "${dumped}" in ''|*[!0-9]*) dumped="" ;; esac
  else
    when_line="$(printf '%-18s %s' 'last usable dump' 'none -- nothing here has verified yet')"
  fi

  if [ "${reach}" != "reachable" ]; then
    events_line="$(printf '%-18s %s' 'events above it' 'not counted -- the ledger is unreachable')"
  else
    total="$(ledger_event_count)"
    if [ -z "${total}" ]; then
      events_line="$(printf '%-18s %s' 'events above it' 'not counted -- the ledger did not answer the count')"
    elif [ -n "${dumped}" ]; then
      above=$((total - dumped))
      [ "${above}" -ge 0 ] || above=0
      events_line="$(printf '%-18s %s' 'events above it' "${above}")"
    else
      events_line="$(printf '%-18s every one of the %s in the ledger' 'events above it' "${total}")"
    fi
  fi

  # Written whole and moved into place, for the reason backup-loop.sh's marker
  # is: whoever reads it may read it at any moment. Errors are swallowed: a
  # backup directory that cannot be written to is already being reported by the
  # lines below, and a redirection error on top of them says nothing new.
  { printf '%s\n%s\n' "${when_line}" "${events_line}" >"${exposure_file}.$$" &&
      mv -- "${exposure_file}.$$" "${exposure_file}"; } 2>/dev/null || true

  warn ""
  warn "backup-ledger: AT RISK -- what is unprotected while this keeps failing"
  warn "    ${when_line}"
  warn "    ${events_line}"
}

# WHICH FAILURE THIS WAS, decided by asking the ledger again rather than by
# reading the client's error text. A dump step fails both when the dump is bad
# and when the ledger went away halfway through, and those want opposite
# responses from the caller. If the ledger is gone, nothing here has grounds to
# call the dump unusable, and saying so would be an integrity claim made on no
# evidence.
end_dump_failure() {
  if ledger_reachable; then
    report_exposure reachable
    exit "${EXIT_DUMP_FAILED}"
  fi
  warn "backup-ledger: TRANSIENT -- the ledger stopped answering during the run, so nothing here"
  warn "  can say whether the dump is usable. Reported as unreachable, not as a bad dump."
  report_exposure unreachable
  exit "${EXIT_UNREACHABLE}"
}

if ! ledger_reachable; then
  warn "backup-ledger: cannot reach the ledger as ${role} at ${pg_host}:${pg_port}/${database} -- is the stack up?"
  warn "backup-ledger: TRANSIENT -- no dump was attempted, so nothing has been learned about the"
  warn "  ledger or about any dump. Worth trying again shortly rather than waiting out a whole"
  warn "  interval; a database that was down for two minutes is the ordinary case."
  report_exposure unreachable
  exit "${EXIT_UNREACHABLE}"
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/innsegl-backup.XXXXXX")"
cleanup() {
  status=$?
  local_pg_stop
  rm -rf "${work}"
  exit "${status}"
}
trap cleanup EXIT

# ONE SECOND, ONE DUMP (RM-265, #424). The name is the UTC second the run
# started, and two runs in one second used to write one path, the second
# erasing the first even when it had verified. The name is now claimed with a
# no-clobber create before anything is written to it, and a second already
# taken (by a dump or its report) waits for the next one. The fixed-width form
# is kept: last_usable_dump reads the newest by lexical order.
while :; do
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  dumpfile="${out_dir}/innsegl-${timestamp}.dump"
  if [ ! -e "${dumpfile}.verify.txt" ] && ( set -C; : > "${dumpfile}" ) 2>/dev/null; then
    break
  fi
  sleep 1
done
report_file="${dumpfile}.verify.txt"

# ---------------------------------------------------------------------------
# 1. pg_dump, over the network as the backup role -- reachable only on the
#    ledger network, which is the same reason deploy/compose/innsegl.yml
#    publishes no host port for postgres: a published port is a segmentation
#    hole, not a convenience. Reaching it from inside the deployment needs no
#    such hole, and needs no runtime socket either.
#
#    --schema=innsegl: THE LEDGER, NOT THE DATABASE (BAK-015). The same database
#    holds innsegl_auth (ADR-0062, migration 0008): passkeys and sign-in
#    sessions. The backup role is never granted it, and a whole-database dump
#    then fails on its first LOCK TABLE; granting it would put sign-in state into
#    every dump file. After a restore, the operator enrols again.
# ---------------------------------------------------------------------------
# HOW FAR THE LEDGER WENT BEFORE THE DUMP (#777). The dump is checked tens of
# minutes after it is taken, against the segments that exist by then, and
# appends go on meanwhile. MEASURED on a running core: a segment sealed
# during the check covered positions above the dump's end, and the backup
# ended as an integrity mismatch. The gate is told this position: the dump
# must reach it, and a segment that ends above the dump is then newer than
# the dump, compared over what the dump holds. A position that cannot be
# read is not passed, and the gate judges as it did before.
reaches="$(ledger_last_position)"

say "==> pg_dump ${database} (schema innsegl) from ${pg_host}:${pg_port} as ${role}"
if ! pg_ro pg_dump -d "${database}" -Fc --schema=innsegl -f "${dumpfile}" 2>"${work}/dump.err"; then
  warn "FAIL: pg_dump did not complete:"
  sed 's/^/    /' "${work}/dump.err" >&2 || true
  end_dump_failure
fi
if [ ! -s "${dumpfile}" ]; then
  warn "FAIL: ${dumpfile} is empty"
  end_dump_failure
fi
say "    wrote ${dumpfile} ($(wc -c <"${dumpfile}" | tr -d ' ') bytes)"

# ---------------------------------------------------------------------------
# 2. Restore into a private Postgres this run starts, never the ledger's
#    server (runbooks/index-rebuild.md §2.2 -- restoring over a live database
#    is the one action here whose failure mode is silent). This is the check
#    that the dump is a dump and not just a file pg_dump happened to exit 0 on.
# ---------------------------------------------------------------------------
local_pg_dir="${work}/pg"
mkdir -p "${local_pg_dir}"
chmod 0700 "${local_pg_dir}"
say "==> restoring into a private Postgres in ${local_pg_dir}"
if ! initdb -D "${local_pg_dir}/data" -U innsegl_restore --auth=trust --no-sync \
    --no-instructions -E UTF8 --locale=C >"${work}/initdb.log" 2>&1; then
  warn "FAIL: could not create the private Postgres the restore runs in:"
  sed 's/^/    /' "${work}/initdb.log" >&2 || true
  end_dump_failure
fi
if ! pg_ctl -D "${local_pg_dir}/data" -l "${work}/restore-server.log" -w -t 60 \
    -o "-c listen_addresses= -k ${local_pg_dir} -p 5432 -c fsync=off -c shared_buffers=16MB -c max_connections=5" \
    start >/dev/null 2>"${work}/pg_ctl.err"; then
  warn "FAIL: the private Postgres the restore runs in did not start:"
  sed 's/^/    /' "${work}/pg_ctl.err" "${work}/restore-server.log" >&2 || true
  end_dump_failure
fi
local_pg_started=1
if ! pg_local createdb verify 2>"${work}/createdb.err"; then
  warn "FAIL: could not create the restore database:"
  sed 's/^/    /' "${work}/createdb.err" >&2 || true
  end_dump_failure
fi
# --no-owner --no-acl: the dump names the ledger's roles, and none of them
# exist in this private server. Its one user owns everything restored, which
# is all the restore has to prove.
if ! pg_local pg_restore -d verify --no-owner --no-acl --exit-on-error \
    "${dumpfile}" 2>"${work}/restore.err"; then
  warn "FAIL: the dump does not restore -- it is not a usable backup:"
  sed 's/^/    /' "${work}/restore.err" >&2 || true
  end_dump_failure
fi
say "    restore held"

# ---------------------------------------------------------------------------
# 3. Extract the restored chain, in chain_position order -- exactly the query
#    runbooks/index-rebuild.md §6.2 documents for a rebuilt index.
# ---------------------------------------------------------------------------
if ! pg_local psql -d verify -X -q -A -t -c \
    'SELECT event_hash FROM innsegl.events ORDER BY chain_position' \
    >"${work}/index.hashes" 2>"${work}/select.err"; then
  warn "FAIL: could not read innsegl.events back from the restore:"
  sed 's/^/    /' "${work}/select.err" >&2 || true
  end_dump_failure
fi
event_count="$(grep -c . "${work}/index.hashes" || true)"
say "    restored ${event_count} event(s)"

local_pg_stop

# ---------------------------------------------------------------------------
# 4. The sealed segments. Fetched read-only from object storage unless a
#    directory was already staged with --segments.
# ---------------------------------------------------------------------------
fetched_segments=""
if [ -n "${segments_dir}" ]; then
  say "==> using staged segments at ${segments_dir}"
else
  segments_dir="${work}/segments"
  mkdir -p "${segments_dir}"
  fetched_segments=1
  say "==> fetching sealed segments from ${object_store_bucket}/${object_store_prefix} at ${object_store_endpoint}"
  # A NETWORK CLIENT, not a launched container. This used to be a `docker run`
  # on a named network, which meant the backup held the container-runtime
  # socket — root on the host — for the sake of copying some files it is only
  # allowed to read. The image this runs in carries the S3 client instead and
  # is on the object network itself, so the same fetch is one command with no
  # privilege attached to it.
  #
  # Credentials travel as environment, not as shell string interpolation, so a
  # value containing a quote cannot break the command.
  #
  # THE CREDENTIAL THIS RUNS AS IS A READER. It needs GetObject and ListBucket
  # under the segment prefix and nothing else; the scoped identity the sealer
  # holds is enough. Neither it nor anything else can delete what it is copying
  # -- COMPLIANCE retention refuses that to everyone -- so the fetch cannot
  # damage what it is verifying against.
  AWS_ENDPOINT_URL="http://${object_store_endpoint}" \
  AWS_ACCESS_KEY_ID="${object_store_access_key}" \
  AWS_SECRET_ACCESS_KEY="${object_store_secret_key}" \
  AWS_DEFAULT_REGION="${object_store_region}" \
  AWS_REQUEST_CHECKSUM_CALCULATION=when_required \
  AWS_RESPONSE_CHECKSUM_VALIDATION=when_required \
    aws s3 cp --recursive \
      "s3://${object_store_bucket}/${object_store_prefix}" "${segments_dir}/" \
      >"${work}/s3-fetch.log" 2>&1 || true
  n_fetched="$(find "${segments_dir}" -type f 2>/dev/null | grep -c . || true)"
  if [ "${n_fetched}" -eq 0 ]; then
    warn "    could not fetch any sealed segments (see ${work}/s3-fetch.log if this is unexpected)"
  else
    say "    fetched ${n_fetched} segment object(s)"
  fi
fi

# ---------------------------------------------------------------------------
# Adjudicate. This is the step the issue exists for: the dump is not called
# good until the gate says so.
# ---------------------------------------------------------------------------
say "==> checking the restored chain against the sealed segments"
gate_status=0
if [ -n "${reaches}" ]; then
  "${GATE}" --segments "${segments_dir}" --index-hashes "${work}/index.hashes" \
    --index-reaches "${reaches}" >"${report_file}" 2>&1 || gate_status=$?
else
  "${GATE}" --segments "${segments_dir}" --index-hashes "${work}/index.hashes" \
    >"${report_file}" 2>&1 || gate_status=$?
fi

{
  printf 'innsegl backup verification report\n'
  printf 'generated  %s\n' "${timestamp}"
  printf 'dump       %s\n' "${dumpfile}"
  printf 'database   %s (%s:%s as %s)\n' "${database}" "${pg_host}" "${pg_port}" "${role}"
  printf 'events     %s\n' "${event_count}"
  # What the gate said of this dump, so that a later run can tell which
  # backups verified without reading the gate's prose (see prune_backups).
  case "${gate_status}" in
    0) printf 'verdict    verified\n' ;;
    3) printf 'verdict    mismatch\n' ;;
    *) printf 'verdict    unverified\n' ;;
  esac
  printf 'segments   %s%s\n' "${segments_dir}" "$( [ -n "${fetched_segments}" ] && printf ' (fetched)' || printf ' (staged)')"
  printf '\n'
  cat "${report_file}"
} >"${work}/report.final"
mv -- "${work}/report.final" "${report_file}"

say ""
cat "${report_file}"
say ""

# ---------------------------------------------------------------------------
# RM-190 (#310): what the readiness report reads, and the copy outside the
# container runtime.
#
# .last-verified names the newest dump that VERIFIED, with the time it did.
# The loop's .last-run marker cannot answer that: it is refreshed by an
# `unverified` run too, and says nothing about which file is the good one.
#
# THE COPY. The dump lives in a container volume, and a reset of the runtime
# removes every volume at once -- the only copy with it. So a verified dump is
# also copied to --copy-to, which the deployment bind-mounts from a host folder
# (~/innsegl-backups by default). Only a VERIFIED dump is copied: the host
# folder is where an operator goes after the volume is gone, and an unverified
# or mismatching file there would be taken for a backup.
#
# Written to a temporary name and moved into place, so a copy interrupted
# halfway never leaves a truncated file under a real name. Compared after
# writing, because "cp exited 0" is the same kind of claim as "pg_dump exited 0".
#
# A FAILED COPY IS REPORTED, NEVER SILENT, AND DOES NOT UN-VERIFY THE BACKUP.
# The dump in the volume restores and matches; saying otherwise would be false.
# The failure is logged here and recorded in .host-copy, which the readiness
# report (scripts/backup-freshness.sh) turns into a fault.
# ---------------------------------------------------------------------------
host_copy_file="${out_dir}/.host-copy"

write_whole() {  # write_whole FILE LINE -- atomically, errors swallowed
  { printf '%s\n' "$2" >"$1.$$" && mv -- "$1.$$" "$1"; } 2>/dev/null
}

record_last_verified() {
  write_whole "$1/.last-verified" "$(date -u +%s) ${dumpfile##*/}" || \
    warn "backup-ledger: could not record the last verified backup in $1"
}

record_copy() {
  write_whole "${host_copy_file}" "$(date -u +%s) $*" || \
    warn "backup-ledger: could not record the host copy's verdict in ${host_copy_file}"
}

copy_failed() {
  warn "backup-ledger: HOST COPY FAILED -- $*"
  warn "  The backup itself verified and is kept in ${out_dir}, but it has NO copy outside the"
  warn "  container runtime: a reset of the runtime would lose it. scripts/backup-freshness.sh says so."
  record_copy "failed $*"
}

copy_one() {  # copy_one SRC DESTDIR
  dst="$2/${1##*/}"
  cp -- "$1" "${dst}.tmp.$$" 2>/dev/null && cmp -s -- "$1" "${dst}.tmp.$$" \
    && mv -- "${dst}.tmp.$$" "${dst}" 2>/dev/null && return 0
  rm -f -- "${dst}.tmp.$$" 2>/dev/null || true
  return 1
}

copy_to_host() {
  if [ -z "${copy_dir}" ]; then
    warn "backup-ledger: HOST COPY NOT CONFIGURED -- no --copy-to or INNSEGL_BACKUP_COPY_DIR, so this"
    warn "  backup exists only in ${out_dir}."
    record_copy "off no host folder is configured (INNSEGL_BACKUP_COPY_DIR)"
    return 0
  fi
  if [ ! -d "${copy_dir}" ]; then
    copy_failed "${copy_dir} is not a directory -- is the host folder mounted?"
    return 0
  fi
  if ! copy_one "${dumpfile}" "${copy_dir}"; then
    copy_failed "could not write ${dumpfile##*/} to ${copy_dir} -- is it writable by uid $(id -u)?"
    return 0
  fi
  if ! copy_one "${report_file}" "${copy_dir}"; then
    copy_failed "could not write ${report_file##*/} to ${copy_dir}"
    return 0
  fi
  if ! write_whole "${copy_dir}/.last-verified" "$(date -u +%s) ${dumpfile##*/}"; then
    copy_failed "could not record the copy in ${copy_dir}/.last-verified"
    return 0
  fi
  say "backup-ledger: copied to ${copy_dir}, outside the container runtime"
  record_copy "ok ${dumpfile##*/}"
}

# ---------------------------------------------------------------------------
# The copy outside the host. The volume and the host folder are one machine:
# a disk that dies, or a host that is lost, takes both. A verified dump is
# also put in an S3-compatible bucket somewhere else.
#
# IT IS ENCRYPTED HERE, BEFORE IT LEAVES, to a public key. A dump holds
# everything the ledger holds. The bucket's keeper sees ciphertext; so does
# anyone who takes this host's bucket credentials; and this host cannot read
# its own uploads back, because the private key is not on it. There is no
# setting that uploads a dump as it is: a bucket named with no recipient is a
# failed copy, not a plain one.
#
# The secret is read by the client from a credentials file and is on no
# command line. Nothing is removed from the bucket from here: how long a copy
# stays is the bucket's own rule, so credentials taken from this host cannot
# shorten it.
#
# Like the host copy, a failure is logged and recorded and does not un-verify
# the backup, which is on this host and good.
#
# THIS SCRIPT REACHES NO BUCKET (ADR-0095). The service that runs it reads
# the ledger and is on internal networks only, so it has no route out, and it
# is not given one. It leaves the encrypted files in an outbox; a second
# service, scripts/backup-upload.sh, reads the outbox and puts them in the
# bucket, through a gate that allows the bucket's host only. Each side writes
# its own folder and only reads the other's: this run writes the outbox and
# reads the uploader's list of what it has put, to remove those files. The
# verdict here is .remote-copy in the outbox: `off`, `failed` or `queued`.
# The uploader's is its own file, and the readiness report takes the newer
# of the two. `queued` is written BEFORE the files appear, so an upload can
# never be older than the queueing it answers.
# ---------------------------------------------------------------------------
remote_copy_file="${remote_outbox}/.remote-copy"

record_remote() {
  [ -n "${remote_outbox}" ] && [ -d "${remote_outbox}" ] || return 0
  write_whole "${remote_copy_file}" "$(date -u +%s) $*" || \
    warn "backup-ledger: could not record the remote copy's verdict in ${remote_copy_file}"
}

remote_failed() {
  warn "backup-ledger: REMOTE COPY FAILED -- $*"
  warn "  The backup itself verified and is kept in ${out_dir}, but it has NO copy outside this host."
  record_remote "failed $*"
}

remote_encrypt() {  # remote_encrypt FILE -- into the outbox, whole or not at all
  local src="$1" name="${1##*/}.age"
  if age -r "${remote_recipient}" -o "${remote_outbox}/.${name}.part" "${src}" >"${work}/remote.log" 2>&1; then
    return 0
  fi
  rm -f -- "${remote_outbox}/.${name}.part"
  return 1
}

# The uploader only reads the outbox, so what it has put is removed here,
# from the list it keeps. Then the bound: an uploader that is down must not
# fill the disk.
prune_outbox() {
  local f n=0 i=0 name
  if [ -n "${remote_state}" ] && [ -r "${remote_state}/uploaded" ]; then
    while IFS= read -r name; do
      case "${name}" in
        innsegl-*.dump.age) rm -f -- "${remote_outbox}/${name}" "${remote_outbox}/${name%.age}.verify.txt.age" ;;
      esac
    done <"${remote_state}/uploaded"
  fi
  [ "${keep}" -gt 0 ] || return 0
  for f in "${remote_outbox}"/innsegl-*.dump.age; do [ -f "${f}" ] && n=$((n + 1)); done
  for f in "${remote_outbox}"/innsegl-*.dump.age; do
    [ -f "${f}" ] || continue
    i=$((i + 1))
    [ "${i}" -le $((n - keep)) ] || break
    rm -f -- "${f}" "${f%.age}.verify.txt.age"
  done
}

copy_to_remote() {
  local dump_name="${dumpfile##*/}" report_name="${report_file##*/}"
  # A bucket is configured when one of the three settings that describe it is.
  if [ -z "${remote_endpoint}${remote_bucket}${remote_recipient}" ]; then
    record_remote "off no bucket is configured (INNSEGL_BACKUP_REMOTE_ENDPOINT)"
    return 0
  fi
  if [ -z "${remote_recipient}" ]; then
    remote_failed "no recipient key is set (INNSEGL_BACKUP_REMOTE_RECIPIENT), and a dump is never uploaded unencrypted"
    return 0
  fi
  if [ -z "${remote_endpoint}" ] || [ -z "${remote_bucket}" ]; then
    remote_failed "the endpoint or the bucket is not set (INNSEGL_BACKUP_REMOTE_ENDPOINT, INNSEGL_BACKUP_REMOTE_BUCKET)"
    return 0
  fi
  if [ -z "${remote_outbox}" ] || [ ! -d "${remote_outbox}" ] || [ ! -w "${remote_outbox}" ]; then
    remote_failed "the outbox ${remote_outbox:-(none named)} is not a folder this run can write"
    return 0
  fi
  if [ ! -r "${remote_credentials}" ]; then
    remote_failed "the credentials file ${remote_credentials:-(none named)} cannot be read"
    return 0
  fi
  if ! command -v age >/dev/null 2>&1; then
    remote_failed "this image has no age to encrypt with"
    return 0
  fi
  if ! ( umask 077 && cp -- "${remote_credentials}" "${remote_outbox}/.credentials.part" ) 2>"${work}/remote.log" ||
     ! mv -f -- "${remote_outbox}/.credentials.part" "${remote_outbox}/.credentials" 2>>"${work}/remote.log"; then
    remote_failed "could not hand the credentials to the uploader: $(tail -n 1 "${work}/remote.log" 2>/dev/null || true)"
    return 0
  fi
  if ! remote_encrypt "${report_file}" || ! remote_encrypt "${dumpfile}"; then
    rm -f -- "${remote_outbox}/.${report_name}.age.part" "${remote_outbox}/.${dump_name}.age.part"
    remote_failed "could not encrypt ${dump_name}: $(tail -n 1 "${work}/remote.log" 2>/dev/null || true)"
    return 0
  fi
  record_remote "queued ${dump_name}"
  # The report first: the uploader takes a dump only with its report.
  if ! mv -f -- "${remote_outbox}/.${report_name}.age.part" "${remote_outbox}/${report_name}.age" ||
     ! mv -f -- "${remote_outbox}/.${dump_name}.age.part" "${remote_outbox}/${dump_name}.age"; then
    remote_failed "could not queue ${dump_name} in ${remote_outbox}"
    return 0
  fi
  prune_outbox
  say "backup-ledger: an encrypted copy is queued in ${remote_outbox} for the bucket ${remote_bucket}"
}

# ---------------------------------------------------------------------------
# What is kept. Nothing was ever removed, and a deployment's disk filled with
# one dump a day. Only a run that VERIFIES removes anything, so there is
# always a newer verified backup than any removed one:
#
#   - the newest $keep backups whose report says `verdict verified` stay;
#   - an older verified one goes, with its report;
#   - an unverified one older than every backup kept goes: a kept one
#     supersedes it;
#   - a backup that MISMATCHED never goes. It is the evidence of an integrity
#     incident (I4), and a person decides what happens to it;
#   - a backup whose report records no verdict never goes. It was taken before
#     the verdict was recorded, and what it was cannot be told from here.
#
# The names are fixed-width UTC stamps, so the glob's order is their age.
# ---------------------------------------------------------------------------
verdict_of() {
  awk '$1 == "verdict" { print $2; exit }' "$1.verify.txt" 2>/dev/null || true
}

prune_dir() {  # prune_dir DIR -- prints how many backups it removed
  local dir="$1" f verified="" n=0 oldest_kept="" removed=0 i=0
  for f in "${dir}"/innsegl-*.dump; do
    [ -f "${f}" ] || continue
    if [ "$(verdict_of "${f}")" = verified ]; then
      verified="${verified}${f}
"
      n=$((n + 1))
    fi
  done
  [ "${n}" -gt "${keep}" ] || { printf '0'; return 0; }
  while IFS= read -r f; do
    [ -n "${f}" ] || continue
    i=$((i + 1))
    if [ "${i}" -le $((n - keep)) ]; then
      rm -f -- "${f}" "${f}.verify.txt" && removed=$((removed + 1))
    elif [ -z "${oldest_kept}" ]; then
      oldest_kept="${f}"
    fi
  done <<EOF_VERIFIED
${verified}
EOF_VERIFIED
  for f in "${dir}"/innsegl-*.dump; do
    [ -f "${f}" ] || continue
    [ "$(verdict_of "${f}")" = unverified ] || continue
    if [ "${f}" \< "${oldest_kept}" ]; then
      rm -f -- "${f}" "${f}.verify.txt" && removed=$((removed + 1))
    fi
  done
  printf '%s' "${removed}"
}

prune_backups() {
  local removed
  [ "${keep}" -gt 0 ] || return 0
  removed="$(prune_dir "${out_dir}")"
  if [ -n "${copy_dir}" ] && [ -d "${copy_dir}" ]; then
    removed=$((removed + $(prune_dir "${copy_dir}")))
  fi
  if [ "${removed}" -gt 0 ]; then
    say "backup-ledger: removed ${removed} backup(s) older than the newest ${keep} verified"
  fi
  return 0
}

case "${gate_status}" in
  0)
    say "backup-ledger: OK -- ${dumpfile} restores and matches every sealed segment it covers"
    record_last_verified "${out_dir}"
    copy_to_host
    copy_to_remote
    prune_backups
    exit "${EXIT_OK}"
    ;;
  3)
    warn "backup-ledger: MISMATCH -- ${dumpfile} restores but disagrees with a sealed segment."
    warn "This is an integrity incident, not a verified backup. Do not rely on it (I4)."
    warn "See ${report_file}."
    # The ledger answered every question this run asked, so the count below is
    # a real count. The dump just written is excluded from it on purpose: it is
    # the one file here that has been shown not to be a backup.
    report_exposure reachable
    exit "${EXIT_MISMATCH}"
    ;;
  4)
    warn "backup-ledger: UNVERIFIED -- ${dumpfile} was taken and kept, but no sealed segments"
    warn "were available to check it against. This backup has NOT been adjudicated."
    warn "See ${report_file}."
    exit "${EXIT_UNVERIFIED}"
    ;;
  *)
    warn "backup-ledger: the verification gate exited ${gate_status}, which this script does"
    warn "not recognise. Treating the backup as unverified. See ${report_file}."
    exit "${EXIT_UNVERIFIED}"
    ;;
esac
