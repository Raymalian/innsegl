#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Self-test for the ledger backup gate (scripts/backup-ledger.sh).
#
# Test IDs (new; not in doc 07 -- that is the maintainer's document to amend):
#   BAK-001  a backup of a chain that matches the sealed segments is accepted
#   BAK-002  a backup that disagrees with a sealed segment is refused, loudly,
#            naming the position -- this is the acceptance criterion issue
#            #160 (RM-099) asks for: "prove the check goes red against a dump
#            that does not match the segments, and green against one that
#            does"
#   BAK-003  a backup taken with no sealed segments to check it against is
#            kept, but is reported unverified rather than passed quietly
#   BAK-004  a backup that cannot even be taken (no such container) fails
#            closed rather than reporting success on nothing
#   BAK-005  an unreachable ledger is reported as its own class -- nothing was
#            dumped, so nothing has been learned about the dump, and the caller
#            is told that rather than being told the backup is bad (RM-163)
#   BAK-006  a failing run states the exposure: the last dump that actually
#            verified, and how many events have been appended above it.
#            "FAILED" alone does not say what is at risk
#   BAK-007  when the ledger cannot be reached the exposure says the count was
#            not taken, rather than inventing one, and still names the last
#            usable dump -- which is on disk and needs no database
#   BAK-008  the measurement is cleared by a run that succeeds, so a stale
#            number is never reported as a current one
#   OPS-213  a role with no CREATEDB still takes a verified backup, and the
#            ledger's server ends the run with the databases it began with
#            (RM-356, #604)
#
# WHY A REAL POSTGRES CONTAINER
# ------------------------------
# The thing under test is the glue between a real pg_dump/pg_restore round
# trip and runbooks/verify-rebuilt-index.sh -- not the gate itself, which
# already has its own self-test. A fabricated hashes file would exercise the
# gate a second time and the glue not at all. So this script boots one
# throwaway `postgres:16` container (the same pin
# deploy/compose/innsegl.yml uses for the reference stack, read from that
# file so the two cannot silently drift apart), applies the two shipped
# migrations, and loads the fourteen committed golden fixtures
# (internal/event/testdata/fixtures/v1) as real rows through the real
# append-only and chain-link triggers.
#
# The container publishes no port and joins no custom network -- only
# `docker exec` is used, the same discipline deploy/compose/innsegl.yml uses
# for postgres and doc 05 §1's segmentation note explains. It does not touch
# object storage: every case below passes scripts/backup-ledger.sh a
# `--segments` directory already staged on disk, so this test needs nothing
# from the object store and creates no docker network of its own (RM-100's ~29-network
# ceiling stays untouched).
#
# THE MISMATCH FIXTURE (BAK-002)
# -------------------------------
# Rather than editing the sealed segment (which would just re-run
# verify-rebuilt-index-selftest.sh's own "flipped leaf" case), this script
# loads position 14's event_hash with one hex digit changed before inserting
# it. The append-only and chain-link triggers do not object: nothing
# downstream reads position 14's event_hash, so the row inserts cleanly and
# the "corruption" is exactly the shape a real bug would have -- a stored
# hash that does not match what was sealed. The segment used against it is
# the untouched golden object at
# sha256:86c80ddc52dda7c1b4db79204e677005893e9a5f1cd0f5ff8042de45fd518dc2.
#
# Usage: scripts/backup-ledger-selftest.sh

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BACKUP_SH="${SCRIPT_DIR}/backup-ledger.sh"
FIX="${REPO_ROOT}/internal/event/testdata/fixtures/v1"

readonly GOLDEN_ROOT="sha256:1a3a08ee2021f778d13e8356740245621b1ea3ecc761a4e42714c42ce86dd14b"
readonly GOLDEN_ID="sha256:86c80ddc52dda7c1b4db79204e677005893e9a5f1cd0f5ff8042de45fd518dc2"

if [ ! -x "${BACKUP_SH}" ]; then
  printf 'FAIL: %s is missing or not executable\n' "${BACKUP_SH}" >&2
  exit 1
fi
if [ ! -d "${FIX}" ]; then
  printf 'FAIL: golden fixtures not found at %s\n' "${FIX}" >&2
  exit 1
fi
for tool in docker jq xxd; do
  command -v "${tool}" >/dev/null 2>&1 || { printf 'FAIL: %s is required\n' "${tool}" >&2; exit 1; }
done

PG_IMAGE="$(sed -n '/^x-postgres-image:/{
n
s/^ *//p
}' "${REPO_ROOT}/deploy/compose/innsegl.yml")"
# The object store the deployment pins, for BAK-012: a real S3 endpoint.
S3_IMAGE="$(sed -n '/^x-object-store-image:/{
n
s/^ *//p
}' "${REPO_ROOT}/deploy/compose/innsegl.yml")"
if [ -z "${PG_IMAGE}" ]; then
  printf 'FAIL: could not read the postgres image pin from deploy/compose/innsegl.yml\n' >&2
  exit 1
fi

PG="innsegl-backup-selftest-pg-$$"
workdir="$(mktemp -d "${TMPDIR:-/tmp}/innsegl-backup-selftest.XXXXXX")"
outdir="${workdir}/backups"
mkdir -p "${outdir}"

# A command that fails outside a condition ends this script at once
# (errexit). Without this it ended with no word of where: the last line was
# the last case that passed.
stopped_at=""
reported=0
trap 'stopped_at="${LINENO}"' ERR
cleanup() {
  status=$?
  if [ "${status}" -ne 0 ] && [ "${reported}" -eq 0 ]; then
    printf '  FAIL  the self-test stopped at line %s with status %s, before its summary\n' "${stopped_at:-unknown}" "${status}"
  fi
  docker rm -f "${PG}" "${S3:-innsegl-backup-selftest-none}" "${GATE:-innsegl-backup-selftest-none}" \
    "${GATE_S3:-innsegl-backup-selftest-none}" >/dev/null 2>&1 || true
  docker network rm "${GATE_IN:-innsegl-backup-selftest-none}" "${GATE_OUT:-innsegl-backup-selftest-none}" >/dev/null 2>&1 || true
  docker rmi -f "${BACKUP_IMAGE:-innsegl-backup-selftest-none}" >/dev/null 2>&1 || true
  rm -rf "${workdir}"
  exit "${status}"
}
trap cleanup EXIT

pass=0
fail=0

expect() {
  want="$1"; name="$2"; shift 3
  out="$("$@" 2>&1)" && got=0 || got=$?
  if [ "${got}" -eq "${want}" ]; then
    printf '  ok    %-46s exit %d\n' "${name}" "${got}"
    pass=$((pass + 1))
  else
    printf '  FAIL  %-46s exit %d, want %d\n' "${name}" "${got}" "${want}"
    printf '%s\n' "${out}" | sed 's/^/        | /'
    fail=$((fail + 1))
  fi
}

expect_says() {
  want="$1"; name="$2"; shift 3
  out="$("$@" 2>&1)" || true
  if printf '%s' "${out}" | grep -qF -- "${want}"; then
    printf '  ok    %-46s said %s\n' "${name}" "${want}"
    pass=$((pass + 1))
  else
    printf '  FAIL  %-46s did not say %s\n' "${name}" "${want}"
    printf '%s\n' "${out}" | sed 's/^/        | /'
    fail=$((fail + 1))
  fi
}

# ---------------------------------------------------------------------------
# Boot a throwaway Postgres and load the golden fixtures as real rows.
# ---------------------------------------------------------------------------
printf '==> booting a throwaway postgres (%s) for the self-test\n' "${PG_IMAGE}"
# NO PUBLISHED PORT, still. The script under test became a network client, but
# it runs in a container that shares this one's network namespace, so the ledger
# is reachable at loopback without opening anything to the machine — the same
# discipline deploy/compose/innsegl.yml keeps for postgres.
docker run -d --name "${PG}" \
  -e POSTGRES_USER=innsegl -e POSTGRES_PASSWORD=innsegl-selftest -e POSTGRES_DB=innsegl \
  "${PG_IMAGE}" >/dev/null

waited=0
until docker exec "${PG}" pg_isready -U innsegl -d innsegl >/dev/null 2>&1; do
  waited=$((waited + 1))
  [ "${waited}" -lt 60 ] || { printf 'FAIL: postgres never became ready\n' >&2; exit 1; }
  sleep 1
done

# THE SCRIPT RUNS IN THE IMAGE THAT WILL RUN IT, not on this machine.
#
# It stopped reaching into containers and became a network client, which means
# it now needs a Postgres client wherever it runs. In the deployment that is the
# backup image, which carries one; on a developer's machine it is whatever
# happens to be installed, and on THIS machine there was none — the first run of
# the rewritten selftest failed nine cases with "cannot reach the ledger", which
# is what a missing psql looks like from the outside.
#
# Running it in the image fixes that and is the more faithful test anyway: the
# thing under test is the command the compose service runs, in the filesystem it
# runs in. The harness needs only Docker.
#
# --network container:PG SHARES THE LEDGER'S NETWORK NAMESPACE rather than
# creating a network. The header's promise holds — no network is created, so
# RM-100's ceiling is untouched — and 127.0.0.1:5432 inside the backup container
# is the throwaway Postgres.
#
# Both directories are mounted AT THEIR OWN PATHS, so every path argument below
# means the same thing inside and out and the cases did not have to be rewritten
# around the move.
printf '==> building the backup image (target: backup)\n'
BACKUP_IMAGE="innsegl-backup-selftest:$$"
docker build -q --target backup -t "${BACKUP_IMAGE}" "${REPO_ROOT}" >/dev/null

# The role the script connects AS in this harness is the fixture database's
# owner. The deployment gives the backup its own scoped role; here there is one
# database that exists for ninety seconds, and provisioning a second role in it
# would test this harness rather than the script.
INNSEGL_BACKUP_PASSWORD=innsegl-selftest

# The same run with NO password, for the one case that asserts it is required.
# A wrapper rather than `env VAR= run_backup`, because env execs a program and
# run_backup is a shell function — which exits 127 and looks exactly like the
# script being missing.
run_backup_nopass() {
  INNSEGL_BACKUP_PASSWORD="" run_backup "$@"
}

# A NAME FOR THIS MACHINE'S UID INSIDE THE IMAGE. The script runs as the host's
# uid so the files it writes stay the host's, and the private Postgres it starts
# for the restore (RM-356) refuses a uid with no passwd entry. The deployment
# runs as the image's own user, which has one.
selftest_passwd="${workdir}/passwd"
printf 'root:x:0:0:root:/root:/bin/sh\nselftest:x:%s:%s:selftest:/tmp:/bin/sh\n' \
  "$(id -u)" "$(id -g)" >"${selftest_passwd}"

run_backup() {
  docker run --rm --network "container:${PG}" \
    --user "$(id -u):$(id -g)" \
    -v "${selftest_passwd}:/etc/passwd:ro" \
    -e INNSEGL_BACKUP_PASSWORD="${INNSEGL_BACKUP_PASSWORD}" \
    -v "${REPO_ROOT}:${REPO_ROOT}:ro" \
    -v "${workdir}:${workdir}" \
    --entrypoint "${REPO_ROOT}/scripts/backup-ledger.sh" \
    "${BACKUP_IMAGE}" "$@"
}

docker cp "${REPO_ROOT}/migrations/0001_ledger.sql" "${PG}:/tmp/0001.sql"
docker cp "${REPO_ROOT}/migrations/0002_idempotency.sql" "${PG}:/tmp/0002.sql"

# corrupt_position 0 means "load the fixtures exactly as committed". Applies
# the schema fresh every call -- see the note on DROP SCHEMA below.
# A SECOND ARGUMENT, "how many". The fixtures are one chain, positions 1..14,
# so any PREFIX of them is also a valid chain -- the chain-link trigger only
# ever looks at the row before. Loading ten and then fourteen is what lets
# BAK-006 prove the arithmetic in "events above it" against a number that is
# not zero; with a fixed fourteen every dump covers every event and the count
# would be right by accident.
load_fixtures() {
  corrupt_position="$1"
  upto="${2:-14}"
  sql="${workdir}/inserts.sql"
  : >"${sql}"
  n=0
  for f in "${FIX}"/0[1-9]-*.canonical.json "${FIX}"/1[0-4]-*.canonical.json; do
    [ -f "${f}" ] || continue
    pos="$(jq -r '.chain_position' "${f}")"
    [ "${pos}" -le "${upto}" ] || continue
    n=$((n + 1))
    h="${f%.canonical.json}.hash"
    event_hash="$(cat "${h}")"
    if [ "${pos}" = "${corrupt_position}" ]; then
      # One hex digit changed. Format-valid, chain-link-valid (nothing
      # downstream checks this position's own event_hash), and different from
      # every other stored hash -- a stored value that does not match what was
      # sealed, which is exactly what UNIQUE and the CHECK constraint allow
      # through and only §5.1's own-body-hash check and the sealed segment can
      # catch.
      event_hash="$(printf '%s' "${event_hash}" | sed 's/.$/9/')"
    fi
    event_id="$(jq -r '.event_id' "${f}")"
    event_type="$(jq -r '.event_type' "${f}")"
    source_val="$(jq -r '.source' "${f}")"
    run_id="$(jq -r '.run_id // empty' "${f}")"
    idem="$(jq -r '.idempotency_key // empty' "${f}")"
    ts="$(jq -r '.ts' "${f}")"
    prev="$(jq -r '.prev_event_hash' "${f}")"
    hex="$(xxd -p "${f}" | tr -d '\n')"
    run_id_sql="NULL"; [ -n "${run_id}" ] && run_id_sql="'${run_id}'"
    idem_sql="NULL"; [ -n "${idem}" ] && idem_sql="'${idem}'"
    printf "INSERT INTO innsegl.events (chain_position, event_id, event_hash, prev_event_hash, event_type, source, run_id, idempotency_key, ts, canonical) VALUES (%s, '%s', '%s', '%s', '%s', '%s', %s, %s, '%s', decode('%s','hex'));\n" \
      "${pos}" "${event_id}" "${event_hash}" "${prev}" "${event_type}" "${source_val}" \
      "${run_id_sql}" "${idem_sql}" "${ts}" "${hex}" >>"${sql}"
  done
  if [ "${n}" -ne "${upto}" ]; then
    printf 'FAIL: loaded %d fixtures, want %d\n' "${n}" "${upto}" >&2
    exit 1
  fi
  # innsegl.events and innsegl.chain are append-only (LED-003, I4), so this
  # test recreates the schema between loads rather than truncating it -- a
  # DROP is DDL and the append-only trigger is DML-level, the same asymmetry
  # runbooks/index-rebuild.md §2.2 measures. That is fine here: this database
  # is the self-test's own scratch fixture, never the thing under test.
  docker exec "${PG}" psql -v ON_ERROR_STOP=1 -U innsegl -d innsegl -c \
    'DROP SCHEMA innsegl CASCADE;' >/dev/null 2>&1 || true
  docker exec "${PG}" psql -v ON_ERROR_STOP=1 -U innsegl -d innsegl -f /tmp/0001.sql >/dev/null
  docker exec "${PG}" psql -v ON_ERROR_STOP=1 -U innsegl -d innsegl -f /tmp/0002.sql >/dev/null
  docker cp "${sql}" "${PG}:/tmp/inserts.sql"
  docker exec "${PG}" psql -v ON_ERROR_STOP=1 -U innsegl -d innsegl -f /tmp/inserts.sql >/dev/null
}

# The one sealed segment these fixtures were sealed into
# (runbooks/verify-rebuilt-index-selftest.sh derives the same object from the
# same fixtures and pins the same two constants).
good_segments="${workdir}/segments-good"
mkdir -p "${good_segments}"
leaves=""
for f in "${FIX}"/0[1-9]-*.hash "${FIX}"/1[0-4]-*.hash; do
  [ -f "${f}" ] || continue
  h="$(cat "${f}")"
  if [ -z "${leaves}" ]; then leaves="\"${h}\""; else leaves="${leaves},\"${h}\""; fi
done
printf '%s' '{"event_hashes":['"${leaves}"'],"first_position":1,"last_position":14,"segment_format_version":"1","segment_merkle_root":"'"${GOLDEN_ROOT}"'"}' \
  >"${good_segments}/${GOLDEN_ID}"

empty_segments="${workdir}/segments-empty"
mkdir -p "${empty_segments}"

printf '\n==> backup-ledger gate self-test\n'
printf '    script    %s\n' "${BACKUP_SH}"
printf '    postgres  %s (container %s)\n' "${PG_IMAGE}" "${PG}"

printf '\n-- BAK-001: a matching chain is accepted --\n'
load_fixtures 0
expect 0 "BAK-001 clean dump matches the sealed segment" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${good_segments}" --quiet
expect_says "OK -- " "BAK-001 says it is OK" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${good_segments}"

printf '\n-- BAK-002: a chain that disagrees with a sealed segment is refused (RED) --\n'
load_fixtures 14
expect 3 "BAK-002 corrupted dump vs the sealed segment" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${good_segments}" --quiet
expect_says "position 14" "BAK-002 names the disagreeing position" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${good_segments}"
expect_says "MISMATCH" "BAK-002 calls it a mismatch, not a pass" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${good_segments}"

printf '\n-- BAK-001 again: back to a clean chain, back to green --\n'
load_fixtures 0
expect 0 "BAK-001 recovers once the chain matches again" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${good_segments}" --quiet

printf '\n-- BAK-038: a segment sealed after the dump was taken is not a mismatch (#777) --\n'
# The ledger holds ten events when the dump is taken; the sealed segment
# covers fourteen, as it does when it is sealed while the dump is checked.
# MEASURED on a running core: this ended a backup as "MISMATCH ... an
# integrity incident", unhealthy, with nothing verified and nothing queued.
load_fixtures 0 10
expect 0 "BAK-038 a dump older than the newest segment verifies" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${good_segments}" --quiet
expect_says "sealed after this index was taken" "BAK-038 says the segment is newer than the dump" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${good_segments}"
expect_says "verdict    verified" "BAK-038 the report's verdict is verified" -- \
  sh -c 'cat "$(ls -t "$1"/*.verify.txt | head -n 1)"' _ "${outdir}"
load_fixtures 0

printf '\n-- BAK-003: no sealed segments -> kept, but unverified, not silently green --\n'
expect 4 "BAK-003 no segments available" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${empty_segments}" --quiet
expect_says "UNVERIFIED" "BAK-003 says it is unverified" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${outdir}" --segments "${empty_segments}"
n_dumps_before_check="$(find "${outdir}" -maxdepth 1 -name '*.dump' | wc -l | tr -d ' ')"
if [ "${n_dumps_before_check}" -lt 1 ]; then
  printf '  FAIL  BAK-003 kept the dump despite being unverified   found %s\n' "${n_dumps_before_check}"
  fail=$((fail + 1))
else
  printf '  ok    BAK-003 kept the dump despite being unverified   %s file(s)\n' "${n_dumps_before_check}"
  pass=$((pass + 1))
fi

# CLI-040: a dump holds the whole ledger, so it is readable by its owner alone.
loose_dumps="$(find "${outdir}" -maxdepth 1 -name 'innsegl-*.dump' ! -perm 600 | wc -l | tr -d ' ')"
if [ "${loose_dumps}" -ne 0 ] || [ "${n_dumps_before_check}" -lt 1 ]; then
  printf '  FAIL  CLI-040 every dump is mode 600   %s loose\n' "${loose_dumps}"
  fail=$((fail + 1))
else
  printf '  ok    CLI-040 every dump is mode 600\n'
  pass=$((pass + 1))
fi

printf '\n-- BAK-004: the backup cannot be taken at all -> fails closed --\n'
# An unreachable ledger, which is what "no such container" became when the
# script stopped reaching into containers. Port 1 is reserved and nothing
# listens on it, so this is a connection refused rather than a timeout.
expect 6 "BAK-004 an unreachable ledger" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 1 --role innsegl \
  --out "${outdir}" --segments "${good_segments}" --quiet
# And the password is required, because it is the one input that may not be an
# argument: an argument is visible in a process listing.
expect 2 "BAK-004 a missing password is a usage error" -- \
  run_backup_nopass \
  --postgres-host 127.0.0.1 --postgres-port 5432 --role innsegl \
  --out "${outdir}" --segments "${good_segments}" --quiet
expect 2 "BAK-004 unknown flag is a usage error" -- \
  run_backup --this-flag-does-not-exist


# ---------------------------------------------------------------------------
# BAK-005..008 — what a failure says, and which failure it says it is
# (RM-163, #267).
#
# THE CASES BELOW ASSERT ON ONE RUN EACH, not on a run per assertion, which is
# what expect_says does. That is not a style preference: every run writes a
# dump and a verification report into ${outdir}, so a second identical run
# changes the very thing BAK-006 measures — the newest dump that verified is
# then the previous assertion's dump, and "events above it" is legitimately
# zero. The output is captured once and read several times.
# ---------------------------------------------------------------------------

check() {   # check NAME CONDITION-ALREADY-EVALUATED DETAIL
  if [ "$2" -eq 0 ]; then
    printf '  ok    %s\n' "$1"
    pass=$((pass + 1))
  else
    printf '  FAIL  %s\n' "$1"
    printf '%s\n' "$3" | sed 's/^/        | /'
    fail=$((fail + 1))
  fi
}

printf '\n-- BAK-005: an unreachable ledger is its own class, not a bad dump --\n'
load_fixtures 0
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 1 --role innsegl \
  --out "${outdir}" --segments "${good_segments}" 2>&1)" && rc=0 || rc=$?
check "BAK-005 an unreachable ledger exits 6, not 5" \
  "$( [ "${rc}" -eq 6 ] && echo 0 || echo 1 )" "exit ${rc}: ${out}"
printf '%s' "${out}" | grep -qF "cannot reach the ledger" && g=0 || g=1
check "BAK-005 says the ledger could not be reached" "${g}" "${out}"
printf '%s' "${out}" | grep -qF "TRANSIENT" && g=0 || g=1
check "BAK-005 names it a transient rather than an unusable dump" "${g}" "${out}"
printf '%s' "${out}" | grep -qF "does not restore" && g=1 || g=0
check "BAK-005 does not claim anything about a dump it never took" "${g}" "${out}"

printf '\n-- BAK-006: a failure states the exposure, in events and in time --\n'
# A DIRECTORY OF ITS OWN. "The last usable dump" is a property of the whole
# output directory, so running these two cases in ${outdir} makes the answer
# depend on every dump the eleven cases above happened to leave there -- and on
# how long they took. It was flaky exactly once before this line existed, which
# is the only warning a test like that ever gives. Here the directory starts
# empty and holds precisely the two dumps these cases take.
exposure_dir="${workdir}/backups-exposure"
mkdir -p "${exposure_dir}"

# Ten events, kept and unverified: this is the dump the next failure is
# measured against.
load_fixtures 0 10
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl \
  --role innsegl --out "${exposure_dir}" --segments "${empty_segments}" 2>&1)" && rc=0 || rc=$?
check "BAK-006 a ten-event dump is taken and kept" \
  "$( [ "${rc}" -eq 4 ] && echo 0 || echo 1 )" "exit ${rc}: ${out}"
n_kept="$(find "${exposure_dir}" -maxdepth 1 -name '*.dump.verify.txt' | wc -l | tr -d ' ')"
check "BAK-006 that dump is the only verified one in its directory" \
  "$( [ "${n_kept}" -eq 1 ] && echo 0 || echo 1 )" "found ${n_kept}"

# Four more events, and the fourteenth corrupted, so the next run fails with a
# ledger that is four events ahead of the last dump that verified.
load_fixtures 14
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl \
  --role innsegl --out "${exposure_dir}" --segments "${good_segments}" 2>&1)" && rc=0 || rc=$?
check "BAK-006 the corrupted chain still fails as a mismatch" \
  "$( [ "${rc}" -eq 3 ] && echo 0 || echo 1 )" "exit ${rc}: ${out}"
printf '%s' "${out}" | grep -qE 'events above it +4( |$)' && g=0 || g=1
check "BAK-006 counts the four events above the last usable dump" "${g}" "${out}"
printf '%s' "${out}" | grep -qF "last usable dump" && g=0 || g=1
check "BAK-006 names the last usable dump" "${g}" "${out}"
printf '%s' "${out}" | grep -qE 'last usable dump +[0-9]{4}-[0-9]{2}-[0-9]{2}T' && g=0 || g=1
check "BAK-006 gives that dump a time, not just a name" "${g}" "${out}"
[ -f "${exposure_dir}/.exposure" ] && g=0 || g=1
check "BAK-006 leaves the measurement where the loop can read it" "${g}" \
  "$(ls -a "${exposure_dir}" | tr '\n' ' ')"

printf '\n-- BAK-007: an unreachable ledger cannot be counted, and says so --\n'
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 1 --role innsegl \
  --out "${exposure_dir}" --segments "${good_segments}" 2>&1)" && rc=0 || rc=$?
printf '%s' "${out}" | grep -qF "not counted" && g=0 || g=1
check "BAK-007 does not invent a count it could not take" "${g}" "${out}"
printf '%s' "${out}" | grep -qF "last usable dump" && g=0 || g=1
check "BAK-007 still names the last usable dump, which is on disk" "${g}" "${out}"

printf '\n-- BAK-008: a run that succeeds clears the measurement --\n'
load_fixtures 0
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl \
  --role innsegl --out "${exposure_dir}" --segments "${good_segments}" --quiet 2>&1)" && rc=0 || rc=$?
check "BAK-008 the clean chain is green again" \
  "$( [ "${rc}" -eq 0 ] && echo 0 || echo 1 )" "exit ${rc}: ${out}"
[ -f "${exposure_dir}/.exposure" ] && g=1 || g=0
check "BAK-008 no stale exposure survives a good run" "${g}" \
  "$(cat "${exposure_dir}/.exposure" 2>/dev/null || true)"

printf '\n-- BAK-014: a second already taken is never overwritten --\n'
# Two backups in one UTC second wrote one path, and the second erased the
# first: BAK-006 failed that way once in CI. Planting a dump and a report for
# every second around now makes the collision certain rather than lucky; the
# window is wide because the backup runs in a container whose clock may sit a
# second off this one.
collide_dir="${workdir}/backups-collide"
mkdir -p "${collide_dir}"
now_s="$(date -u +%s)"
for off in -3 -2 -1 0 1 2 3 4 5 6; do
  t=$((now_s + off))
  stamp="$(date -u -d "@${t}" +%Y%m%dT%H%M%SZ 2>/dev/null || date -u -r "${t}" +%Y%m%dT%H%M%SZ)"
  printf 'planted %s\n' "${stamp}" > "${collide_dir}/innsegl-${stamp}.dump"
  printf 'events 1\nplanted %s\n' "${stamp}" > "${collide_dir}/innsegl-${stamp}.dump.verify.txt"
done
before="$(cd "${collide_dir}" && cat innsegl-*.dump innsegl-*.verify.txt | cksum)"
load_fixtures 0
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl \
  --role innsegl --out "${collide_dir}" --segments "${good_segments}" --quiet 2>&1)" && rc=0 || rc=$?
after="$(cd "${collide_dir}" && grep -l '^planted ' innsegl-*.dump innsegl-*.verify.txt 2>/dev/null | xargs cat 2>/dev/null | cksum)"
n_planted="$(grep -l '^planted ' "${collide_dir}"/innsegl-*.dump 2>/dev/null | wc -l | tr -d ' ')"
check "BAK-014 every dump and report already there is left exactly as it was" \
  "$( [ "${before}" = "${after}" ] && [ "${n_planted}" -eq 10 ] && echo 0 || echo 1 )" \
  "exit ${rc}; planted dumps left intact: ${n_planted} of 10: ${out}"
n_new="$(find "${collide_dir}" -maxdepth 1 -name 'innsegl-*.dump' | wc -l | tr -d ' ')"
check "BAK-014 the run still writes a dump of its own, under a fixed-width name" \
  "$( [ "${rc}" -eq 0 ] && [ "${n_new}" -eq 11 ] && echo 0 || echo 1 )" "exit ${rc}; dumps ${n_new}: ${out}"

# ---------------------------------------------------------------------------
# RM-190 (#310) — each verified backup is also copied to a folder outside the
# container runtime, and a copy that fails says so.
#
# The deployment bind-mounts a host folder and names it with
# INNSEGL_BACKUP_COPY_DIR; here --copy-to stands in for that mount. A folder
# that does not exist is exactly what a missing mount looks like from inside.
#
# A FAILED COPY DOES NOT UN-VERIFY THE BACKUP: the dump in the volume restores
# and matches, so the exit stays 0 and the verdict the loop records stays `ok`.
# What changes is that it is logged and left in .host-copy, which the readiness
# report reads — reported, never silent.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# BAK-015 — the backup role, provisioned the way db-init provisions it, takes
# a verified backup of a database carrying every shipped migration.
#
# Measured on 2026-09-30: every scheduled dump was failing. First with
# "permission denied for sequence gateway_run_mapping_id_seq" (migration
# 0007: readonly.sql granted tables, never sequences), then with "permission
# denied for schema innsegl_auth" (migration 0008, ADR-0062: sign-in state the
# backup role is never granted). The cases above run as the owner on two
# migrations, so they could see neither. This one applies ALL of migrations/,
# gives the role internal/api/readonly.sql through db-init's own translation,
# then CREATEDB, in db-init's order.
# ---------------------------------------------------------------------------
printf '\n-- BAK-015: the real backup role, every shipped migration --\n'
load_fixtures 0
for m in "${REPO_ROOT}"/migrations/0*.sql; do
  case "${m##*/}" in 0001_*|0002_*) continue ;; esac
  docker exec -i "${PG}" psql -q -v ON_ERROR_STOP=1 -U innsegl -d innsegl <"${m}" >/dev/null
done
docker exec -i "${PG}" psql -q -v ON_ERROR_STOP=1 -U innsegl -d innsegl >/dev/null <<'SQL'
INSERT INTO innsegl_auth.auth_events (event_type) VALUES ('bak015');
SQL
docker exec -i "${PG}" psql -q -v ON_ERROR_STOP=1 -U innsegl -d innsegl \
  -v pass="${INNSEGL_BACKUP_PASSWORD}" -v role=bak015_backup >/dev/null <<'SQL'
CREATE ROLE :"role" LOGIN PASSWORD :'pass';
SQL
# db-init.sh's apply_readonly_sql, the same sed, so the grants cannot drift.
sed -e 's/%\[1\]s/:"role"/g' -e 's/%\[2\]s/:"db"/g' "${REPO_ROOT}/internal/api/readonly.sql" |
  docker exec -i "${PG}" psql -q -v ON_ERROR_STOP=1 -U innsegl -d innsegl \
    -v role=bak015_backup -v db=innsegl -f - >/dev/null
docker exec -i "${PG}" psql -q -v ON_ERROR_STOP=1 -U innsegl -d innsegl >/dev/null <<'SQL'
ALTER ROLE bak015_backup CREATEDB;
SQL
bak015_out="${workdir}/backups-bak015"
mkdir -p "${bak015_out}"
expect 0 "BAK-015 the real backup role takes a verified backup" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role bak015_backup \
  --out "${bak015_out}" --segments "${good_segments}" --quiet
bak015_dump="$(find "${bak015_out}" -maxdepth 1 -name 'innsegl-*.dump' | head -1)"
if [ -n "${bak015_dump}" ]; then
  docker cp "${bak015_dump}" "${PG}:/tmp/bak015.dump"
  listing="$(docker exec "${PG}" pg_restore -l /tmp/bak015.dump 2>&1)"
else
  listing="no dump written"
fi
printf '%s' "${listing}" | grep -q 'innsegl_auth\|no dump written' && g=1 || g=0
check "BAK-015 the dump holds no sign-in state" "${g}" "$(printf '%s' "${listing}" | grep 'innsegl_auth\|no dump' | head -3)"
docker exec -i "${PG}" psql -q -v ON_ERROR_STOP=1 -U innsegl -d innsegl >/dev/null <<'SQL'
SET client_min_messages = warning;
DROP SCHEMA innsegl_auth CASCADE;
DROP OWNED BY bak015_backup;
DROP ROLE bak015_backup;
SQL

printf '\n-- RM-190: a verified backup is copied outside the container runtime --\n'
copy_out="${workdir}/backups-copy"
host_copy="${workdir}/host-backups"
mkdir -p "${copy_out}" "${host_copy}"
load_fixtures 0
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl \
  --role innsegl --out "${copy_out}" --segments "${good_segments}" \
  --copy-to "${host_copy}" 2>&1)" && rc=0 || rc=$?
check "RM-190 a verified backup still exits 0 with a copy configured" \
  "$( [ "${rc}" -eq 0 ] && echo 0 || echo 1 )" "exit ${rc}: ${out}"
n_copied="$(find "${host_copy}" -maxdepth 1 -name 'innsegl-*.dump' | wc -l | tr -d ' ')"
check "RM-190 the dump lands in the host folder" \
  "$( [ "${n_copied}" -eq 1 ] && echo 0 || echo 1 )" "found ${n_copied}: $(ls -a "${host_copy}" | tr '\n' ' ')"
n_reports="$(find "${host_copy}" -maxdepth 1 -name 'innsegl-*.dump.verify.txt' | wc -l | tr -d ' ')"
check "RM-190 its verification report travels with it" \
  "$( [ "${n_reports}" -eq 1 ] && echo 0 || echo 1 )" "found ${n_reports}"
copied="$(find "${host_copy}" -maxdepth 1 -name 'innsegl-*.dump' | head -1)"
cmp -s "${copied}" "${copy_out}/${copied##*/}" && g=0 || g=1
check "RM-190 the copy is byte-identical to the verified dump" "${g}" "${copied}"
grep -qE '^[0-9]+ innsegl-[0-9]{8}T[0-9]{6}Z\.dump$' "${host_copy}/.last-verified" 2>/dev/null && g=0 || g=1
check "RM-190 the host folder records its last verified backup" "${g}" \
  "$(cat "${host_copy}/.last-verified" 2>/dev/null || echo absent)"
grep -qE '^[0-9]+ innsegl-[0-9]{8}T[0-9]{6}Z\.dump$' "${copy_out}/.last-verified" 2>/dev/null && g=0 || g=1
check "RM-190 the volume records its last verified backup" "${g}" \
  "$(cat "${copy_out}/.last-verified" 2>/dev/null || echo absent)"
grep -qE '^[0-9]+ ok ' "${copy_out}/.host-copy" 2>/dev/null && g=0 || g=1
check "RM-190 the copy's verdict is left for make start to report" "${g}" \
  "$(cat "${copy_out}/.host-copy" 2>/dev/null || echo absent)"

printf '\n-- RM-190: a copy that fails is reported, never silent --\n'
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl \
  --role innsegl --out "${copy_out}" --segments "${good_segments}" \
  --copy-to "${workdir}/no-such-mount" 2>&1)" && rc=0 || rc=$?
check "RM-190 a failed copy does not un-verify the backup (exit 0)" \
  "$( [ "${rc}" -eq 0 ] && echo 0 || echo 1 )" "exit ${rc}: ${out}"
printf '%s' "${out}" | grep -qF "HOST COPY FAILED" && g=0 || g=1
check "RM-190 a failed copy is logged" "${g}" "${out}"
grep -qE '^[0-9]+ failed ' "${copy_out}/.host-copy" 2>/dev/null && g=0 || g=1
check "RM-190 a failed copy is left for make start to report" "${g}" \
  "$(cat "${copy_out}/.host-copy" 2>/dev/null || echo absent)"

printf '\n-- OPS-213: a role that cannot create databases still takes a verified backup --\n'
# RM-356 (#604): the deployment's backup role has the reader's grants and no
# CREATEDB, so the restore that proves a dump runs in a throwaway server of the
# backup's own, never on the ledger's server. This role is that shape: not a
# superuser, NOCREATEDB, read-only by default, SELECT on the ledger and nothing
# else. The ledger server must end the run with exactly the databases it began
# with.
load_fixtures 0
docker exec "${PG}" psql -v ON_ERROR_STOP=1 -U innsegl -d innsegl -q -c "
  SET client_min_messages = warning;
  DROP ROLE IF EXISTS bak_nocreatedb;
  CREATE ROLE bak_nocreatedb LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '${INNSEGL_BACKUP_PASSWORD}';
  ALTER ROLE bak_nocreatedb SET default_transaction_read_only = on;
  GRANT USAGE ON SCHEMA innsegl TO bak_nocreatedb;
  GRANT SELECT ON ALL TABLES IN SCHEMA innsegl TO bak_nocreatedb;
  GRANT SELECT ON ALL SEQUENCES IN SCHEMA innsegl TO bak_nocreatedb;" >/dev/null
dbs_before="$(docker exec "${PG}" psql -X -A -t -U innsegl -d innsegl -c 'SELECT datname FROM pg_database ORDER BY 1')"
nocreatedb_out="${workdir}/backups-nocreatedb"
mkdir -p "${nocreatedb_out}"
expect 0 "OPS-213 a NOCREATEDB role takes a verified backup" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role bak_nocreatedb \
  --out "${nocreatedb_out}" --segments "${good_segments}" --quiet
expect_says "restored 14 event(s)" "OPS-213 the restore reads every event back" -- \
  run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role bak_nocreatedb \
  --out "${nocreatedb_out}" --segments "${good_segments}"
dbs_after="$(docker exec "${PG}" psql -X -A -t -U innsegl -d innsegl -c 'SELECT datname FROM pg_database ORDER BY 1')"
[ "${dbs_before}" = "${dbs_after}" ] && g=0 || g=1
if [ "${g}" -eq 0 ]; then
  printf '  ok    %-46s %s\n' "OPS-213 the ledger server gains no database" "$(printf '%s' "${dbs_after}" | tr '\n' ' ')"
  pass=$((pass + 1))
else
  printf '  FAIL  %-46s before: %s after: %s\n' "OPS-213 the ledger server gains no database" \
    "$(printf '%s' "${dbs_before}" | tr '\n' ' ')" "$(printf '%s' "${dbs_after}" | tr '\n' ' ')"
  fail=$((fail + 1))
fi

printf '\n-- BAK-009: a verified run keeps the newest verified backups, and no others go --\n'
# Nothing was ever deleted, and a deployment's disk filled with daily dumps.
# After a run that VERIFIES, the newest --keep verified backups stay. An older
# verified one goes; so does an unverified one older than every backup kept,
# which a kept one supersedes. A backup that MISMATCHED is the evidence of an
# integrity incident and is never removed, and neither is one whose report
# carries no verdict: it was taken before the verdict was recorded.
keep_dir="${workdir}/keep"; keep_copy="${workdir}/keep-copy"
mkdir -p "${keep_dir}" "${keep_copy}"
seed() {   # seed DIR STAMP VERDICT-OR-EMPTY
  printf 'dump\n' > "$1/innsegl-$2.dump"
  { printf 'innsegl backup verification report\n'
    [ -z "$3" ] || printf 'verdict    %s\n' "$3"; } > "$1/innsegl-$2.dump.verify.txt"
}
seed "${keep_dir}" 20200101T000000Z unverified
seed "${keep_dir}" 20200102T000000Z verified
seed "${keep_dir}" 20200103T000000Z mismatch
seed "${keep_dir}" 20200104T000000Z ''
seed "${keep_dir}" 20200105T000000Z verified
seed "${keep_dir}" 20200106T000000Z unverified
seed "${keep_dir}" 20200107T000000Z verified
for stamp in 20200102T000000Z 20200105T000000Z 20200107T000000Z; do seed "${keep_copy}" "${stamp}" verified; done
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${keep_dir}" --segments "${good_segments}" --copy-to "${keep_copy}" --keep 2 2>&1)" && rc=0 || rc=$?
left="$(cd "${keep_dir}" && ls innsegl-2020*.dump 2>/dev/null | tr '\n' ' ')"
want='innsegl-20200103T000000Z.dump innsegl-20200104T000000Z.dump innsegl-20200107T000000Z.dump '
[ "${rc}" -eq 0 ] && [ "${left}" = "${want}" ]
check "BAK-009 the newest two verified stay; the mismatch and the one with no verdict stay" $? "rc=${rc} left: ${left}
${out}"
[ ! -e "${keep_dir}/innsegl-20200102T000000Z.dump.verify.txt" ] && [ ! -e "${keep_dir}/innsegl-20200106T000000Z.dump.verify.txt" ]
check "BAK-009 a removed backup's report goes with it" $? "$(ls "${keep_dir}")"
new_dump="$(cd "${keep_dir}" && ls innsegl-*.dump | grep -v 'innsegl-2020' | tr '\n' ' ')"
[ "$(printf '%s' "${new_dump}" | wc -w | tr -d ' ')" = 1 ] && grep -q '^verdict  *verified$' "${keep_dir}/${new_dump% }.verify.txt"
check "BAK-009 the run's own report records its verdict" $? "${new_dump}"
left_copy="$(cd "${keep_copy}" && ls innsegl-2020*.dump 2>/dev/null | tr '\n' ' ')"
[ "${left_copy}" = 'innsegl-20200107T000000Z.dump ' ]
check "BAK-009 the folder outside the runtime keeps the same two" $? "left: ${left_copy}"
printf '%s' "${out}" | grep -q 'removed 6 backup'
check "BAK-009 the run says how many it removed" $? "${out}"

seed "${keep_dir}" 20200108T000000Z verified
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${keep_dir}" --segments "${empty_segments}" --keep 1 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 4 ] && [ -e "${keep_dir}/innsegl-20200107T000000Z.dump" ] && [ -e "${keep_dir}/innsegl-20200108T000000Z.dump" ]
check "BAK-009 a run that does not verify removes nothing" $? "rc=${rc} $(ls "${keep_dir}")"

out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${keep_dir}" --segments "${good_segments}" --keep 0 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 0 ] && [ -e "${keep_dir}/innsegl-20200107T000000Z.dump" ] && [ -e "${keep_dir}/innsegl-20200108T000000Z.dump" ]
check "BAK-009 --keep 0 removes nothing" $? "rc=${rc} $(ls "${keep_dir}")"

out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
  --out "${keep_dir}" --segments "${good_segments}" --keep many 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 2 ]
check "BAK-009 --keep that is not a number is a usage error" $? "rc=${rc} ${out}"

printf '\n-- BAK-010: a verified backup is encrypted into an outbox, and the backup uploads nothing --\n'
# The volume and the host folder are one machine. A verified dump is also
# encrypted to a public key and left in an outbox; a second service, which
# has a route out and no ledger, puts it in an S3-compatible bucket (BAK-012,
# BAK-013). The private key is not on this host, so neither the bucket's
# keeper nor a thief of this host's bucket credentials can read a dump.
#
# The backup itself reaches nothing outside its networks (OPS-231), so it
# must never call the bucket: `aws` here is a stand-in that records a call,
# and `age` one that writes a marked copy and records its recipient.
remote_dir="${workdir}/remote"; remote_bin="${workdir}/remote-bin"; outbox="${workdir}/outbox"
mkdir -p "${remote_dir}" "${remote_bin}" "${outbox}"
cat > "${remote_bin}/age" <<SH
#!/bin/sh
# age -r RECIPIENT -o OUT IN
[ "\$1" = -r ] && [ "\$3" = -o ] || { echo "unexpected age \$*" >&2; exit 1; }
echo "\$2" >> "${workdir}/remote-recipients"
[ ! -e "${workdir}/age-fails" ] || { echo "age refused" >&2; exit 1; }
{ printf 'ENCRYPTED-TO %s\n' "\$2"; cat "\$5"; } > "\$4"
SH
cat > "${remote_bin}/aws" <<SH
#!/bin/sh
echo "\$*" >> "${workdir}/remote-calls"
exit 1
SH
chmod +x "${remote_bin}/age" "${remote_bin}/aws"
: > "${workdir}/remote-calls"
printf '[default]\naws_access_key_id = id\naws_secret_access_key = secret\n' > "${workdir}/remote-credentials"
run_backup_remote() {
  docker run --rm --network "container:${PG}" \
    --user "$(id -u):$(id -g)" \
    -v "${selftest_passwd}:/etc/passwd:ro" \
    -e INNSEGL_BACKUP_PASSWORD="${INNSEGL_BACKUP_PASSWORD}" \
    -e PATH="${remote_bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    -v "${REPO_ROOT}:${REPO_ROOT}:ro" \
    -v "${workdir}:${workdir}" \
    --entrypoint "${REPO_ROOT}/scripts/backup-ledger.sh" \
    "${BACKUP_IMAGE}" --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl "$@"
}
remote_args() {
  printf '%s\n' --remote-endpoint https://bucket.example.test --remote-bucket backups \
    --remote-recipient age1examplerecipient --remote-credentials "${workdir}/remote-credentials" \
    --remote-outbox "${outbox}"
}

# shellcheck disable=SC2046 # the arguments are words
out="$(run_backup_remote --out "${remote_dir}" --segments "${good_segments}" $(remote_args) 2>&1)" && rc=0 || rc=$?
name="$(cd "${remote_dir}" && ls innsegl-*.dump | tail -n 1)"
[ "${rc}" -eq 0 ] && [ -f "${outbox}/${name}.age" ] && [ -f "${outbox}/${name}.verify.txt.age" ] &&
  head -n 1 "${outbox}/${name}.age" | grep -q '^ENCRYPTED-TO age1examplerecipient$'
check "BAK-010 the dump and its report are in the outbox, encrypted to the recipient" $? "rc=${rc} $(ls -A "${outbox}")
${out}"
! ls "${outbox}" | grep -v '\.age$' | grep -q .
check "BAK-010 nothing is in the outbox that is not encrypted" $? "$(ls "${outbox}")"
[ ! -s "${workdir}/remote-calls" ]
check "BAK-010 the backup itself never calls the bucket" $? "$(cat "${workdir}/remote-calls")"
grep -q " queued ${name}$" "${outbox}/.remote-copy"
check "BAK-010 the copy is recorded as queued for the readiness report" $? "$(cat "${outbox}/.remote-copy" 2>&1)"
cmp -s "${outbox}/.credentials" "${workdir}/remote-credentials" &&
  [ "$(ls -l "${outbox}/.credentials" | cut -c1-10)" = "-rw-------" ]
check "BAK-010 the bucket's credentials are handed to the uploader, readable by its user only" $? "$(ls -la "${outbox}")"

: > "${workdir}/age-fails"
# shellcheck disable=SC2046
out="$(run_backup_remote --out "${remote_dir}" --segments "${good_segments}" $(remote_args) 2>&1)" && rc=0 || rc=$?
rm -f "${workdir}/age-fails"
[ "${rc}" -eq 0 ] && grep -q ' failed ' "${outbox}/.remote-copy" && printf '%s' "${out}" | grep -q 'REMOTE COPY FAILED' &&
  [ "$(ls "${outbox}" | grep -c '\.dump\.age$')" -eq 1 ]
check "BAK-010 an encryption that fails is said and recorded, leaves no part file, and the backup is still verified" $? "rc=${rc} $(cat "${outbox}/.remote-copy" 2>&1) $(ls -A "${outbox}")
${out}"

out="$(run_backup_remote --out "${remote_dir}" --segments "${good_segments}" --remote-outbox "${outbox}" 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 0 ] && grep -q ' off ' "${outbox}/.remote-copy"
check "BAK-010 with no bucket named nothing is queued, and that is recorded" $? "rc=${rc} $(cat "${outbox}/.remote-copy" 2>&1)"

before="$(ls "${outbox}" | wc -l | tr -d ' ')"
out="$(run_backup_remote --out "${remote_dir}" --segments "${good_segments}" \
  --remote-endpoint https://bucket.example.test --remote-bucket backups \
  --remote-credentials "${workdir}/remote-credentials" --remote-outbox "${outbox}" 2>&1)" && rc=0 || rc=$?
after="$(ls "${outbox}" | wc -l | tr -d ' ')"
[ "${rc}" -eq 0 ] && grep -q ' failed .*recipient' "${outbox}/.remote-copy" && [ "${before}" = "${after}" ]
check "BAK-010 a bucket with no recipient queues nothing: a dump never leaves unencrypted" $? "rc=${rc} $(cat "${outbox}/.remote-copy" 2>&1) files ${before}->${after}"

before="$(ls "${outbox}" | wc -l | tr -d ' ')"
# shellcheck disable=SC2046
out="$(run_backup_remote --out "${remote_dir}" --segments "${empty_segments}" $(remote_args) 2>&1)" && rc=0 || rc=$?
after="$(ls "${outbox}" | wc -l | tr -d ' ')"
[ "${rc}" -eq 4 ] && [ "${before}" = "${after}" ]
check "BAK-010 a backup that did not verify is not queued" $? "rc=${rc} files ${before}->${after}"

# The uploader only reads the outbox. What it has put is in its own list,
# and the next run removes those files from the outbox.
up_state="${workdir}/up-state-seen"; mkdir -p "${up_state}"
rm -f "${outbox}"/innsegl-*.age
for stamp in 20200101T000000Z 20200102T000000Z; do
  : > "${outbox}/innsegl-${stamp}.dump.age"; : > "${outbox}/innsegl-${stamp}.dump.verify.txt.age"
done
printf 'innsegl-20200101T000000Z.dump.age\n../../etc/passwd\n' > "${up_state}/uploaded"
# shellcheck disable=SC2046
out="$(run_backup_remote --out "${remote_dir}" --segments "${good_segments}" --remote-state "${up_state}" $(remote_args) 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 0 ] && [ ! -e "${outbox}/innsegl-20200101T000000Z.dump.age" ] &&
  [ ! -e "${outbox}/innsegl-20200101T000000Z.dump.verify.txt.age" ] && [ -e "${outbox}/innsegl-20200102T000000Z.dump.age" ]
check "BAK-010 what the uploader lists as put is removed from the outbox, and nothing else is" $? "rc=${rc} $(ls "${outbox}")"

# An uploader that is down must not let the outbox fill the disk: the
# outbox keeps as many backups as the volume does.
rm -f "${outbox}"/innsegl-*.age
for stamp in 20200101T000000Z 20200102T000000Z 20200103T000000Z; do
  : > "${outbox}/innsegl-${stamp}.dump.age"; : > "${outbox}/innsegl-${stamp}.dump.verify.txt.age"
done
# shellcheck disable=SC2046
out="$(run_backup_remote --out "${remote_dir}" --segments "${good_segments}" --keep 2 $(remote_args) 2>&1)" && rc=0 || rc=$?
left="$(cd "${outbox}" && ls innsegl-*.dump.age | tr '\n' ' ')"
name="$(cd "${remote_dir}" && ls innsegl-*.dump | tail -n 1)"
[ "${rc}" -eq 0 ] && [ "${left}" = "innsegl-20200103T000000Z.dump.age ${name}.age " ] &&
  [ ! -e "${outbox}/innsegl-20200101T000000Z.dump.verify.txt.age" ]
check "BAK-010 the outbox keeps the newest --keep queued backups and their reports" $? "rc=${rc} left: ${left}"

printf '\n-- BAK-011: the image encrypts with a real key, and only its private key reads the copy --\n'
# BAK-010 stood in for age. Here the image's own age makes the key pair and
# does the encryption.
real_dir="${workdir}/real"; real_outbox="${workdir}/real-outbox"
mkdir -p "${real_dir}" "${real_outbox}"
in_image() {
  docker run --rm --user "$(id -u):$(id -g)" -v "${workdir}:${workdir}" --entrypoint sh "${BACKUP_IMAGE}" -c "$1"
}
in_image "age-keygen -o '${workdir}/real.key' 2>/dev/null"
recipient="$(in_image "age-keygen -y '${workdir}/real.key'")"
out="$(run_backup --postgres-host 127.0.0.1 --postgres-port 5432 --database innsegl --role innsegl \
    --out "${real_dir}" --segments "${good_segments}" \
    --remote-endpoint https://bucket.example.test --remote-bucket backups \
    --remote-recipient "${recipient}" --remote-credentials "${workdir}/remote-credentials" \
    --remote-outbox "${real_outbox}" 2>&1)" && rc=0 || rc=$?
name="$(cd "${real_dir}" && ls innsegl-*.dump | tail -n 1)"
[ "${rc}" -eq 0 ] && [ -s "${real_outbox}/${name}.age" ] &&
  head -c 21 "${real_outbox}/${name}.age" | grep -q '^age-encryption.org/v1' &&
  ! cmp -s "${real_outbox}/${name}.age" "${real_dir}/${name}"
check "BAK-011 what is queued is an age file, and is not the dump" $? "rc=${rc} ${recipient}
${out}"
in_image "age -d -i '${workdir}/real.key' -o '${workdir}/real.back' '${real_outbox}/${name}.age'" && cmp -s "${workdir}/real.back" "${real_dir}/${name}"
check "BAK-011 the private key gives back the dump, byte for byte" $? "$(ls -l "${workdir}/real.back" "${real_dir}/${name}" 2>&1)"
in_image "age-keygen -o '${workdir}/other.key' 2>/dev/null"
! in_image "age -d -i '${workdir}/other.key' -o '${workdir}/other.back' '${real_outbox}/${name}.age'" 2>/dev/null
check "BAK-011 another key reads nothing" $? "another key decrypted the copy"

printf '\n-- BAK-012: the uploader puts what is queued in a real S3 bucket and it comes back whole --\n'
# No stand-in: the image's aws, and the object store the deployment pins.
# The uploader is given the outbox BAK-011 filled and nothing else of the
# backup's: no dump, no ledger, no recipient.
S3="innsegl-backup-selftest-s3-$$"
s3_up=0
if [ -n "${S3_IMAGE}" ] && docker run -d --name "${S3}" --network "container:${PG}" "${S3_IMAGE}" \
     server -dir=/data -master.telemetry=false -s3 -s3.port=8333 >/dev/null 2>&1; then
  s3_aws() {
    docker run --rm --network "container:${PG}" --user "$(id -u):$(id -g)" -v "${workdir}:${workdir}" \
      -e AWS_SHARED_CREDENTIALS_FILE="${workdir}/remote-credentials" -e AWS_DEFAULT_REGION=auto \
      -e HOME="${workdir}" --entrypoint aws "${BACKUP_IMAGE}" --endpoint-url http://127.0.0.1:8333 "$@"
  }
  for _ in $(seq 1 60); do
    if s3_aws s3 mb s3://backups >/dev/null 2>&1; then s3_up=1; break; fi
    sleep 1
  done
fi
run_upload() {   # run_upload OUTBOX STATE [args...] -- one pass of the uploader, in the image
  local box="$1" st="$2"; shift 2
  docker run --rm --network "container:${PG}" --user "$(id -u):$(id -g)" \
    -v "${selftest_passwd}:/etc/passwd:ro" -e HOME="${workdir}" \
    -e PATH="${UPLOAD_PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}" \
    -v "${REPO_ROOT}/scripts/backup-upload.sh:/innsegl/scripts/backup-upload.sh:ro" \
    -v "${box}:/outbox:ro" -v "${st}:/upload-state" -v "${workdir}:${workdir}" \
    --entrypoint /innsegl/scripts/backup-upload.sh "${BACKUP_IMAGE}" --outbox /outbox --state /upload-state "$@"
}
if [ "${s3_up}" -ne 1 ]; then
  check "BAK-012 the object store came up and took a bucket" 1 "$(docker logs "${S3}" 2>&1 | tail -n 5)"
else
  real_state="${workdir}/real-state"; mkdir -p "${real_state}"
  before="$(cd "${real_outbox}" && ls -la | cksum)"
  out="$(run_upload "${real_outbox}" "${real_state}" --endpoint http://127.0.0.1:8333 --bucket backups 2>&1)" && rc=0 || rc=$?
  [ "${rc}" -eq 0 ] && grep -q " ok ${name}$" "${real_state}/.remote-upload"
  check "BAK-012 the pass succeeds and records the copy as put" $? "rc=${rc} $(cat "${real_state}/.remote-upload" 2>&1)
${out}"
  stamp="${name#innsegl-}"; day="${stamp:0:4}/${stamp:4:2}/${stamp:6:2}"
  listed="$(s3_aws s3 ls --recursive s3://backups/ 2>&1 | awk '{print $NF}' | LC_ALL=C sort | tr '\n' ' ')"
  [ "${listed}" = "${day}/${name}.age ${day}/${name}.verify.txt.age README.txt " ] && g=0 || g=1
  check "BAK-012 the bucket holds the two encrypted files under their day, the note, and nothing else" "${g}" "listed: ${listed}"
  [ "$(cd "${real_outbox}" && ls -la | cksum)" = "${before}" ] && grep -qx "${name}.age" "${real_state}/uploaded"
  check "BAK-012 the outbox is untouched, and what was put is in the uploader's own list" $? "$(ls -la "${real_outbox}") $(cat "${real_state}/uploaded" 2>&1)"
  s3_aws s3 cp --only-show-errors "s3://backups/${day}/${name}.age" "${workdir}/s3.back.age" >/dev/null 2>&1 &&
    cmp -s "${workdir}/s3.back.age" "${real_outbox}/${name}.age" &&
    in_image "age -d -i '${workdir}/real.key' -o '${workdir}/s3.back' '${workdir}/s3.back.age'" &&
    cmp -s "${workdir}/s3.back" "${real_dir}/${name}"
  check "BAK-012 fetched back and decrypted, it is the dump byte for byte" $? "$(ls -l "${workdir}"/s3.back* 2>&1)"
fi

printf '\n-- BAK-013: the uploader says what it could not put, keeps it, and puts it later --\n'
# `aws` is a stand-in again: it keeps what it is given in a folder, answers
# head-object from it, and can be told to refuse or to hold a short file.
up_box="${workdir}/up-outbox"; up_st="${workdir}/up-st"; up_bin="${workdir}/up-bin"; up_bucket="${workdir}/up-bucket"
mkdir -p "${up_box}" "${up_st}" "${up_bin}" "${up_bucket}"
cat > "${up_bin}/aws" <<SH
#!/bin/sh
echo "\$*" >> "${workdir}/up-calls"
echo "creds=\${AWS_SHARED_CREDENTIALS_FILE:-}" >> "${workdir}/up-calls"
[ ! -e "${workdir}/up-fails" ] || { echo "upload refused" >&2; exit 1; }
case "\$*" in
  *"s3 cp "*) for a in "\$@"; do last="\$a"; done
     for a in "\$@"; do case "\$a" in /*) src="\$a" ;; esac; done
     key="\${last#s3://backups/}"; mkdir -p "${up_bucket}/\$(dirname "\$key")"
     if [ -e "${workdir}/up-short" ]; then : > "${up_bucket}/\$key"; else cp "\$src" "${up_bucket}/\$key"; fi ;;
  *"s3api head-object"*) for a in "\$@"; do last="\$a"; done
     [ -f "${up_bucket}/\${last}" ] || exit 1
     printf '%s\n' "\$(wc -c < "${up_bucket}/\${last}" | tr -d ' ')" ;;
  *) echo "unexpected aws \$*" >&2; exit 1 ;;
esac
SH
chmod +x "${up_bin}/aws"
UPLOAD_PATH="${up_bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
queue() {   # queue STAMP
  printf 'dump %s\n' "$1" > "${up_box}/innsegl-$1.dump.age"
  printf 'report %s\n' "$1" > "${up_box}/innsegl-$1.dump.verify.txt.age"
}
cp "${workdir}/remote-credentials" "${up_box}/.credentials"
up_args="--endpoint https://bucket.example.test --bucket backups"

: > "${workdir}/up-calls"
# shellcheck disable=SC2086
out="$(run_upload "${up_box}" "${up_st}" ${up_args} 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 0 ] && [ ! -s "${workdir}/up-calls" ] && [ ! -e "${up_st}/.remote-upload" ]
check "BAK-013 with nothing queued the bucket is not called and nothing is recorded" $? "rc=${rc} ${out}"

queue 20300101T000000Z; queue 20300102T000000Z
: > "${workdir}/up-fails"
# shellcheck disable=SC2086
out="$(run_upload "${up_box}" "${up_st}" ${up_args} 2>&1)" && rc=0 || rc=$?
rm -f "${workdir}/up-fails"
[ "${rc}" -eq 1 ] && grep -q ' failed .*upload refused' "${up_st}/.remote-upload" &&
  [ "$(ls "${up_box}" | grep -c '\.age$')" -eq 4 ]
check "BAK-013 a refused upload is recorded with the bucket's own words, and everything stays queued" $? "rc=${rc} $(cat "${up_st}/.remote-upload" 2>&1)
${out}"

: > "${workdir}/up-short"
# shellcheck disable=SC2086
out="$(run_upload "${up_box}" "${up_st}" ${up_args} 2>&1)" && rc=0 || rc=$?
rm -f "${workdir}/up-short"; rm -rf "${up_bucket:?}"/*; rm -f "${up_st}"/.readme*
[ "${rc}" -eq 1 ] && grep -q ' failed ' "${up_st}/.remote-upload" && [ "$(ls "${up_box}" | grep -c '\.age$')" -eq 4 ]
check "BAK-013 a bucket that holds less than was sent is a failed copy, and the file stays queued" $? "rc=${rc} $(cat "${up_st}/.remote-upload" 2>&1)"

: > "${workdir}/up-calls"
# shellcheck disable=SC2086
out="$(run_upload "${up_box}" "${up_st}" ${up_args} 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 0 ] && grep -q ' ok innsegl-20300102T000000Z.dump$' "${up_st}/.remote-upload" &&
  [ "$(find "${up_bucket}" -type f -name '*.age' | wc -l | tr -d ' ')" -eq 4 ] && [ "$(ls "${up_box}" | grep -c '\.age$')" -eq 4 ] &&
  [ "$(tr '\n' ' ' < "${up_st}/uploaded")" = "innsegl-20300101T000000Z.dump.age innsegl-20300102T000000Z.dump.age " ]
check "BAK-013 the next pass puts everything waiting, oldest first, and records the newest" $? "rc=${rc} $(cat "${up_st}/.remote-upload" 2>&1) $(ls "${up_bucket}") $(cat "${up_st}/uploaded" 2>&1)
${out}"
# BAK-039 (PROPOSED): what the bucket looks like to someone who opens it.
# MEASURED on a running host: every copy lay at the top under a name like
# innsegl-20261221T205234Z.dump.age, one line a file, and nothing in the
# bucket said what the files were or how one is opened.
d1="${up_bucket}/2030/01/01"; d2="${up_bucket}/2030/01/02"
[ -f "${d1}/innsegl-20300101T000000Z.dump.age" ] && [ -f "${d1}/innsegl-20300101T000000Z.dump.verify.txt.age" ] &&
  [ -f "${d2}/innsegl-20300102T000000Z.dump.age" ] && [ -f "${d2}/innsegl-20300102T000000Z.dump.verify.txt.age" ] &&
  [ "$(find "${up_bucket}" -maxdepth 1 -type f -name '*.age' | wc -l | tr -d ' ')" -eq 0 ] && g=0 || g=1
check "BAK-039 each copy is filed under the year, month and day its name carries, and keeps its name" "${g}" "$(cd "${up_bucket}" && find . -type f | sort)"
note="${up_bucket}/README.txt"
[ -f "${note}" ] && grep -q 'age -d' "${note}" && grep -q 'pg_restore' "${note}" && grep -q 'YYYY/MM/DD' "${note}" &&
  grep -q '20261221T205234Z is 2026-12-21 20:52:34' "${note}" && g=0 || g=1
check "BAK-039 the top of the bucket holds a plain note: what the files are, how the time in a name reads, how one is opened" "${g}" "$(cat "${note}" 2>&1)"
[ -f "${note}" ] && ! grep -qi 'aws_\|access_key' "${note}" && ! grep -qi 'bucket.example.test' "${note}" && g=0 || g=1
check "BAK-039 the note holds no credential and does not name where it is kept" "${g}" "$(cat "${note}" 2>&1)"
[ "$(grep -c 'README.txt' "${workdir}/up-calls")" -eq 2 ] && g=0 || g=1
check "BAK-039 the note is put once in a pass, and checked like any file" "${g}" "$(grep -n 'README' "${workdir}/up-calls")"
grep -q -- '--endpoint-url https://bucket.example.test' "${workdir}/up-calls" &&
  grep -q '^creds=/outbox/.credentials$' "${workdir}/up-calls" && ! grep -q 'secret' "${workdir}/up-calls"
check "BAK-013 the bucket is asked at the endpoint named, with the credentials file, and no secret on a command line" $? "$(cat "${workdir}/up-calls")"

: > "${workdir}/up-calls"
# shellcheck disable=SC2086
out="$(run_upload "${up_box}" "${up_st}" ${up_args} 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 0 ] && [ ! -s "${workdir}/up-calls" ]
check "BAK-013 what was put is not put again while it waits in the outbox" $? "rc=${rc} $(cat "${workdir}/up-calls")"

rm -f "${up_box}"/innsegl-20300101T000000Z.*
queue 20300103T000000Z
out="$(run_upload "${up_box}" "${up_st}" 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 1 ] && grep -q ' failed .*not set' "${up_st}/.remote-upload" && [ -f "${up_box}/innsegl-20300103T000000Z.dump.age" ]
check "BAK-013 something queued and no bucket named is a failed copy" $? "rc=${rc} $(cat "${up_st}/.remote-upload" 2>&1)"

rm -f "${up_box}/.credentials"
# shellcheck disable=SC2086
out="$(run_upload "${up_box}" "${up_st}" ${up_args} 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 1 ] && grep -q ' failed .*credentials' "${up_st}/.remote-upload"
check "BAK-013 something queued and no credentials is a failed copy" $? "rc=${rc} $(cat "${up_st}/.remote-upload" 2>&1)"
cp "${workdir}/remote-credentials" "${up_box}/.credentials"
# shellcheck disable=SC2086
out="$(run_upload "${up_box}" "${up_st}" ${up_args} 2>&1)" && rc=0 || rc=$?
[ "${rc}" -eq 0 ] && [ "$(tr '\n' ' ' < "${up_st}/uploaded")" = "innsegl-20300102T000000Z.dump.age innsegl-20300103T000000Z.dump.age " ]
check "BAK-013 the list forgets what the backup has removed from the outbox" $? "rc=${rc} $(cat "${up_st}/uploaded" 2>&1)"
# The loop says when it tries again. MEASURED on a running host: the
# freshness report kept showing a failure from 15 minutes earlier, with no
# sign that a retry was a few minutes away, and read as broken while the
# uploader was only waiting.
queue 20300104T000000Z
: > "${workdir}/up-fails"
before="$(date -u +%s)"
# shellcheck disable=SC2086
( run_upload "${up_box}" "${up_st}" ${up_args} --every 5 >/dev/null 2>&1 ) &
loop=$!
i=0; while [ ! -e "${up_st}/.next-attempt" ] && [ "${i}" -lt 40 ]; do sleep 0.25; i=$((i + 1)); done
next="$(cat "${up_st}/.next-attempt" 2>/dev/null || true)"
case "${next}" in ''|*[!0-9]*) g=1 ;; *) [ "${next}" -gt "${before}" ] && [ "${next}" -le "$((before + 30))" ] && g=0 || g=1 ;; esac
check "BAK-013 a failed pass in the loop records when the next one is" "${g}" "next=${next} before=${before}"
rm -f "${workdir}/up-fails"
i=0; while [ -e "${up_st}/.next-attempt" ] && [ "${i}" -lt 80 ]; do sleep 0.25; i=$((i + 1)); done
[ ! -e "${up_st}/.next-attempt" ] && g=0 || g=1
check "BAK-013 a pass that succeeds removes the record of a retry" "${g}" "$(cat "${up_st}/.next-attempt" 2>&1)"
pkill -TERM -P "${loop}" 2>/dev/null || true; wait "${loop}" 2>/dev/null || true
unset UPLOAD_PATH

printf '\n-- BAK-014: the uploader has no route out but the gate, and the gate passes one host --\n'
# No stand-in. The uploader's network is internal; the gate is on it and on
# one that reaches the object store, which answers to two names. The gate is
# given one of them.
GATE_IN="innsegl-backup-selftest-in-$$"; GATE_OUT="innsegl-backup-selftest-out-$$"
GATE="innsegl-backup-selftest-gate-$$"; GATE_S3="innsegl-backup-selftest-gs3-$$"
gate_up=0
if [ -n "${S3_IMAGE}" ] && docker network create --internal "${GATE_IN}" >/dev/null 2>&1 &&
   docker network create "${GATE_OUT}" >/dev/null 2>&1 &&
   docker run -d --name "${GATE_S3}" --network "${GATE_OUT}" --network-alias bucket.test --network-alias elsewhere.test \
     "${S3_IMAGE}" server -dir=/data -master.telemetry=false -s3 -s3.port=8333 >/dev/null 2>&1 &&
   docker run -d --name "${GATE}" --network "${GATE_OUT}" --user 1000:1000 --read-only --cap-drop ALL --tmpfs /tmp \
     -v "${REPO_ROOT}/scripts/backup-egress.sh:/innsegl/scripts/backup-egress.sh:ro" \
     --entrypoint /innsegl/scripts/backup-egress.sh "${BACKUP_IMAGE}" --endpoint http://bucket.test:8333 >/dev/null 2>&1 &&
   docker network connect "${GATE_IN}" "${GATE}" >/dev/null 2>&1; then
  for _ in $(seq 1 60); do
    if docker run --rm --network "${GATE_OUT}" --user "$(id -u):$(id -g)" -v "${workdir}:${workdir}" \
         -e AWS_SHARED_CREDENTIALS_FILE="${workdir}/remote-credentials" -e AWS_DEFAULT_REGION=auto -e HOME="${workdir}" \
         --entrypoint aws "${BACKUP_IMAGE}" --endpoint-url http://bucket.test:8333 s3 mb s3://backups >/dev/null 2>&1; then
      gate_up=1; break
    fi
    sleep 1
  done
fi
gated_upload() {   # gated_upload OUTBOX STATE PROXY-OR-EMPTY ENDPOINT -- as the service runs it
  local box="$1" st="$2" proxy="$3" url="$4"
  docker run --rm --network "${GATE_IN}" --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --tmpfs /tmp \
    -v "${selftest_passwd}:/etc/passwd:ro" -e HOME=/tmp \
    ${proxy:+-e HTTP_PROXY="${proxy}" -e HTTPS_PROXY="${proxy}"} \
    -v "${REPO_ROOT}/scripts/backup-upload.sh:/innsegl/scripts/backup-upload.sh:ro" \
    -v "${box}:/outbox:ro" -v "${st}:/upload-state" \
    --entrypoint /innsegl/scripts/backup-upload.sh "${BACKUP_IMAGE}" \
    --outbox /outbox --state /upload-state --endpoint "${url}" --bucket backups
}
if [ "${gate_up}" -ne 1 ]; then
  check "BAK-014 the gate and the object store came up" 1 "$(docker logs "${GATE}" 2>&1 | tail -n 5) $(docker logs "${GATE_S3}" 2>&1 | tail -n 3)"
else
  gate_box="${workdir}/gate-outbox"; mkdir -p "${gate_box}"
  printf 'dump\n' > "${gate_box}/innsegl-20300101T000000Z.dump.age"
  printf 'report\n' > "${gate_box}/innsegl-20300101T000000Z.dump.verify.txt.age"
  cp "${workdir}/remote-credentials" "${gate_box}/.credentials"
  st="${workdir}/gate-st-direct"; mkdir -p "${st}"
  out="$(gated_upload "${gate_box}" "${st}" "" http://bucket.test:8333 2>&1)" && rc=0 || rc=$?
  [ "${rc}" -eq 1 ] && grep -q ' failed ' "${st}/.remote-upload"
  check "BAK-014 without the gate the uploader reaches nothing" $? "rc=${rc} $(cat "${st}/.remote-upload" 2>&1)
${out}"
  st="${workdir}/gate-st-other"; mkdir -p "${st}"
  out="$(gated_upload "${gate_box}" "${st}" "http://${GATE}:8888" http://elsewhere.test:8333 2>&1)" && rc=0 || rc=$?
  # The gate's log is read whole and then searched. Piped straight into
  # `grep -q`, the search left at its first match while the log was still
  # being written, and under pipefail the broken pipe ended this script with
  # status 141 and no case named (measured on a main run).
  gate_log="$(docker logs "${GATE}" 2>&1 || true)"
  [ "${rc}" -eq 1 ] && grep -q ' failed ' "${st}/.remote-upload" && grep -qi 'elsewhere.test' <<<"${gate_log}" && g=0 || g=1
  check "BAK-014 through the gate, a host it was not given is refused and logged" "${g}" "rc=${rc} $(cat "${st}/.remote-upload" 2>&1)
$(docker logs "${GATE}" 2>&1 | tail -n 6)"
  st="${workdir}/gate-st-ok"; mkdir -p "${st}"
  out="$(gated_upload "${gate_box}" "${st}" "http://${GATE}:8888" http://bucket.test:8333 2>&1)" && rc=0 || rc=$?
  [ "${rc}" -eq 0 ] && grep -q ' ok innsegl-20300101T000000Z.dump$' "${st}/.remote-upload"
  check "BAK-014 through the gate, the bucket's own host takes the upload" $? "rc=${rc} $(cat "${st}/.remote-upload" 2>&1)
${out}
$(docker logs "${GATE}" 2>&1 | tail -n 6)"
  out="$(docker run --rm --entrypoint /innsegl/scripts/backup-egress.sh \
    -v "${REPO_ROOT}/scripts/backup-egress.sh:/innsegl/scripts/backup-egress.sh:ro" "${BACKUP_IMAGE}" \
    --endpoint https://account.eu.storage.example --print 2>&1)" && rc=0 || rc=$?
  [ "${rc}" -eq 0 ] && printf '%s' "${out}" | grep -qx 'rule: ^account\\.eu\\.storage\\.example\$' &&
    printf '%s' "${out}" | grep -qx 'ConnectPort 443' && printf '%s' "${out}" | grep -qx 'FilterDefaultDeny Yes'
  check "BAK-014 an https endpoint's rule is its whole host name and port 443, and the default is to refuse" $? "rc=${rc} ${out}"
  out="$(docker run --rm --entrypoint /innsegl/scripts/backup-egress.sh \
    -v "${REPO_ROOT}/scripts/backup-egress.sh:/innsegl/scripts/backup-egress.sh:ro" "${BACKUP_IMAGE}" --endpoint '' --print 2>&1)" && rc=0 || rc=$?
  [ "${rc}" -eq 0 ] && printf '%s' "${out}" | grep -qx 'rule: ^\$'
  check "BAK-014 with no endpoint the gate allows no host" $? "rc=${rc} ${out}"
fi

reported=1
printf '\n%d passed, %d failed\n' "${pass}" "${fail}"
if [ "${fail}" -gt 0 ]; then
  printf '\nbackup-ledger gate self-test: FAIL\n'
  exit 1
fi
printf '\nbackup-ledger gate self-test: OK\n'
