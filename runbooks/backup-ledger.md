# Runbook — backing up the ledger

**Issue #160 (RM-099) deliverable.** Read `index-rebuild.md` §0 and §1 first —
this document is the other half of the same asymmetry: that runbook restores
a backup and adjudicates it; `scripts/backup-ledger.sh` takes one and
adjudicates it at the same time, so a bad backup is discovered on the day it
was made rather than on the day it is needed.

---

## Why this exists, in one line

> "History is just as important. We need the full chain of what was done —
> that's why we need to save history too, so that we have proof of what was
> done." — the maintainer, issue #160

`index-rebuild.md` §0 says a segment adjudicates a backup, it does not supply
one, and "there is no rebuild-from-segments-alone". If every Postgres backup
is gone, the event bodies — `agent_type`, `task_ref`, `run_id`, every
`tool_call` and its digest — are gone with them. Nothing shipped here backed
Postgres up before this issue, and until #159's sibling Makefile change,
`innsegl-down` deleted it on every teardown.

**§0's own words are "losing the database loses convenience, not proof".**
That framing is correct about attribution (I5) and is the maintainer's to
amend; this runbook does not rewrite it. It is noted here because a backup
procedure written underneath a header that says "convenience" is easy to
under-invest in, and the point of §2 below is that this one still checks
itself before it is trusted.

## Run it

```bash
make innsegl-backup
```

It runs the backup service's image with the service's own arguments, once, so
it reads the sealed segments with the service's object-store credential and
writes where the service does: the `innsegl-backups` volume, copied to
`INNSEGL_BACKUP_HOST_DIR` (default `~/innsegl-backups`). Before #623 the target
passed arguments of its own, which replaced the service's, and every manual
backup was UNVERIFIED.

To check later that the service's backups are recent and copied off the container
runtime, run `make backup-freshness`. It reports the age of the last verified
backup and exits 1 if it is stale, missing, or its host copy failed. The service's
own healthcheck cannot see that.

or directly:

```bash
scripts/backup-ledger.sh --out ./backups
```

It needs the `innsegl-postgres` container from `make start` running, and
reaches it and the object store only through `docker exec` / `docker run
--network innsegl-objects` — the same no-published-port discipline
`deploy/compose/innsegl.yml` uses, so nothing here opens a new hole in the
stack's network segmentation.

Read `scripts/backup-ledger.sh`'s header comment for the full contract; the
short version:

1. `pg_dump` the whole `innsegl` schema from the running container.
2. Restore that dump into a private Postgres the run starts in its own work
   directory and stops at the end — never the ledger's server
   (`index-rebuild.md` §2.2) — this is what proves the dump restores, not
   merely that `pg_dump` exited `0`. The backup role needs no `CREATEDB`
   (RM-356, #604); the server tools (`initdb`, `pg_ctl`) must be on `PATH`.
3. Extract the restored `event_hash` column, in `chain_position` order.
   Before the dump, the ledger's highest position is read. The dump must reach
   it. A segment that ends above the dump was sealed after the dump was taken:
   it is compared over the positions the dump holds, and the report says so.
   It is not a mismatch (#777).
4. Fetch the sealed segments from object storage (or use `--segments DIR` for
   a directory already staged) and adjudicate the restored chain against them
   with `runbooks/verify-rebuilt-index.sh` — reused, not reimplemented, for
   the reason `verify-rebuilt-index.sh`'s own header gives: a second
   implementation of "does the index match the segments" is a second thing
   that can disagree with the first (doc 04 §5.4).

| Exit | Meaning |
|---|---|
| `0` | the dump was taken, restores, and matches every sealed segment it covers |
| `2` | the command line was not understood |
| `3` | the dump restores but **disagrees** with a sealed segment — an integrity incident, not a backup |
| `4` | the dump restores but **no sealed segments were available** to check it against — kept, unverified |
| `5` | a dump was produced and is **not usable** — empty, or it will not restore. The ledger answered |
| `6` | the **ledger could not be reached**, so no dump was attempted or none could be finished. Transient until shown otherwise |

`5` and `6` are split because they mean opposite things to whatever is
scheduling the backup. Nothing was learned about a dump that was never taken,
so `6` is worth retrying in seconds; `5` and `3` are findings about a dump that
exists, and a second attempt moments later just produces a second one. Which of
the two a mid-run failure was is decided by asking the ledger again, never by
reading the client's error text.

Every failing run also prints what is at risk — how long since the last dump
that actually verified, and how many events have been appended above it — and
leaves those two lines in `$INNSEGL_BACKUP_DIR/.exposure`. A run that succeeds
removes the file, so a stale number is never read as a current one.

## Three decisions, and why

**Where the dump goes.** A local path — `./backups` by default,
`$INNSEGL_BACKUP_DIR` to override — never a cloud upload this script performs
itself. Doc 05 §2 already specifies WORM object storage with a lock for
segments, and the issue names it as this dump's eventual home too, but
shipping upload credentials for a bucket this repository does not operate,
to a destination the maintainer has not chosen, is a bigger decision than a
backup script should make silently. Moving the file to WORM storage
afterwards is one `aws s3 cp`, regardless of which bucket is decided on.

**What is in the dump.** The whole `innsegl` schema, not a
`innsegl.events`/`innsegl.chain` extract. `index-rebuild.md` §4's restore path
loads a dump into a fresh database and expects the schema — the append-only
triggers, the chain-link trigger, the CHECK constraints — to come back with
it rather than be reapplied from migrations by hand, and it expects
`innsegl.idempotency` (migration 0002) too: without it a resumed MCP cannot
tell a retried request from a new one. The evidence lives in two tables; a
*usable* restore needs the whole schema that gives that evidence its meaning.
Sign-in state (`innsegl_auth`) is left out on purpose; `index-rebuild.md`
§4.0 says what to do about it after a restore.

**Whether the segments must be present.** Neither a silent pass nor a refusal
to take the backup. The dump is always written and kept — refusing to write
it because the object store happens to be unreachable would leave an operator
with nothing during exactly the outage this exists for — but it is not called
good either: exit `4`, and the words "UNVERIFIED", not "OK". §0's own
discipline is "the correct verb is *verify*, never assume"; a backup nobody
could check against the segments is exactly the case that discipline says to
say out loud rather than pass through quietly.

## Self-test

```bash
scripts/backup-ledger-selftest.sh
```

Boots one throwaway `postgres:16` container (the pin
`deploy/compose/innsegl.yml` uses), loads the fourteen committed golden
fixtures (`internal/event/testdata/fixtures/v1`) as real rows through the
real append-only and chain-link triggers, then runs `backup-ledger.sh`
against it four ways:

- **BAK-001** — a chain that matches the sealed segment is accepted (green).
- **BAK-002** — one event's stored hash does not match what was sealed; the
  backup is refused, and the message names the position (red — the
  acceptance criterion issue #160 asks for).
- **BAK-038** — a segment sealed after the dump was taken is compared over
  what the dump holds; the backup verifies.
- **BAK-039** (PROPOSED) — in the bucket a copy is filed under the year,
  month and day its name carries, and the top holds a plain note that says
  what the files are and how one is opened, and holds no credential.
- **BAK-003** — no sealed segments are available; the dump is kept but
  reported unverified, not silently passed.
- **BAK-004** — the container does not exist; the script fails closed rather
  than reporting success on nothing.

These four IDs are proposed, not in doc 07: the test catalogue is normative
and is not edited from here, the same position `verify-rebuilt-index.md`
takes for SEG-007.

Not wired into CI — `.github/` is owned elsewhere. Run it by hand after
changing either script.

## What this does not do

- Does not schedule itself. `make innsegl-backup` is a manual or
  cron-invoked command; nothing here adds a scheduled job.
- Uploads only when a bucket is configured, and only encrypted (below).

## What is kept

A run that verifies keeps the newest 14 verified backups (`--keep N`,
`INNSEGL_BACKUP_KEEP`) and removes older ones, under `--out` and under
`--copy-to`. A backup that mismatched stays until a person removes it: it
is the evidence of an integrity incident. `--keep 0` removes nothing.

## The copy outside the host

Set up once (ADR-0094, ADR-0095; settings in
`reference/ledger-and-segments.md`):

1. Away from the host, make the key pair: `age-keygen -o innsegl-backup.key`.
   Keep that file in two places, neither of them the host. The line it
   prints, `age1...`, is the recipient.
2. On the host, put the endpoint, the bucket and the recipient in
   `deploy/compose/.env`, and the bucket's credentials in
   `.remote-credentials` in the backup host folder, mode 0600.
3. Update the stack. The next verified backup is queued, and the uploader
   puts it in the bucket within a minute; `make backup-freshness` shows
   `remote copy`.

When `remote copy` is not ok:

| It says | Look at |
|---|---|
| `COPY FAILED` | the reason on the line, and when the uploader tries again: it retries by itself, at most 15 minutes apart, so the failure shown is as old as its last attempt. "its retry is overdue" means the uploader is not running. `docker logs innsegl-backup-upload` has each attempt, `docker logs innsegl-backup-egress` each connection it passed or refused |
| `NOT UPLOADED` | whether `innsegl-backup-upload` is running |
| `BEHIND` | the same two logs: an older backup is in the bucket and the newest is not |

The gate allows the host of `INNSEGL_BACKUP_REMOTE_ENDPOINT` and nothing
else. A refused connection in its log names the host that was asked for.

In the bucket a copy is under the day it was taken, UTC:
`2026/12/21/innsegl-20261221T205234Z.dump.age` and, beside it, its report
`...dump.verify.txt.age`. `README.txt` at the top says the same to someone
who has only the bucket. A copy put before this layout stays at the top.

To restore from the bucket: fetch `<yyyy>/<mm>/<dd>/innsegl-<stamp>.dump.age`, then
`age -d -i innsegl-backup.key -o innsegl-<stamp>.dump innsegl-<stamp>.dump.age`,
then restore the dump as any other (`runbooks/index-rebuild.md` §4).
- Does not touch the sealed segments. Fetching them is read-only, the same
  `aws s3 cp` `index-rebuild.md` §6.1 documents by hand.
- Does not replace `index-rebuild.md`. That runbook is still what an operator
  reads to restore this dump during an incident; this one is what produces a
  dump worth restoring.
