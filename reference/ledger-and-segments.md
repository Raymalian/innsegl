# Ledger, segments and sealing

## Purpose

The ledger is one append-only hash chain of events in Postgres (ADR-0005).
The sealer cuts it into segments, writes each to a write-once object store
and anchors it in the transparency log (ADR-0006, ADR-0009). The canary
proves the store refuses deletion; the sealer runs it on a schedule (doc 05
§2), and `innsegl status` shows the last result as `worm canary`. A backup is checked against the sealed
segments before it counts.

## Commands

```
innsegl seal [flags]
innsegl canary [flags]
innsegl migrate-schema [-dsn DSN] [-from VERSION]
innsegl ledger <lease|freeze|thaw> [-dsn DSN] [flags]
make innsegl-ledger-lease
make innsegl-freeze REASON=<why>
make innsegl-thaw
make innsegl-canary
make innsegl-backup
make backup-freshness
make innsegl-verify
```

- `innsegl seal` runs continuously; `-once` runs one cycle. Run it single-active.
- `innsegl canary` tries to delete a probe object and must be refused (SEG-005).
- With `-canary-interval` set, `innsegl seal` also runs that canary from its
  loop, once per interval, and records each run in `-canary-status-file`.
  `-once` never runs it. The probe takes the bucket's default retention.
  Before each run it deletes earlier probes whose retention has passed, so
  the probe prefix holds about one probe per interval inside that window.
- `innsegl migrate-schema` appends one `schema_migrated` event naming where
  the chain starts writing schema_version `5` (ADR-0080). Pass `-from 4` on a
  chain that was writing schema 4. The cutover is found from the chain, so it
  is right even when the upgraded core started first. Running it twice
  appends nothing the second time.
- `make innsegl-canary` runs the canary in its container (profile `canary`).
- `innsegl ledger lease` says which core holds the writer lease and whether
  the ledger is frozen. `freeze -reason WHY` freezes it; `thaw` ends the
  freeze. `make innsegl-ledger-lease`, `make innsegl-freeze` and `make
  innsegl-thaw` run them in `innsegl-core` with its own ledger
  credential (RM-326).

`innsegl ledger -h`:

```
usage: innsegl ledger <lease|freeze|thaw> [-dsn DSN] [flags]

  lease    say who holds the writer lease and whether the ledger is frozen
  freeze   freeze the ledger: every append is refused, and no core serves it,
           until it is thawed. -reason is required
  thaw     end a freeze

The ledger connection is -dsn or $INNSEGL_LEDGER_DSN.
```

### One writer, and the freeze

One core writes a ledger at a time. A core is `innsegl serve` with
companions (`-also`: seal, reconcile, reap, gateway), which are
single-active; the compose stack runs one. It checks its database role
first, so a refused role fails at once, then takes the writer lease (table
`innsegl.writer_lease`, migration 0021) before it opens anything, and renews
it every third of `-writer-lease-ttl`. A second core against the same
database logs `waiting for the writer lease` with the holder, and waits. A
core that loses the lease stops (exit 8) and starts again, waiting its turn.
A core that stops cleanly releases the lease. Each holder also keeps a
database session holding an advisory lock; a core killed without releasing
loses that session at once, and the next core takes over within about a
quarter second. Only a holder whose host vanished holds the next one up for
the TTL. While a core holds the lease, the database refuses an append from
a connection that names another writer (SQLSTATE `IN008`). A replica with no
companions (doc 05 §2's N MCP replicas) takes no lease and serves beside the
core. One-shot commands such as `innsegl retire` name no writer and append
through the same serialized path.

A frozen ledger refuses every append in the database itself (SQLSTATE
`IN007`), whatever program asks. A core started on it logs `the ledger is
frozen` with the reason, does not serve or run its loops, and waits for a
thaw. Freezing also ends the current holding. The mark is in the database,
so a copy taken after the freeze is frozen too.

Moving a deployment: `make innsegl-freeze REASON=...` on the old host, stop
it, export, import on the new host and start it. The new core waits, frozen.
Check the copy, then `make innsegl-thaw` on the new host only. The old host
stays frozen, so it never writes again.
- `make innsegl-backup` runs `pg_dump`, restores it into a private
  Postgres it starts itself (the backup role has no `CREATEDB`, RM-356)
  and checks it against the sealed segments before keeping it. It runs the
  backup service's image with the service's own `command`, once
  (`INNSEGL_BACKUP_ONCE=1`), so it reads the segments with the object-store
  credential the scheduled run uses (BAK-040, #623).
- `make backup-freshness` reports the age of the last verified backup and
  whether its host copy landed.
- `make innsegl-verify` asks Postgres and the object store what this
  deployment's credentials can actually do (append-only role, object-lock scope).

## Settings

`innsegl seal` (defaults in brackets):

| Flag | Variable | Meaning |
|---|---|---|
| `-dsn` | `INNSEGL_LEDGER_DSN` | ledger connection |
| `-segment-events` | `INNSEGL_SEAL_SEGMENT_EVENTS` | events per segment [`1000`] |
| `-max-segment-age` | `INNSEGL_SEAL_MAX_SEGMENT_AGE` | seal a partial segment after this wait [`10m`] |
| `-interval` | `INNSEGL_SEAL_INTERVAL` | between cycles [`1m`] |
| `-scan-window` | `INNSEGL_SEAL_SCAN_WINDOW` | survey page and unanchored retry depth [`5000`] |
| `-anchor-attempts` | `INNSEGL_ANCHOR_ATTEMPTS` | submissions before the alert [`5`] |
| `-anchor-bound` | `INNSEGL_ANCHOR_BOUND` | anchoring lag before amber [`15m`] |
| `-anchor-key` | `INNSEGL_ANCHOR_KEY` | EC key that signs submissions; empty is ephemeral |
| `-rekor-url` | `INNSEGL_REKOR_URL` | transparency log |
| `-endpoint`, `-bucket`, `-prefix`, `-region` | `INNSEGL_OBJECT_STORE_*` | object store |
| `-access-key`, `-secret-key` | `INNSEGL_OBJECT_STORE_ACCESS_KEY`, `INNSEGL_OBJECT_STORE_SECRET_KEY` or `INNSEGL_OBJECT_STORE_SECRET_KEY_FILE` (the stack sets the file; [service-credentials.md](service-credentials.md)) | store credential |
| `-mode`, `-retention` | `INNSEGL_OBJECT_STORE_RETENTION_MODE`, `INNSEGL_OBJECT_STORE_RETENTION` | object lock [`COMPLIANCE`, `0` = bucket default] |
| `-tls`, `-timeout` | `INNSEGL_OBJECT_STORE_TLS`, `INNSEGL_OBJECT_STORE_TIMEOUT` | [`true`, `1m`] |
| `-once`, `-json`, `-quiet` | | one cycle; JSON; quiet when idle |
| `-canary-interval` | `INNSEGL_CANARY_INTERVAL` | run the deletion canary this often; `0` is off [`0`; compose `24h`] |
| `-canary-status-file` | `INNSEGL_CANARY_STATUS_FILE` | where each run is recorded [compose `/run/innsegl/canary/worm-canary.json`] |
| `-canary-probe-retention` | `INNSEGL_CANARY_PROBE_RETENTION` | the probe's retention; `0` uses `-retention` [`0`]. Leave it `0` with the scoped identity: it may not set a retention, so the store refuses the probe |
| `-canary-min-bucket-retention` | `INNSEGL_CANARY_MIN_BUCKET_RETENTION` | required bucket default retention; `0` does not check [`0`] |

`innsegl serve` takes `-writer-lease-ttl` (`INNSEGL_WRITER_LEASE_TTL`):
how long the writer lease lasts unrenewed [`15s`].

`innsegl canary` takes the same object-store flags plus
`-min-bucket-retention` (`INNSEGL_CANARY_MIN_BUCKET_RETENTION`) and
`-probe-retention` (`INNSEGL_CANARY_PROBE_RETENTION`).

Compose defaults: bucket `innsegl-segments`, prefix `segments/`. Backup
service: `INNSEGL_BACKUP_INTERVAL` [`86400` s], `INNSEGL_BACKUP_WINDOW`
[`172800` s], `INNSEGL_BACKUP_RETRY` [`60`], `INNSEGL_BACKUP_RETRY_MAX`
[`900`], `INNSEGL_BACKUP_HOST_DIR` [`~/innsegl-backups`], `INNSEGL_BACKUP_KEEP` [`14`].
`make innsegl-backup` writes where the service does: the `innsegl-backups`
volume, with a copy in `INNSEGL_BACKUP_HOST_DIR`.

After a backup that verifies, the newest `INNSEGL_BACKUP_KEEP` verified
backups stay, in the volume and in the host folder, and older ones are
removed with their reports. An unverified backup older than every one kept
is removed too. A backup that mismatched is never removed, and neither is
one whose report records no verdict (taken before the verdict was recorded).
`0` removes nothing. A run that does not verify removes nothing.

An encrypted copy outside the host (ADR-0094, ADR-0095), off unless set in
`deploy/compose/.env`:

| Setting | What |
|---|---|
| `INNSEGL_BACKUP_REMOTE_ENDPOINT` | the S3 endpoint URL of the bucket. Its host and port are the one address the egress gate allows |
| `INNSEGL_BACKUP_REMOTE_BUCKET` | the bucket |
| `INNSEGL_BACKUP_REMOTE_RECIPIENT` | the age public key each copy is encrypted to. Its private key is kept off the host |
| `INNSEGL_BACKUP_REMOTE_REGION` | the region the client signs for [`auto`] |
| `<INNSEGL_BACKUP_HOST_DIR>/.remote-credentials` | an AWS shared-credentials file for the bucket, mode 0600 |

Three services carry it:

| Service | Does | Reaches |
|---|---|---|
| `innsegl-backup` | encrypts each verified dump and its report into the outbox as `<name>.age` | the ledger and the object store; nothing outside the host |
| `innsegl-backup-upload` | reads the outbox, read-only, and puts each file in the bucket; a pass a minute | the egress gate only |
| `innsegl-backup-egress` | a proxy that passes a connection to the endpoint's host and port and refuses and logs every other | outside the host |

Nothing is queued or uploaded unencrypted, and the host removes nothing from
the bucket: how long a copy stays is the bucket's own rule. A file that is in
the bucket leaves the outbox on the next backup run. `make backup-freshness`
reports a copy that is queued, failed, not uploaded or behind.

In the bucket a copy is filed under the day its name carries, and keeps its
name: `2026/12/21/innsegl-20261221T205234Z.dump.age`. The top holds
`README.txt`, a plain note the uploader puts: what the files are, how the
time in a name reads, and how one is opened. It holds no key, no credential
and no host name (ADR-0097).

```
scripts/backup-upload.sh --outbox DIR --state DIR [--endpoint URL]
                         [--bucket NAME] [--credentials FILE]
                         [--every SECONDS]
scripts/backup-egress.sh [--endpoint URL] [--port N] [--print]
```

## Files, volumes, containers

| Item | Holds |
|---|---|
| `innsegl-postgres` | the ledger database |
| table `innsegl.writer_lease` | the writer lease and the freeze; one row, outside the chain |
| tables `innsegl.run_index`, `innsegl.run_index_mark` | the stored run index and the chain position it is folded through (ADR-0103). A cache of the chain, outside it: not hashed, sealed or anchored. Written only by the function `innsegl.fold_run_index()`, which `innsegl-core` runs every 5 seconds. Readers use `innsegl.run_facts()`, which adds the events since the mark, so an answer is exact whether or not a fold has run |
| trust volume `<prefix>-ledger-data` | the chain and every event body |
| `innsegl-db-init` | migrations and database roles (`deploy/compose/innsegl/db-init.sh`) |
| `innsegl-s3`, `innsegl-object-init`, `innsegl-s3-identities` | the object store, its bucket and identities |
| volumes `innsegl-object-data`, `innsegl-object-filer-data`, `innsegl-s3-identities` | object store data |
| `innsegl-sealer` | the sealer as its own container (profile `separate`); default runs it in `innsegl-core` |
| `innsegl-canary` | the canary on demand (profile `canary`) |
| volume `innsegl-canary-status` | the scheduled canary's last result; written by whichever container runs the sealer, read by `innsegl-core` |
| volume `innsegl-deployed` | the commit the deployment was last updated to; written by `make update`, read by `innsegl-core` for `innsegl status` |
| `innsegl-backup`, volume `innsegl-backups` | scheduled ledger backup |
| host folder `~/innsegl-backups` (`INNSEGL_BACKUP_HOST_DIR`) | a copy of each verified backup. Made by `make start` and `make update` as the user running them; if it exists and that user cannot write it, both print a `WARNING` with the `chown` that fixes it, and the stack starts all the same |
| `innsegl-backup-upload`, `innsegl-backup-egress` | the uploader of the encrypted copy and its egress gate (ADR-0095) |
| volume `innsegl-backup-outbox` | encrypted dumps waiting for the bucket; written by `innsegl-backup`, read by `innsegl-backup-upload` |
| volume `innsegl-backup-upload-state` | what the uploader has put, and its verdict; written by `innsegl-backup-upload`, read by `innsegl-backup` |
| networks `innsegl-backup-upload` (internal), `innsegl-backup-egress` | the uploader's only network, and the gate's way out |
| `migrations/` | SQL migrations, embedded by `migrations/migrations.go` |

## Exit codes and error classes

| Command | Code | Meaning |
|---|---|---|
| `seal` | 9 | UNANCHORED: sealed and stored, no log entry |
| `seal` | 10 | INCONCLUSIVE: the cycle could not run |
| `canary` | 3 | the store permits deletion; fail the deploy |
| `canary` | 4 | the canary could not run; fails closed |

A failed scheduled run does not change the sealer's exit status. It is logged
(`innsegl seal: worm canary: FAILED - <checks>`), and the core's `/readyz`
lists it under `reports` without turning not-ready. `innsegl status` then shows
`worm canary DOWN`, with the failing check or `stale`, and exits 1. Stale
means no run in twice the interval.
| `migrate-schema` | 5 | the chain mixes versions, or the attestation landed wrong; stop the old writers |
| `migrate-schema` | 6 | the ledger could not be opened, read or appended to |
| `ledger` | 2 | usage: no subcommand, no `-dsn`, `freeze` without `-reason` |
| `ledger` | 32 | the ledger could not be reached or read |
| `serve` | 8 | the writer lease was lost; the core starts again and waits |
| `backup-freshness.sh` | 1 | stale, missing or no host copy; a remote copy that failed, is behind, or stayed queued |
| `backup-upload.sh` | 1 | something queued could not be put; it is tried again |
| `backup-upload.sh`, `backup-egress.sh` | 2 | usage; for the gate, an endpoint that is not `http(s)://host[:port]` |

## Tests

- `internal/ledger/*_test.go` (LED-001 to LED-045, HAR-001, ALR-001, ALR-005)
- `internal/segment/*_test.go` (SEG-001 to SEG-006, HAR-010, OPS-029)
- `cmd/innsegl/seal_test.go`, `sealengine_test.go` (SEG-001, SEG-007 to SEG-013)
- `cmd/innsegl/canary_test.go` (SEG-005, OPS-029, HAR-009)
- `internal/segment/canaryschedule_test.go`, `cmd/innsegl/sealcanary_test.go`
  (SEG-014 to SEG-016, OPS-172, PROPOSED), `internal/mcp/healthreport_test.go` (OPS-172),
  `test/deploy/scheduledcanary_test.go` (OPS-173, PROPOSED)
- `cmd/innsegl/migrateschema_test.go` (LED-035, LED-036)
- `internal/ledger/runindex_test.go` (LED-050, LED-051, PROPOSED), `internal/api/runindex_test.go`
  (API-042 to API-045, PROPOSED), `cmd/innsegl/runindexfold_test.go` (OPS-254, PROPOSED),
  `test/deploy/ledgerdb/runindexupdate_test.go` (OPS-255, PROPOSED)
- `internal/ledger/lease_test.go` (LED-047, LED-048), `cmd/innsegl/writerlease_test.go` (OPS-182)
- `internal/event/*_test.go` (SER-001 to SER-026)
- `test/deploy/ledgerdb/appendonlyrole_test.go` (OPS-009, OPS-010), `backuprole_test.go` (OPS-212)
- `test/deploy/objectstore/objectscope_test.go` (OPS-025 to OPS-030),
  `filerisolation_test.go`; `test/deploy/objectoneprocess_test.go`
- `scripts/backup-ledger-selftest.sh` (BAK-001 to BAK-008, BAK-014, BAK-015, OPS-213, CLI-040),
  `scripts/backup-service-selftest.sh` (BAK-009 to BAK-013)
- `runbooks/verify-rebuilt-index-selftest.sh` (SEG-006)

## Decisions

- [ADR-0005](../docs/adr/0005-one-chain-per-database.md) one chain per database
- [ADR-0006](../docs/adr/0006-segment-object-format-and-content-addressed-segment-id.md) segment format
- [ADR-0008](../docs/adr/0008-worm-canary-proves-refusal-by-attempting-deletion.md) WORM canary
- [ADR-0009](../docs/adr/0009-anchor-a-segment-as-a-signed-hashedrekord-entry.md) anchoring
- [ADR-0033](../docs/adr/0033-append-the-intent-before-the-credential-is-spent-and-derive-a-ledger-key-per-phase.md) intent before credential
- [ADR-0050](../docs/adr/0050-prune-the-hot-tier-without-deleting-a-row.md) hot tier pruning
- [ADR-0061](../docs/adr/0061-schema-version-4-records-forks-agent-messages-and-workspace-trees.md) schema version 4
- [ADR-0103](../docs/adr/0103-the-runs-table-reads-a-stored-fold-of-the-chain.md) the stored run index

## Runbooks

- [backup-ledger.md](../runbooks/backup-ledger.md)
- [index-rebuild.md](../runbooks/index-rebuild.md)
- [object-store-worm.md](../runbooks/object-store-worm.md)
