<!-- SPDX-License-Identifier: Apache-2.0 -->

# `innsegl.yml` — the components this project *is*

`spire.yml` and `sigstore.yml` are Innsegl's **dependencies**. This is Innsegl:
doc 05 §1's other seven rows, none of which existed as a compose service before
[#109](https://github.com/Raymalian/innsegl/issues/109).

| doc 05 §1 row | here | notes |
|---|---|---|
| `postgres` | service | ledger hot tier, volume-backed, **publishes no host port** |
| object storage | `innsegl-s3` | **one process** (#451): master, volume server, Filer and the S3 gateway. Only the S3 layer enforces object lock, and only its port is reachable; every other listener binds the container's loopback. Buckets get object lock **on at creation**, COMPLIANCE mode |
| `innsegl-core` | service | attested through the Workload API; append-only DB role. Runs the seal, reconcile and reap loops by default (ADR-0056) |
| `innsegl-reconciler` | loop in `innsegl-core`; service, `--profile separate` | same binary, `reconcile` |
| `innsegl-sealer` | loop in `innsegl-core`; service, `--profile separate` | same binary, `seal` |
| `innsegl-dashboard` | `innsegl-api` | one service since #475: `innsegl api` serves the built UI, the query API and the proof BFF on one origin, and terminates the dashboard's TLS with the certificate the core writes (ADR-0066). It runs its own image — the runtime plus the UI — so a UI change restarts it alone. The row's "No write credentials mounted" holds: the read-only role it reads with cannot write |
| `demo-agent` | service, `--profile demo` | a curl client of the deprecated MCP wire surface (ADR-0077); runs to completion. Removed with the wire at the next major release |

## Repositories come from the mirror

The core reads a repository only from its per-repository mirror
(`innsegl-mirror`, [ADR-0065](../../../docs/adr/0065-a-per-repository-mirror-on-the-core-is-the-evidence-store.md)).
Connected machines push to it. No service mounts a folder of the host's
projects, and nothing lists repositories at deploy time.

| service | mirror mount |
|---|---|
| `innsegl-core` | read-write: it receives the pushes |
| `innsegl-api` | read-only: proof, run page, account page |
| `innsegl-reconciler` (`--profile separate`) | read-only |

A repository no machine has pushed yet is answered "not held yet". It is not
a verdict about the commit. The next push may carry it.

The hosted core takes no workspace snapshots. No client's working tree is on
its disk, so there is nothing true to snapshot
([ADR-0060](../../../docs/adr/0060-the-gateway-runs-inside-the-one-innsegl-process.md),
decision 5 as amended).

Five services here are not doc 05 §1 rows. `innsegl-db-init`,
`innsegl-object-init`, `innsegl-identity-init` and `innsegl-s3-identities` are
one-shots that exist for the same reason `spire-bootstrap` does — something has
to run once, before anything else. `innsegl-canary` (`--profile canary`) is doc 05 §2's requirement
that SEG-005's deletion check "runs as a scheduled job in production, not only
at deploy".

---

## This deployment's pseudonymisation secret

**This is the part of #124 that is a privacy control rather than plumbing.**

`innsegl serve` defaults to `-identity-mode pseudonymous`, and in that mode
`internal/identity` refuses to start without a deployment secret of at least
16 bytes. #119 introduced that refusal deliberately — #116 chose it over a
silent fall back to literal values, which would have read as "private" while
every ticket reference went into Rekor — and this file was not updated to
supply one, so `innsegl-core` crashlooped on a clean `up`.

The fix is not a constant in `innsegl.yml`, and that is the whole of the
reasoning. A pseudonym is `HMAC(deployment_secret, field ‖ ":" ‖ value)`, so a
secret shipped in this repository would give **every deployment the same
pseudonyms**: `a7f3c91b` would mean one particular ticket reference in every
installation, and anyone who resolved one mapping — by registering one run
against their own copy of this stack — would hold it for everybody else's. That
is worse than not pseudonymising at all, because it looks private and is not.

| | |
|---|---|
| [`identity-init.sh`](identity-init.sh) | `openssl rand -hex 32` into the `innsegl-identity-secret` volume, **only if absent**; `network_mode: none`, `read_only: true`, the only rw mount of that volume anywhere |
| `innsegl-core` | gates on its completion and reads the file through `INNSEGL_IDENTITY_SECRET_FILE`, mounted read-only |

An existing secret is left alone, because pseudonyms must be stable: `down -v`
is the only rotation, exactly as for the Fulcio CA and the Rekor log key.
ADR-0041 records that a rotation is survivable — resolution goes through the
ledger's `run_registered` row and never through this key, so no history is
orphaned — but a secret regenerated under a live run would derive a *second*
SPIFFE ID for a run id SPIRE already holds an entry for.

The path is read from a file rather than a value because compose can mount a
volume and cannot read one into an environment variable; that is
`INNSEGL_CORE_SVID_FILE`'s convention, joined rather than re-invented. Supplying
both `INNSEGL_IDENTITY_SECRET` and `INNSEGL_IDENTITY_SECRET_FILE` is refused
rather than resolved in favour of one.

---

## The append-only database role

**This is the part of #109 that is a security control rather than plumbing.**

doc 05 §1 requires the MCP to run under a database role that can append and
cannot delete. Nothing created one, so the reference stack ran the MCP as the
database owner and `innsegl serve` printed `DATABASE ROLE IS OVER-PRIVILEGED`
on an adopter's first contact with the system.

Three files, and the split matters:

| | |
|---|---|
| [`appendonly.sql`](appendonly.sql) | the GRANTs and REVOKEs, on one page |
| [`db-init.sh`](db-init.sh) | migrates as the owner, creates the role, applies the grants, then runs the check below |
| [`verify-role.sh`](verify-role.sh) | **connects as the role and asks the server what it can actually do** |

`internal/api/readonly.go` is the model and states the reason plainly:

> The assertion matters more than the provisioning. A role is provisioned once
> and then lives in somebody's deployment; a later `GRANT` by an operator who
> wanted to "just fix one thing" is invisible to any amount of code review.

So `db-init.sh` does not exit 0 on "the GRANTs ran". It exits 0 on "the server
says this credential cannot delete", and `innsegl-core` gates on its completion.
`innsegl serve` then runs with `-require-append-only-role`, so the server
*refuses to start* rather than warning — the flag existed already and was
defaulted off precisely because nothing created the role.

### Why the check reads SQLSTATEs and not exit codes

MEASURED on `postgres:16`, against the shipped migrations:

| role | statement | result |
|---|---|---|
| `innsegl_appender` | `UPDATE innsegl.events` | `42501` permission denied — **the ACL** |
| `innsegl_appender` | `DELETE FROM innsegl.events` | `42501` permission denied — **the ACL** |
| `innsegl_appender` | `TRUNCATE innsegl.events` | `42501` permission denied — **the ACL** |
| owner (`innsegl`) | `UPDATE innsegl.events` | `IN001` — the append-only **trigger** |
| owner (`innsegl`) | `DELETE FROM innsegl.events` | `IN001` — the append-only **trigger** |
| owner (`innsegl`) | `TRUNCATE innsegl.events` | `IN001` — the append-only **trigger** |

Both roles are refused. Only one is refused **by privilege**. A check that
asked "did the statement fail?" would pass the database owner — the exact
credential #109 is about — because migration 0001's trigger refuses it too. So
only `42501` (insufficient_privilege) and `25006` (read_only_sql_transaction)
count as refusals here; anything else, **including success**, means the ACL let
the statement through.

`OPS-010` proves the check bites: it grants `DELETE ON innsegl.events` to the
role — the exact "just fix one thing" — and requires `verify-role.sh` to fail
and to name `DELETE`.

Run it against a live stack at any time. It writes nothing; every probe is
rolled back:

```sh
make innsegl-verify
```

### What the role may do

| table | privileges | why |
|---|---|---|
| `innsegl.events` | `SELECT, INSERT` | I4 admits no other verb on the chain |
| `innsegl.chain` | `SELECT` | written once, by migration 0001 |
| `innsegl.idempotency` | `SELECT, INSERT, UPDATE` | IP §6.6's claim is taken, leased, then completed — not append-only, and never `TRUNCATE` |
| `innsegl.schema_migrations` | `SELECT` | readable for debugging; the stack migrates as the owner |

Plus `ALTER DEFAULT PRIVILEGES`, so a table added by a **later** migration
arrives append-only too, rather than inheriting whatever the owner's defaults
happened to be.

---

## The other database role: `innsegl_reader`

doc 05 §1's dashboard row ends "No write credentials mounted — enforced by
giving it a read-only DB role". That role is `innsegl_reader`, and
`innsegl-api` is the only thing that connects as it.

Its grants are **`internal/api/readonly.sql`** — not a copy of them.
`innsegl.yml` mounts that file into `innsegl-db-init` exactly as it mounts
`migrations/`, and for the same reason: `api.EnsureReadOnlyRole` `go:embed`s
it, and `innsegl api` probes the credential against what it produced before it
will serve a request. A second set of GRANTs under `deploy/` would be a
read-only posture that could drift from the one the API measures against, and
the failure mode of that drift is an `innsegl-api` that exits **13 WRITABLE**
in a stack whose own bootstrap reported the role fine. `db-init.sh` translates
Go's two `fmt` verbs into psql's `:"role"` and `:"db"` on the way in, and
refuses loudly if the file ever grows a third.

Then it asks the server, exactly as it does for the appender:
`verify-reader-role.sh` connects **as** `innsegl_reader` and attempts every
write `api.Open` attempts, plus the I4 verbs. MEASURED on postgres:16:

| role | statement | result |
|---|---|---|
| `innsegl_reader` | `INSERT INTO innsegl.events` | ERROR **42501** permission denied (the ACL) |
| `innsegl_reader` | `UPDATE innsegl.events` | ERROR **42501** permission denied (the ACL) |
| `innsegl_reader` | `DELETE FROM innsegl.events` | ERROR **42501** permission denied (the ACL) |
| owner | `INSERT INTO innsegl.events` | ERROR **IN002** the chain-link trigger |
| owner | `UPDATE innsegl.events` | ERROR **IN001** the append-only trigger |
| owner | `DELETE FROM innsegl.events` | ERROR **IN001** the append-only trigger |

Both are refused; only one is refused **by privilege**. A check that asked "did
the write fail?" would pass the database owner — the credential the gate exists
to catch. So `42501` and `25006` are the only refusals that count, and anything
else, success included, means the ACL let the statement through. `innsegl api`
uses the same rule, and it has no flag to switch the check off.

Ask a running stack yourself:

```bash
docker compose -f deploy/compose/innsegl.yml exec innsegl-api \
  wget -q -O- http://127.0.0.1:8082/api/v1/health
```

The body is the report `api.Open` measured — role, `superuser`,
`default_transaction_read_only`, and every probe with its SQLSTATE. "No write
credentials mounted" is a fact you read back rather than a claim in a README.

---

## A third database role: `innsegl_authwriter`

RM-260/RM-261 (ADR-0062) put the dashboard and the read API behind a passkey
session. Reading the ledger still goes through `innsegl_reader`, unchanged;
signing in is a *separate* credential, on a *separate* pool inside the same
`innsegl-api` process, so that a session lookup can never widen what the
reader is allowed to do.

Its grants are **`internal/api/authwriter.sql`** — mounted the same way
`readonly.sql` is, for the same reason: `api.EnsureAuthWriterRole` `go:embed`s
it, and `innsegl api` probes this credential too, at every start-up, before it
will serve a request. The grant is the *opposite* shape from the reader's:
full read/write on `innsegl_auth` (users, passkeys, sessions, auth events,
one-time enrolment codes, pending WebAuthn ceremonies), and nothing at all on
`innsegl` — no `SELECT`, even. `verify-authwriter-role.sh` asks the server
both halves, the same way `verify-reader-role.sh` does for the other role.

## A fourth database role: `innsegl_resolver`

ADR-0044's 2026-10-03 amendment (RM-330, #506) lets the dashboard resolve an
alert, or every open alert in a group, after a fresh passkey ceremony. The
write goes through its own credential, on its own pool inside `innsegl-api`:
`innsegl_resolver` may insert a row into `innsegl.alert_resolutions` and read
whether an event is an alert. Nothing else — no update or delete of a
resolution, no other ledger table, nothing in `innsegl_auth`.

Its grants are **`internal/api/resolver.sql`**, mounted the same way as the
other two. `api.AssertResolverScope` probes the credential at every start-up
and refuses one that can do more; `verify-resolver-role.sh` asks the server
the same questions when `db-init` provisions it.

`INNSEGL_API_RESOLVER_DSN` is optional. Without it the resolve routes answer
503, and the dashboard says that resolving an alert needs the resolver role
configured on the API.

## Enrolling the first operator

Nobody can open the dashboard until one account exists. ADR-0062's amendment
(2026-10-01, #445): the first account comes from a one-time **setup link**,
`scripts/setup-link.sh`, which `make start` and `install.sh` each print
automatically once the stack answers — nothing to run by hand on the
ordinary path.

1. Bring the stack up (`make start`, or `install.sh`). Once `innsegl-api`
   answers, the setup link is printed:

   ```
   No account exists yet. Open this link once to create it:
     http://localhost:8082/setup?code=<code>
   ```

   `localhost`, not `127.0.0.1`: a WebAuthn relying-party ID must be a
   domain, and `localhost` is the one this reference deployment is
   configured for (`$INNSEGL_API_RP_ID`, `$INNSEGL_API_RP_ORIGIN`). The code
   is single-use and short-lived (fifteen minutes by default) — the same
   one-time code `innsegl admin-credential enrol-code` has always minted,
   carried in the link rather than typed separately.
2. Open the link. It asks for a name and a passkey, creates the account, and
   shows **ten recovery codes once** — copy or download them before leaving
   the page; there is no second look. The dashboard signs in immediately.
3. Every session after this one is the ordinary "one passkey button"
   sign-in page, with "Use a recovery code" beside it for when the
   passkey is not reachable.

**If nothing was printed** — a redeploy that raced the stack's own
start-up, or the link scrolled past — run it again once the stack is up:

```bash
scripts/setup-link.sh
```

It asks the API first (`GET /api/v1/auth/setup`) and prints nothing at all
once an account exists; it is safe to run at any time, on any boot.

**Minting the code directly**, the way `scripts/setup-link.sh` does it
internally, from a trusted host holding the auth-writer DSN:

```bash
docker exec innsegl-api \
  sh -c 'innsegl admin-credential enrol-code -dsn "$INNSEGL_API_AUTH_DSN"'
```

The single quotes matter: `$INNSEGL_API_AUTH_DSN` is set inside the
container, not on the host, so it must be expanded there. The code is
printed to stdout and nowhere else.

**Losing every passkey afterward** does not reopen this door — ADR-0062's
amendment replaced that with the account's own recovery codes instead: "Use
a recovery code" on the sign-in page, which signs in once and leads straight
to the account page to add a new passkey. Regenerating recovery codes (from
the account page) voids every earlier one.

## What used to be here

**Authentication.** Before ADR-0062, neither the dashboard nor
`innsegl-api` authenticated anybody, and `innsegl api --help` said so; doc 05
§3's Cloudflare Access (RM-062, #70) remains a *second*, independent door in
front of this one, not a replacement for it — the dashboard still publishes on
loopback unless `INNSEGL_BIND` says otherwise.

What was, and still is, enforced independently of the session: the credential
`innsegl-api` reads the ledger with **cannot write**, whoever reaches it. See
"The other database role" above.

---

## The object store's scoped identity

**#228, and #227 changed how it is expressed.** Everything above about the
database roles is an argument about the object store too, and until #228 the
object store did not have it: the compose file gave `innsegl-sealer` and
`innsegl-canary` the same value it gave the server as its root credential, so
the sealer ran as the store's root account for the whole life of the
deployment.

Three files, and the split is the same one the database roles use:

| | |
|---|---|
| [`s3-identities.sh`](s3-identities.sh) | writes the gateway's identity file — the root identity, and the scoped one the sealer and the canary run as |
| [`object-init.sh`](object-init.sh) | creates the locked bucket **as root**, sets the default rule, and reads the whole configuration back off the server |
| [`verify-object-scope.sh`](verify-object-scope.sh) | **connects as the scoped identity and asks the server what it can actually do** |

### The narrowing is a withheld permission and a key prefix

Up to 4.46 the store's permission model had **no separate action for setting a
bucket's object-lock configuration**: measured, an identity granted a
bucket-wide `Write` could set it, and could therefore downgrade the default rule
from `COMPLIANCE` to `GOVERNANCE`. Since 4.48 (#451) that call has its own
action, `PutBucketObjectLockConfiguration`, and the scoped identity is not
granted it, so the refusal is by name.

The prefix-scoped grants stay, because they do a second job the named action
does not: they bound where the sealer may write. The scoped identity holds:

```
Read:<bucket>                        List:<bucket>
Write:<bucket>/segments/*            Write:<bucket>/innsegl-worm-canary/*
```

and measured against the running server, it may and may not:

| attempt | |
|---|---|
| `GetObjectLockConfiguration` | **allowed** — SEG-005's canary reads it every run |
| `PutObject` under either prefix | **allowed** — the sealer's whole job, and the canary's probe |
| `PutObject` anywhere else | refused |
| `PutObjectLockConfiguration` | refused |
| `CreateBucket`, `DeleteBucket` | refused |
| `PutBucketVersioning` | refused |
| `PutBucketPolicy`, `PutBucketLifecycle` | refused |
| `PutObjectRetention` | refused |
| `DeleteObjectVersion` with a governance bypass | refused |

All with `AccessDenied`, and the whole eight-check canary passes on it. The
grant this replaced could write anywhere in the bucket; this one cannot, so the
migration did not cost the narrowing — it tightened it.

**Two write grants and not one.** The sealer writes under
`$INNSEGL_OBJECT_STORE_PREFIX`; SEG-005's canary writes its probe under
`internal/segment`'s own `innsegl-worm-canary/`, deliberately outside the
segment namespace so that `scripts/backup-ledger.sh`'s recursive fetch of the
segment prefix does not pull probes into every ledger backup.

**Read is bucket-wide and write is not**, which looks asymmetric and is the
measurement: a prefix-scoped `Read` is also refused
`GetObjectLockConfiguration`, and the canary needs it. Reading is not a way to
weaken anything.

### The identity file, and the failure that reads like something else

This store **ships no default credentials**. Started without `-s3.config`, every
signed request is refused with

```
Signed request requires setting up SeaweedFS S3 authentication
```

which arrives at the caller as `AccessDenied` on a write — indistinguishable,
from the outside, from object lock doing its job. A deployment can look like it
is enforcing SEG-005 while nothing has ever been written to it. That is why
`innsegl-s3-identities` is a gated one-shot and why `object-init.sh`'s timeout
message names it.

The file is rewritten on every boot from `innsegl.yml`'s own interpolation,
which is the opposite of what `identity-init.sh` does with the pseudonymisation
secret, and deliberately: that is key material, and this is the compose file's
access-control decision rendered into the format the gateway reads. A file left
alone would be a deployment whose scope is whatever it was the first time it
ever came up.

---

## The Filer is a second door, and it has no lock on it

**#227 made the object store three containers because of it. #451 made it one
process again, and the door stays closed.**

Object lock is enforced at the **S3 layer**. The Filer is a different API to
the same metadata. Measured, on the pinned image, against an object under
`COMPLIANCE` retention that the gateway refuses to delete for *every* identity
including the store's own root account:

```
curl -X DELETE 'http://<filer>:8888/buckets/<bucket>/<key>.versions?recursive=true'
→ 204 No Content
```

No credential. No signature. The S3 layer then reports `NoSuchKey`. The layer
below has the same shape: the master and volume servers accept unauthenticated
writes and deletes of raw needles from anything that can reach them.

Three things close it in `innsegl-s3`, and OPS-029 measures them by attempting
the requests rather than by reading the configuration:

1. **Every listener but S3 binds the container's loopback.** `-ip.bind=127.0.0.1`
   covers the master, the volume server and the Filer, HTTP and gRPC;
   `-s3.ip.bind=0.0.0.0` opens S3 alone. From `innsegl-objects` only 8333
   (S3) and 18333 (S3's gRPC) accept a connection.
2. **The Filer runs with `-filer.disableHttp`** (first released in 4.48). Even
   on loopback the request above answers 404. S3 reaches the Filer over gRPC,
   which the flag leaves alone.
3. **S3's gRPC port requires a per-host key.** `innsegl-s3-identities`
   generates it once per host into its volume and keeps it across restarts
   and updates; `object-store-start.sh` refuses to start the store without it.
   No shipped file carries a value for it. To supply your own, set
   `INNSEGL_OBJECT_FILER_JWT_KEY` (at least 48 characters).

The S3 layer's own extra listeners are turned off for the reason the old
browser console was: `-s3.iam=false` (an IAM API on the S3 port itself),
`-s3.port.iceberg=0`, `-s3.port.lance=0`. None is part of storing a sealed
segment and each is a write surface on the service whose job is refusing
writes.

### Upgrading from the three-container store

The one process mounts the same two volumes, where their data already is:
`innsegl-object-data` at `/data` and `innsegl-object-filer-data` at
`/data/filerldb2`, with the Filer's store pointed at its old place inside it.
It advertises itself as `innsegl-object-store`, the old storage container's
name, because the master's saved state names the node. Nothing is copied.

`make update` runs `up -d --remove-orphans`, which removes
`innsegl-object-store` and `innsegl-object-filer` and recreates `innsegl-s3`.
Two processes must never open the same data directory, so check afterwards that
neither old container is left:

```
docker ps -a --filter name=innsegl-object-store --filter name=innsegl-object-filer
```

The old `innsegl-object-backend` network has no members afterwards and can be
removed with `docker network rm innsegl-object-backend`.

---

## One trap worth knowing about: two retention grammars

An S3 default retention rule has exactly two units, so `object-init.sh` takes
`1d`, `30d`, `1y`. `cmd/innsegl` takes a **Go duration** —
`time.ParseDuration`, which has no `d` unit at all.
`time.ParseDuration("1d")` returns `unknown unit "d"`, and `cmd/innsegl`'s
`envDuration` helper falls back to its default **without an error**.

So a value that looks right in both places means two different things, and the
wrong one fails silently. `innsegl.yml` resolves it by never passing a
retention to a Go service:

| variable | grammar | read by |
|---|---|---|
| `INNSEGL_OBJECT_LOCK_RETENTION` | `mc` (`1d`) | `object-init.sh`, once, at bucket creation |
| `INNSEGL_OBJECT_STORE_RETENTION` | Go (`24h`) | `cmd/innsegl` — **set by nothing here** |

The bucket rule is the single source; the sealer and the canary inherit it,
which is what their `0` default means. A deployment that wants a per-object
window longer than the bucket's sets the second one itself, in Go's grammar.

Found by #112's review of this file rather than by anything failing, which is
the point: it was right by accident.

---

## Running it

See [`../README.md`](../README.md) for the boot block. The short version, once
SPIRE and Sigstore are up:

```sh
make start                  # SPIRE, Sigstore, build, register the MCP, boot the rows
make innsegl-verify         # ask about the MCP's DB credential and the sealer's store credential
make innsegl-canary         # SEG-005: prove a sealed segment cannot be deleted
make innsegl-demo           # register -> sign -> retire, over the deprecated MCP wire
make innsegl-verify-commit COMMIT=<sha>   # verify with NO route to the ledger
make innsegl-down
```

`make innsegl-verify` asks about the **appender** and about the sealer's
object-store credential. The reader has the same question and no Makefile
target of its own yet; ask it directly:

```sh
docker compose -f deploy/compose/innsegl.yml \
  run --rm --entrypoint sh innsegl-db-init /innsegl/init/verify-reader-role.sh
```

Or ask the running service, which reports what `api.Open` measured when it
started rather than re-measuring:

```sh
docker compose -f deploy/compose/innsegl.yml exec innsegl-api \
  wget -q -O- http://127.0.0.1:8082/api/v1/health
```

### Two ordering requirements, and why they exist

**`register.sh` must run after the image is built.** The MCP is an attested
workload: `register.sh` creates
`spiffe://innsegl.dev/innsegl/mcp` — `server.conf`'s single `admin_ids` value —
with five selectors, all derived from the **image**, so the entry can be
created before anything from that image has ever run. `innsegl:local` is built
here rather than pulled, so **every rebuild changes its config digest** and the
previous entry matches nothing; `register.sh` detects that and replaces the
entry rather than reporting it as already present.

**`register.sh` writes `deploy/compose/.env`.** `innsegl serve` requires the
attested node's SPIFFE ID and refuses to start without one. It is not knowable
in advance — it is `.../spire/agent/x509pop/<sha1 of the agent certificate>`,
and `spire/bootstrap.sh` mints a fresh certificate on every `up` after a
`down -v` — so `register.sh` writes it where compose reads it automatically.
The file is gitignored and describes exactly one booted stack.

---

## Segmentation

Network membership is the access-control list, and the rule is written at each
`networks:` declaration in `innsegl.yml`. Five networks, and the two that look
mergeable are deliberately not:

| network | members |
|---|---|
| `innsegl-ledger` (internal) | postgres, db-init, mcp, reconciler, sealer |
| `innsegl-ledger-readonly` (internal) | postgres, api |
| `innsegl-objects` (internal) | innsegl-s3, object-init, sealer, canary |
| `innsegl-mcp-clients` | mcp, demo-agent |
| `innsegl-dashboard-frontend` | api (it serves the dashboard) |

`innsegl-s3` runs the Filer and the volume server, and binds both on its own
loopback, so S3 is the only route to them. The MCP is on no network with the
object store. The dashboard is on no network with the
MCP — one shared frontend network would give it a route to the write surface,
which is the one thing doc 05 §1's dashboard note forbids.

`innsegl-api` **adds no network**. It joins `innsegl-ledger-readonly`, which
#109 declared in advance for exactly this arrival, `innsegl-sigstore`, which
the proof BFF needs, and `innsegl-dashboard-frontend`, the dashboard's public
face, since it serves the dashboard (#475). A container on internal networks
alone cannot publish a port.

`innsegl-identity-init` and `innsegl-s3-identities` are on no network at all —
`network_mode: none`, which costs zero of #100's twenty-nine. It generates key material and writes a file;
nothing it does requires reaching anything, so nothing can reach it either.
MEASURED: this file added exactly five networks (17 -> 22 on a machine already
running the two dependency stacks and one test harness), #227 made it six and
#451 five again. The full reference deployment is thirteen: three for SPIRE,
five for Sigstore, five here. Docker's
default address pools run out at roughly twenty-nine and this repository's
per-process test harnesses take up to eight each, so #100 is a real constraint
and every network above had to earn its place — one that would have been merged
(a shared MCP/dashboard frontend) is deliberately two.

**Nothing in this file publishes a host port except `innsegl-core` (the MCP,
health, admin and gateway ports) and the dashboard, and that is a control rather than an omission.** MEASURED by RM-054 (#62): publishing a container's
port inserts an ACCEPT rule for that container's address into Docker's own
filter chain, matched *before* the isolation rules that keep one bridge network
out of another. A published Postgres is reachable **by address** from a
container on an unrelated network. Use `docker compose exec`, which crosses no
network at all.
