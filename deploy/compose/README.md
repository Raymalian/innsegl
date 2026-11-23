# The Innsegl reference stack

This is the first thing to run after cloning. One block of commands, from
nothing, and you will have watched a real agent identity be issued, a real
commit be signed under it, and that commit be verified by a container with **no
route to our database**.

That last part is the whole point of the project, so it is what the first run
demonstrates rather than what the documentation asserts.

MEASURED on a warm machine: `docker compose -f deploy/compose/innsegl.yml up -d`
takes about 8 seconds once the images exist, the whole boot block about a
minute, and `make smoke` about 55 seconds. A genuinely first run is longer, and
the extra time is a dozen image pulls plus one Go build and one npm build
rather than anything this project does at runtime.

> **This is a contract, not a tutorial.** `VERSIONING.md` puts the compose
> reference stack and `make smoke` inside the compatibility surface: if
> `make smoke`, run the way the *previous minor's* README described, fails on a
> new minor, that is a breaking change misfiled as a minor and the release is
> blocked. The commands below are executed verbatim by `test/smoke`'s OPS-005
> on every CI run, so this file cannot drift from what the smoke actually does.

---

## What you need

| | |
|---|---|
| Docker | a running daemon. The stack is fifteen containers — nine dependencies, six of ours; on Apple Silicon one of them is emulated |
| git | any recent version |
| Go, and `make` | the toolchain `go.mod` names — `make smoke` builds the binary it verifies with |
| `curl` | only for the readiness checks below |

No account, and no Sigstore public-good infrastructure: this stack runs its
**own** Fulcio and its **own** Rekor
([ADR-0010](../../docs/adr/0010-self-hosted-sigstore-is-the-shipped-default.md)).
Nothing here talks to a service anyone else operates.

**The first run does need the network, for two things**, and it is worth
knowing which so that a failure is legible rather than mysterious:

- **About a dozen container images.** Every one is pinned by tag *and* by
  digest, so what you get is byte-for-byte what this was tested against.
- **Go modules** — the project's own dependencies, and `gitsign` at the pinned
  version `v0.17.1`. `gitsign` is deliberately *not* a `go.mod` dependency
  (importing it would drag cosign and sigstore-go into a fourteen-entry module
  for a binary we exec), so `make smoke` fetches and cross-compiles it for the
  container platform on first use. On a warm module cache this is a compile
  rather than a download.

After that first run, nothing leaves your machine.

On Apple Silicon one image, Trillian's database, has no arm64 build and runs
under emulation — it is slow to become healthy the first time, and that is
expected rather than broken.

---

## A development stack

A machine that develops innsegl runs `make dev-stack` once. From then on,
`make start` in that repository brings up a DEVELOPMENT stack (ADR-0072):

- every project, container and network is named `innsegl-dev-*`
  (`deploy/compose/dev/*.yml`);
- it has its own trust volumes, `innsegl-dev-trust-*`, created empty, so its
  own CA, log and ledger;
- its host folders are under `$HOME/.innsegl/dev`;
- it is loopback only.

It writes no harness settings and leaves the machine's client alone. With no
marker, a stack is live and unchanged. `INNSEGL_STACK=dev|live` overrides the
marker for one command.

## Boot it

From the repository root:

```sh
export INNSEGL_SPIRE_JWT_ISSUER=http://spire-oidc:8080
docker compose -f deploy/compose/spire.yml up -d
deploy/compose/spire/register.sh
docker compose -f deploy/compose/sigstore.yml up -d
docker compose -f deploy/compose/innsegl.yml build
deploy/compose/spire/register.sh
docker compose -f deploy/compose/innsegl.yml up -d
```

`make start` does this and more (host folders, the image bundle, commit
labels); the lines above are the whole of `docker compose up` for this project,
and every line of it matters:

- **The export comes first.** Three files must name the same issuer — the `iss`
  claim SPIRE stamps, the issuer in the OIDC discovery document, and the
  `oidc-issuers` key Fulcio believes. All three read this variable.
  `spire.yml`'s own default is `https://oidc.innsegl.dev`, an endpoint ADR-0010
  decided is never stood up, and a stack booted on it mints tokens Fulcio
  cannot validate. `sigstore.yml` therefore *requires* the variable rather than
  defaulting it: if you forget the export, compose refuses to start rather than
  starting something subtly wrong.
- **`register.sh` is not optional.** It creates the two bootstrap registration
  entries the stack needs: `spire-oidc`'s own identity, without which the
  discovery provider has no JWKS to publish and Fulcio refuses every token, and
  `innsegl-core`'s. It is idempotent, so if it says `no attested agent yet`, the
  agent has not finished attesting: wait a moment and run it again.
- **Order.** `sigstore.yml` attaches to a network `spire.yml` declares and
  owns, and `innsegl.yml` attaches to networks *both* of them own plus the
  SPIRE agent's Workload API socket. Bringing a later stack up first fails
  naming the missing network. That is the correct failure and not a bug.
- **`register.sh` runs twice, and the second run is not a mistake.** Its first
  job is `spire-oidc`'s identity. Its second is `innsegl-core`'s — doc 05 §1's
  "only service holding SPIRE admin credential" — and that entry's selectors
  are derived from the `innsegl:local` **image**, which the line above it
  builds. Running it before the build is harmless: it registers `spire-oidc`,
  says the image is not built yet, and exits 0.

  It also writes `deploy/compose/.env`. `innsegl serve` requires the attested
  node's SPIFFE ID, which is not knowable before the stack boots — it is
  `.../spire/agent/x509pop/<sha1 of the agent certificate>`, freshly minted on
  every `up` after a `down -v`. `register.sh` puts it where compose reads it
  for you. The file is gitignored, because it describes one booted stack.
- **`build` before `up`.** Most services in `innsegl.yml` run the same
  locally-built `innsegl` image; `innsegl-api` runs that image plus the built
  dashboard UI, so the first boot compiles rather than pulls. About a minute,
  warm.

### Check it came up

```sh
curl -s http://127.0.0.1:28443/keys                  # a JWKS with a key in it
curl -s http://127.0.0.1:5555/api/v1/rootCert       # a PEM CA certificate
curl -s http://127.0.0.1:23000/api/v1/log/publicKey # a PKIX public key ($INNSEGL_REKOR_PORT if set)
curl -s http://127.0.0.1:28081/readyz               # the core's own readiness
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8082/  # the dashboard
curl -s http://127.0.0.1:8082/api/v1/health         # its backend, and what its
                                                    # credential may do
```

Both of the last two lines reach `innsegl-api`, which serves the dashboard's
UI and its query API on one origin (#475). The health
body is the report `api.Open` measured **on the server** — `"role":
"innsegl_reader"`, `"superuser": false`, and eight write probes each refused
with SQLSTATE `42501`. doc 05 §1's "no write credentials mounted" is a fact you
read back rather than a claim in a README; `innsegl api` refuses to start at
all on a credential any of those probes gets past, and there is no flag to turn
that off.

Bytes that parse, not a status code
([ADR-0024](../../docs/adr/0024-readiness-probes-sigstore-by-fetching-its-trust-material.md)):
a TCP dial or an unexamined `200` passes against any listening socket,
including a proxy in front of a dead Fulcio. This is the same question the MCP
server's own `/readyz` asks.

---

## `make smoke` — the first-run contract

```sh
make smoke
```

Takes a few minutes. Exit status is the verdict. It runs **OPS-004** from the
test catalogue, which does four things in order:

1. **Boots this stack from a fresh clone.** It copies the repository's tracked
   and not-ignored files into a temporary directory, takes the two dependency
   compose projects down *with their volumes*, and then runs the **first four
   lines** of the boot block above — through a shell, from that copy. Nothing
   gitignored and no leftover volume can carry the run.

   It does not run `innsegl.yml`. OPS-004 predates those services and stands up
   its own Postgres and its own `innsegl serve` with plain `docker run`; that
   is the gap named under "What the reference stack still does not contain",
   and closing it is a change to a compatibility surface rather than a tidy-up.
2. **Runs the demo agent.** An MCP client, over the real HTTP transport of
   the deprecated MCP wire surface (ADR-0077), calling the five tools by their
   published names: `register_agent`,
   `get_credential`, `sign_commit`, `retire_agent`, and a refusal check that
   retirement really is immediate. The commit it produces is signed by the
   Fulcio you just booted and logged in the Rekor you just booted.
3. **Reads the ledger back.** `commit_intent` and `commit_recorded`, in that
   order, linked, with the intent naming no commit — because the intent is
   written *before* the commit exists. That ordering is what lets a reconciler
   later tell a crash from a lie.
4. **Verifies with the ledger detached.** `innsegl verify` runs inside a
   container joined only to the Sigstore stack's published network. Before it
   verifies anything, it proves from that same container that the database is
   unreachable — by address and by name — and it is handed a database
   connection string in its environment anyway. Then all three checks pass:
   certificate chain, transparency-log inclusion, and trailer-to-certificate
   identity.

Step 4 is the reason this exists. Attribution that could only be checked by us,
against our database, would be a claim rather than a proof. Five minutes in,
you have seen a third party's verification succeed with no access to anything
of ours except a git repository and two public endpoints.

> **`make smoke` owns the shipped compose projects for the length of a run.**
> To boot from nothing it removes `innsegl-spire` and `innsegl-sigstore` and
> their volumes, before and after. A stack you brought up by hand will be
> taken down. **Run `make innsegl-down` first** if you have the innsegl stack
> up: it attaches to networks the two dependency projects own, so a `down`
> underneath it leaves those networks alive with an active endpoint and the
> next boot reuses them rather than recreating them. Set `INNSEGL_TEST_KEEP_STACK=1` to leave everything running
> afterwards for inspection; `make smoke-down` then removes it.
>
> For the same reason only one `make smoke` can run on a machine at a time.
> A second one waits on an advisory lock and says so, rather than tearing down
> the first one's stack half way through.

---

## Tear it down

```sh
export INNSEGL_SPIRE_JWT_ISSUER=http://spire-oidc:8080
INNSEGL_SPIRE_PARENT_ID=unset docker compose -f deploy/compose/innsegl.yml \
  --profile demo --profile canary down -v
docker compose -f deploy/compose/sigstore.yml down -v
docker compose -f deploy/compose/spire.yml --profile verify down -v
```

`make innsegl-purge sigstore-down spire-down` runs the same three.

**`make innsegl-down` does not delete the ledger's volume**, and that is
deliberate: the event bodies — `agent_type`, `task_ref`, every `tool_call` —
live in Postgres and nowhere else, and §0 of `runbooks/index-rebuild.md` is
explicit that a sealed segment adjudicates a backup rather than supplying one.
`innsegl-purge` is the one that destroys them, named so that doing it is a
choice. The
`INNSEGL_SPIRE_PARENT_ID=unset` is only there so `down` works after a `down -v`
has already removed the trust material `.env` describes: `innsegl.yml` requires
that variable rather than defaulting it, and a teardown block that cannot tear
down is a worse problem than no teardown block.

`-v` removes the volumes, including the bootstrap PKI. The next boot generates
a fresh trust domain root and a fresh agent identity, so every registration
entry from the old stack is gone with it — which is correct, and is why `down`
*without* `-v` is what you want when you mean to keep a stack across a reboot.

---

## Moving to another host

A deployment's state and its trust roots — the ledger, the transparency log
and its signing key, the Fulcio CA, the SPIRE server, sealed segments, and
the credential keys — live in the Docker volumes named in
[`../../scripts/innsegl-migrate.sh`](../../scripts/innsegl-migrate.sh).
`make innsegl-backup` covers only the ledger; a host that starts fresh mints
new trust roots, and a fresh Fulcio CA and a fresh Rekor tree cannot verify a
single commit signed before the move. `innsegl-migrate.sh export` and
`import` carry all eighteen volumes, together, in one archive — each
volume's Docker labels travel with it too, and are applied on import at the
moment each volume is created, which is the only moment Docker accepts a
label. That matters beyond bookkeeping: `scripts/teardown-guard.sh` reads
`dev.innsegl.trust-root` to refuse deleting a trust volume, so a moved
volume that came back unlabelled would come back unprotected.

The archive also carries **the log folder** (`INNSEGL_LOG_DIR`, by default
`~/.innsegl/log`): every tool-call body, workspace snapshot and telemetry
record the ledger references by digest. It is a host folder, not a volume,
and a move without it leaves a ledger whose body references resolve to
nothing. Every file goes in the manifest with its sha256; `import` re-hashes
them all and refuses a non-empty target folder without `--replace`, in the
same pass as the volumes. The gateway CA folder and the backup copy folder
are not carried: the first is rewritten on every start, the second is a copy
of a volume that is. `scripts/innsegl-migrate.sh volumes` prints exactly what
this host would carry, under the prefixes it resolves (`INNSEGL_STACK_PREFIX`,
`INNSEGL_TRUST_VOLUME_PREFIX`, `INNSEGL_LOG_DIR`, or a dev stack's own).
`import` refuses on a dev stack (ADR-0072).

The whole move, step by step, with a check and a rollback for each step, is
[`../../runbooks/cutover.md`](../../runbooks/cutover.md).

```sh
# On the OLD host, stack down (export refuses otherwise):
scripts/innsegl-migrate.sh export innsegl.migration.tar

# Copy innsegl.migration.tar to the new host by whatever means you trust —
# it is written mode 0600 because it holds CA private keys.

# On the NEW host, before the stack has ever been brought up:
scripts/innsegl-migrate.sh import innsegl.migration.tar
# then bring the stack up as usual (see "Boot it", above).
```

`import` verifies every volume's checksum against the archive's manifest,
that no container — running or stopped — holds a target volume, and that no
target already holds data without `--replace`, all *before* writing
anything. A merely-stopped container still counts, because it still holds
its volume; remove it first (it is disposable, the data lives in the
volume, not the container).

**The ledger's event count needs the stack UP to read, which `export`
cannot have** — it refuses while any container is using one of these
volumes. So capture the count first, while the old host is still running:

```sh
scripts/innsegl-migrate.sh check
#   ledger event count: 19602
#   transparency-log tree id: 41
```

then bring the stack down and pass the count to `export`:

```sh
scripts/innsegl-migrate.sh export --event-count 19602 innsegl.migration.tar
```

Skipping this is not fatal — the archive still carries every volume and the
transparency-log tree id, read from
[`.rekor-tlog-id`](.rekor-tlog-id) (`scripts/rekor-tlog-pin.sh`) rather than
asked of a stack that cannot answer while it is down — but the manifest then
records the event count as `unknown`, and `check` on the new host cannot
compare it after the fact.

Once the new host is up, confirm it agrees with what was carried over:

```sh
scripts/innsegl-migrate.sh check innsegl.migration.tar
```

which compares the running stack's ledger event count, transparency-log
tree id and log-folder file count against the manifest and prints `MATCH` or
`MISMATCH`.

---

## What is in it

[doc 05 §1](../../docs/05-innsegl-deployment-topology.md) names twelve services.
**All twelve ship**, in three compose projects. Each project has its own README,
and the reasoning lives next to the setting it explains rather than in a
summary:

| | |
|---|---|
| [`spire/README.md`](spire/README.md) | `spire-server`, `spire-agent`, `spire-oidc` — the trust domain, workload attestation, and the JWT-SVID → OIDC bridge |
| [`sigstore/README.md`](sigstore/README.md) | `fulcio`, `rekor` and Rekor's backing Trillian log and database — the CA and the transparency log |
| [`innsegl/README.md`](innsegl/README.md) | `postgres`, the object store (`innsegl-s3`, one process), `innsegl-core`, `innsegl-reconciler`, `innsegl-sealer`, `innsegl-api` (which serves the dashboard), `demo-agent` — **the components this project is**, and the two database roles they run under: append-only for the writers, read-only for the query API |

The first two are Innsegl's dependencies. The third is Innsegl.

`innsegl.yml` is the whole of Innsegl's own stack. There is no overlay to add:
the core reads repositories only from its mirror, which connected machines
push to, and mounts no folder of the host's projects
([`innsegl/README.md`](innsegl/README.md#repositories-come-from-the-mirror)).

All three stacks are segmented rather than flat: network membership is the
access-control list, and the rule is written at each `networks:` declaration in
the compose files. Fulcio has no route into SPIRE beyond fetching two public
documents; Rekor has no route to Trillian's database; the SPIRE admin API is
reachable from one network with two members, and the second is the MCP it was
declared for. The MCP is on no network with the object store, and the dashboard
is on no network with the MCP. The object store's Filer, master and volume server
bind the store container's loopback and only its S3 port is reachable, because
object lock is enforced at the S3 layer and the Filer's own API destroys a
retained object with no credential at all (#227, #451). Neither Postgres nor the object store publishes a
host port, because
a published port is reachable by address from an unrelated bridge network —
measured, and explained in [`innsegl/README.md`](innsegl/README.md). Compose is
where the least-privilege shape is first proven, not first ignored.

MEASURED: thirteen docker networks between the three projects — three for
SPIRE, five more for Sigstore, five more for Innsegl. Docker's default address
pools run out at roughly twenty-nine, and this repository's per-process test
harnesses take up to eight each, so a machine running both may need
`docker network prune` between runs (#100).

---

## Do not put this on the internet

Nothing here is published beyond loopback, and that is doing more work than it
looks like.

**The query API is the dashboard's origin** (#475): `innsegl-api` serves both
on the dashboard's ports, loopback by default. Its sign-in (ADR-0062) is the
only door this stack provides. Put it on a public address without a second
door in front and the ledger is one passkey away from world-readable: `agent_type` and `task_ref` in clear, every run's timeline,
every payload digest, every repository signed in and when.

**Pseudonymisation does not cover this, and it is easy to assume it does.**
ADR-0041 protects the identity that reaches the *public log* —
`cb590b02/e7cbb3a9` rather than `orchestrator/RM-101`. The ledger is where
those pseudonyms are resolved, and resolving them is what the API is for.

| | publishes | safe to expose |
|---|---|---|
| Rekor | pseudonyms | yes — ADR-0042 rests on it |
| this API | the resolution | **no** |

If you need it reachable, **put your own authenticating proxy in front**. This
project ships no token check on purpose: an authentication mechanism nobody has
threat-modelled looks like a control and is not one, and stating plainly what
the software does is worth more than a header comparison.

The public verification page (#69) is different and is fine to expose — it
serves only what Rekor already made public, which doc 04 §2 says in as many
words.

---

## Publishing the gateway and dashboard beyond loopback

By default every published port is on `127.0.0.1`. Four variables change that
for a hosted shape, set in `deploy/compose/.env` or the shell:

| variable | effect |
|---|---|
| `INNSEGL_BIND` | host address the gateway (host port 28095) and dashboard are published on. Unset means `127.0.0.1`. Example: `192.0.2.10` |
| `INNSEGL_GATEWAY_CLIENT_AUTH` | `spiffe` requires a client SVID on the gateway. Required whenever `INNSEGL_BIND` is not loopback |
| `INNSEGL_GATEWAY_CERT_NAMES` | extra DNS names for the gateway certificate, e.g. `<core-name>` |
| `INNSEGL_GATEWAY_ACCOUNTS_DSN` | set by the compose file to the auth-writer DSN; not an operator setting |

The gateway (`innsegl serve -also gateway`) refuses to start when
`INNSEGL_BIND` is not loopback and `INNSEGL_GATEWAY_CLIENT_AUTH` is not
`spiffe`. Nothing else moves: the MCP listener (deprecated, ADR-0077), the
admin port, Rekor, Fulcio and SPIRE stay on loopback. The dashboard and query
API require a passkey session (ADR-0062) but have no second, independent door
(see below), so put your own authenticating proxy in front before binding the
dashboard off loopback.

---

## How much of it you actually have to run

Twelve containers is the full stack. It is not the floor, and the difference
matters if you are deciding whether this is worth adopting.

Counted from `docker stats` at rest on 2026-09-07, when the sealer and the
reconciler were still two containers of their own:

| | containers | why they are there |
|---|---|---|
| **separate loops** | **14** | `--profile separate` with `INNSEGL_CORE_ALSO=reap` runs the sealer and the reconciler as their own containers. For doc 05 §2's replicated MCP, where one process per replica would run a sealer per replica. The reconciler's SPIRE pass is off in this shape (ADR-0056). |
| the full stack | 12 | the default: the sealer and the reconciler run inside the MCP (`INNSEGL_CORE_ALSO` defaults to `seal,reconcile,reap,gateway`) |
| **without the UI** | **11** | `innsegl-api` serves the web view (one container since #475). Signing and verifying never touch it. |
| **public Rekor** | **~4** | ADR-0042. `rekor` and the three Trillian containers exist only because the log is ours. Rekor's search index is a table in `trillian-db` since #451. |

A stack brought up before the default changed keeps its `innsegl-sealer` and
`innsegl-reconciler` containers running: a plain `up` does not touch a service
its profiles leave out. Remove them once, with
`docker compose -f innsegl.yml --profile separate rm -sf innsegl-sealer innsegl-reconciler`.

**The eight that are hardest to remove are SPIRE and Sigstore**, and they are
there for one reason: this deployment runs its own identity. Public Sigstore
will not accept SPIRE as a login provider, so self-hosting the identity forces
self-hosting Fulcio, and Fulcio's log has to come from somewhere.

**One of them is emulated.** `trillian-db` is
`gcr.io/trillian-opensource-ci/db_server`, which ships amd64 only. On an arm64
machine it runs under emulation and is the largest CPU consumer in the whole
stack — 7.4% of a core at rest, for a log receiving about one entry a day. It
is the only emulated container here.

**Verifying needs none of this.** `innsegl verify` reaches Fulcio and Rekor over
HTTP and reads a git repository. Point it at public Sigstore and it needs no
containers at all:

```sh
INNSEGL_FULCIO_URL=https://fulcio.sigstore.dev \
INNSEGL_REKOR_URL=https://rekor.sigstore.dev \
  innsegl verify <commit-sha>
```

That asymmetry is the honest summary: **checking a commit costs a binary;
issuing an identity costs a deployment.**

---

## See it work

```sh
make innsegl-demo
```

An MCP client — `curl` and a JSON-RPC envelope, sharing nothing with the server
but the protocol — calls the four IP §4 tools by their published names. It
registers an identity, gets a JWT-SVID, stages a commit in the deployment's
workspace, has it signed by the Fulcio you booted and logged in the Rekor you
booted, retires the run, and then proves the retired run cannot spend a
credential. It prints the commit SHA.

The demo drives the MCP wire surface, which is deprecated (ADR-0077): the
tools still work and are removed, with the demo profile, at the next major
release. A real agent is not an MCP client. Its run is registered, recorded
and retired by the gateway from its own model traffic, and its commits are
signed through the commit hook (`innsegl connect` and `innsegl link`; see
[`../../README.md`](../../README.md)).

Then verify that commit **with no route to the ledger**:

```sh
make innsegl-verify-commit COMMIT=<the sha it printed>
```

That container joins one network — the Sigstore stack's published one — holds a
read-only copy of the working tree and no database credential of any kind, and
is on none of the three ledger networks. All three checks pass: certificate
chain, transparency-log inclusion, and trailer-to-certificate identity.

Two more things worth running once, because both are measurements rather than
claims:

```sh
make innsegl-verify   # ask both servers what this stack's credentials can do
make innsegl-canary   # SEG-005: prove a sealed segment cannot be deleted
```

---

## The append-only database role

The MCP runs under a database role that can append and cannot delete, and the
stack proves it at boot. See [`innsegl/README.md`](innsegl/README.md#the-append-only-database-role).

---

## What the reference stack still does not contain

Two things, named here because a first-run experience that quietly omits part
of its topology is worse than one that says so.

**A second door.** `innsegl api` requires a passkey session on every route
but health and proof (ADR-0062). doc 05 §3 puts `dashboard.innsegl.dev` behind
Cloudflare Access as a second, independent door, and RM-062 (#70) is the issue
that does it; this stack does not provide it. Every published port is bound
to loopback unless `INNSEGL_BIND` says otherwise. What *is* enforced, whoever
reaches it: the credential the query API holds cannot write — a Postgres role
the server itself certifies, not the absence of write code.

The dashboard's BFF used to be on this list. It is here now: `innsegl-api`
runs `innsegl api` against `innsegl_reader`, the read-only role
`innsegl-db-init` provisions from `internal/api/readonly.sql`, and serves the
dashboard's UI next to `/api/v1/`. Ask it what its own
credential can do:

```bash
docker compose -f deploy/compose/innsegl.yml exec innsegl-api \
  wget -q -O- http://127.0.0.1:8082/api/v1/health
```

**`make smoke` still prints the over-privileged warning.** OPS-004 does not run
`innsegl.yml`: it starts its own Postgres and its own `innsegl serve` with
plain `docker run`, as the database owner, because it predates these services.
The reference deployment is fixed; the smoke's ad-hoc MCP is not. The fix is
three lines in `test/smoke/smokestack_test.go` — run
`deploy/compose/innsegl/db-init.sh` against the Postgres it already starts,
hand the MCP the `innsegl_appender` DSN, and set
`INNSEGL_REQUIRE_APPEND_ONLY_ROLE` — and it belongs to whoever owns that file,
because `make smoke` is a compatibility surface and changing what it runs is a
release decision.

## Compose defaults versus shipped defaults

The compose stack and the installed product both default to self-hosted Fulcio and
Rekor (ADR-0010): see [`sigstore/README.md`](sigstore/README.md#this-is-the-shipped-default-not-a-ci-convenience).

---

## What an agent's identity says about it

The SPIFFE ID grammar is
`spiffe://{trust_domain}/agent/{agent_type}/{task_id}/{run_id}`. That string is
the URI SAN of the Fulcio certificate every commit is signed under, so it is in
the Rekor entry, and it is the `Agent-Identity` trailer, so it is in `git log`.

Filled in literally it reads `spiffe://innsegl.dev/agent/fix-ci/jira-118/run-…`,
and under public Sigstore that ticket number is a permanent public record. So
`innsegl serve` fills those two fields with **keyed pseudonyms** by default
(RM-079):

```
spiffe://innsegl.dev/agent/a7f3c91b/e2d5f004/run-850d52ce…
```

**You do not have to do anything to get this.** `innsegl-identity-init`, a
one-shot with no network at all, mints 32 random bytes into the
`innsegl-identity-secret` volume on the first `up` and leaves them alone on
every `up` after that; `innsegl-core` gates on its completion and reads the
file. That is the whole of the setup, and it is a one-shot rather than a value
in `innsegl.yml` for one reason: **a secret shipped in this repository would
give every deployment the same pseudonyms.** `a7f3c91b` would mean one
particular ticket reference in every installation on earth, so resolving one
mapping would resolve it for everybody — worse than not pseudonymising at all,
because it looks private and is not (#124).

Three settings control it:

| Variable | Default | Meaning |
|---|---|---|
| `INNSEGL_IDENTITY_MODE` | `pseudonymous` | `pseudonymous` puts `HMAC-SHA256(secret, "<field>:" ‖ value)`, truncated to 8 hex characters, in `{agent_type}` and `{task_id}`. `literal` puts the caller's own values in. |
| `INNSEGL_IDENTITY_SECRET_FILE` | set by the stack | the file holding the deployment secret. This is what the compose stack uses, because compose can mount a volume and cannot read one into an environment variable — the `INNSEGL_CORE_SVID_FILE` convention. |
| `INNSEGL_IDENTITY_SECRET` | — | the secret as a value, for an invocation that has one to hand. At least 16 bytes. **Setting both this and `INNSEGL_IDENTITY_SECRET_FILE` is refused**, rather than resolved in favour of one: a configuration that quietly picks between two disagreeing sources is how #124 shipped. |

To supply your own instead of the generated one — from a secret store, say:

```sh
export INNSEGL_IDENTITY_SECRET="$(openssl rand -hex 32)"   # then remove
                                                           # INNSEGL_IDENTITY_SECRET_FILE
                                                           # from innsegl-core
```

Four things worth knowing before you choose:

- **The server will not start without a secret.** It does not fall back to
  literal values: a configuration that said "private" while every ticket number
  went into Rekor is the failure this default exists to prevent. Choosing
  `literal` is a decision an operator writes down.
- **The real `agent_type` and `task_ref` are still in the ledger**, verbatim, on
  the run's `run_registered` event, beside the pseudonymous `spiffe_id`. That
  row is the whole mapping; there is no second table, and the dashboard resolves
  through it.
- **The secret creates a pseudonym and never resolves one.** Resolution goes
  through that ledger row, so losing or rotating the secret does not orphan
  history and does not strand a running run. Keep the same secret across
  replicas, though: two replicas with different secrets would mint two
  identities for one run.
- **`Agent-Task` carries the pseudonym too**, because it must lowercase to the
  identity's `{task_id}` for the third verification check to settle. The
  attested link from a commit to your tracker therefore lives in the ledger
  rather than in `git log`. Put the ticket in the commit *message* if humans
  need to read it there — that is unattested, and in a public repository it
  leaks, which is why it is a choice rather than a default.

---

## When the first run goes wrong

| Symptom | Cause |
|---|---|
| compose refuses, naming `INNSEGL_SPIRE_JWT_ISSUER` | the export was skipped. This refusal is deliberate; see above |
| `innsegl serve` refuses, naming `-identity-mode / -identity-secret / -identity-secret-file` | the deployment secret is unset, under 16 bytes, or supplied twice. In the shipped stack `innsegl-identity-init` writes it, so check that one-shot's logs first. See "What an agent's identity says about it" |
| `register: FAIL: no attested agent yet` | the SPIRE agent has not finished attesting. Re-run `register.sh`; it is idempotent |
| ports 28443, 5555, 23000, 28080, 28081, 28095, 8082 or 8443 already bound | the stack publishes those on loopback. Free them, or override: `INNSEGL_SPIRE_OIDC_PORT`, `INNSEGL_MCP_PORT`, `INNSEGL_CORE_HEALTH_PORT`, `INNSEGL_GATEWAY_PORT`, `INNSEGL_DASHBOARD_PORT`, `INNSEGL_DASHBOARD_TLS_PORT` |
| `all predefined address pools have been fully subnetted` | Docker is out of network address space, at roughly the twenty-ninth network. The three stacks hold twelve between them. `docker network prune` |
| compose refuses, naming `INNSEGL_SPIRE_PARENT_ID` | `register.sh` has not run since this stack booted. It writes `deploy/compose/.env`; re-run it |
| `innsegl-core` restarts, logging that the Workload API gave it no SVID | its registration entry is missing or names an older build of `innsegl:local`. Re-run `register.sh` — it detects a stale entry and replaces it |
| `innsegl-db-init` exits non-zero naming a privilege | the ledger's role can do more than append. The message names which privilege; `make innsegl-verify` re-runs the check on its own |
| `innsegl-core` restarts, logging that a companion subcommand stopped | the seal loop runs inside it by default and exits when it cannot reach the object store's gateway or Rekor. `docker compose -f deploy/compose/innsegl.yml logs innsegl-core` (or `innsegl-sealer` under `--profile separate`) |
| Fulcio answers `invalid identity token` | the two stacks disagree about the issuer. Bring both down with `-v` and boot again with the export set |
| `trillian-db` never becomes healthy on Apple Silicon | it is emulated; give it longer on the first pull |
| `make smoke` removed a stack you were using | expected — see the note above `make smoke` |
| `make smoke` sits saying it is waiting for a lock | another `make smoke` is running on this machine; there is only one `innsegl-spire` for them to share |
| `go install github.com/sigstore/gitsign` fails | the first `make smoke` needs the network for Go modules; see "What you need" |

Nothing here is published on a routable interface: every port is bound to
`127.0.0.1`. `spire-oidc` in particular serves plain HTTP and says so in two
places in its configuration, because all of `.dev` is HSTS-preloaded and a
production deployment must terminate TLS in front of it.

---

## Updating

Once a deployment is up, `scripts/innsegl-update.sh` is the one command that
moves it forward. It only ever pulls `origin/main` — it never pushes anything
— and it checks what it pulled before touching anything: a dirty working
tree, local commits `origin/main` does not have, a rewritten `origin/main`, a
commit pushed straight to `main` instead of merged, or a commit its signature
check cannot confirm are all refused, with nothing changed.

Install it once, so `innsegl-update` works from anywhere on the host:

```sh
sudo ln -s <checkout>/scripts/innsegl-update.sh /usr/local/bin/innsegl-update
```

See what is new, without changing anything:

```sh
innsegl-update --check
```

Update for real. It prints the plan — the commits, the files they touch, the
deploy command — and asks for confirmation, unless you pass `--yes`:

```sh
innsegl-update
```

If an update turns out to be wrong, roll back to the commit it recorded right
before it moved. This checks that commit out on its own branch,
`rollback-<sha>`, and redeploys; it then prints how to return to `main`:

```sh
innsegl-update --rollback
```

**Verification cannot be skipped.** No flag or environment variable turns it
off. A host can only verify commits signed under trust roots it holds, so a
deployment verifies its own history; a host whose trust roots differ refuses
every update until it holds the same ones.

### Rekor's search index moved into trillian-db (#451)

A deployment brought up before #451 kept Rekor's search index in a Redis
container. It is now a table in `trillian-db`. The update moves it with
nothing to run by hand: `make update` brings the log's services up again,
removes the Redis container, and backfills the index from the log once,
before the core starts, because it is behind. Later updates find it current
and do nothing. The old Redis volume is left in place, unused;
`sigstore/README.md` says how to remove it and what the backfill does.

### Building the images on another machine

By default an update builds the images on the host. That build is the slowest
part of an update. The images can be built once on another machine instead,
and the host checks them before it uses them (ADR-0070).

On the build machine, at the commit the host will deploy, with a clean tree:

```sh
make image-bundle
```

It builds for `linux/amd64` (set `INNSEGL_IMAGE_PLATFORM` for another),
writes `dist/innsegl-images-<commit>-<os>-<arch>.tar.gz` and its `.sha256`,
and prints the one-line copy command. Set `INNSEGL_DEPLOY_HOST` and
`INNSEGL_DEPLOY_DIR` to have it filled in. Then, on the host, as usual:

```sh
make update
```

When the bundle for the host's commit and platform is in `dist/` (or
`INNSEGL_IMAGE_BUNDLE` names one), the update checks its checksum, loads it,
and requires every image to carry the commit of its inputs that the host
computes from its own checkout. Then it starts the stack without building.
Any mismatch refuses the update and starts nothing; it never falls back to a
build. With no bundle there, the host builds as before.
