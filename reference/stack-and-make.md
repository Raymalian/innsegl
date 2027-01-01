# Stack modes, trust volumes and make targets

## Purpose

The reference deployment is three compose projects: SPIRE, Sigstore and
innsegl. The Makefile brings them up, updates them and tears them down. A
stack is either live or dev (ADR-0072). The trust root lives in volumes the
teardown cannot reach.

## Commands

Every target with a `##` help line:

| Target | Does |
|---|---|
| `make build` | compile the single innsegl binary; on macOS, sign it with the newest-issued Developer ID the keychain holds, so it keeps its Local Network permission across rebuilds (`scripts/codesign-cli.sh`, OPS-169); then link it as `~/.local/bin/innsegl`, leaving a file there that is not a link alone, and say so if `~/.local/bin` is not on PATH (`scripts/link-bin.sh`, OPS-171). Restarts nothing |
| `make update-client` | Build, verify and install the release, link the CLI and restart the enrolled client. It never moves the checkout; `innsegl update client` does that first (ADR-0091). Later builds preserve the installed link. |
| `make client-restart` | restart this machine's client service, only if it runs the binary `make build` wrote, and return once it answers on its port (`scripts/client-restart.sh`, OPS-170; `INNSEGL_CLIENT_RESTART_TIMEOUT` seconds, default 30). Run it in the checkout, or `make -C <checkout> client-restart`; see [client-and-connect.md](client-and-connect.md) |
| `make test` | the full suite with the race detector, through `scripts/test-suite.sh` |
| `make lint` | `go vet` and `golangci-lint` |
| `make cover` | coverage profile and per-function summary |
| `make clean` | remove build and coverage artefacts |
| `make test-clean` | remove containers a killed test run left behind (label `dev.innsegl.test`) |
| `make test-ids` | every test id in the code has a row in doc 07 (local only) |
| `make install-hooks` | set `core.hooksPath` so a commit tracking a local-only spec is refused |
| `make dev-stack` | mark this checkout's stack as a DEVELOPMENT stack, once |
| `make version-skew OLD=<commit>` | run this commit's client against the core of commit `OLD`, and the reverse, each on a development stack of its own (`scripts/version-skew.sh`). It refuses when a development stack is already up, and removes what it started. Exit 0 both passed, 1 one failed, 2 it could not run |
| `make innsegl-trust-volumes` | create the trust volumes (`deploy/compose/trust-volumes.sh ensure`) |
| `make start` | bring everything up, ready to sign; picks a free Rekor port; prints the setup link |
| `make innsegl-up-here` | the stack, built from this working tree |
| `make update` | update a running stack: a step runs only when what it reads has changed, and within it only the services whose image or settings changed restart. `FULL=1` runs every step |
| `make deploy-gate` | refuse when the checked-out commit is not approved. Every target that starts a container runs it first (OPS-223) |
| `make image-bundle` | build the images once into `dist/` with a `.sha256`, for another host |
| `make image-publish OUT=<file>` | for the image workflow: build and push this commit's images that are not yet published and signed, and list what was pushed in `<file>` |
| `make link` | install the commit hook in a project (see [commit-path.md](commit-path.md)) |
| `make spire-up` | boot SPIRE and create its bootstrap entries |
| `make spire-verify` | prove SPIRE issues an SVID for an agent run |
| `make spire-down` | tear SPIRE down, volumes included (guarded) |
| `make spire-admin-relay-up` | publish the SPIRE admin API to `127.0.0.1` (off by default) |
| `make spire-admin-relay-down` | remove the admin relay; always run when done |
| `make innsegl-images` | load this checkout's image bundle (ADR-0070), or build the images here; every target that runs `innsegl:local` depends on it, the CA custodian included (OPS-160) |
| `make fulcio-file-ca-run` | Fulcio on the file CA, unless it already runs under custody. `make update` reaches it through `fulcio-file-ca-up`, which picks this or `ca-custody-up` by `INNSEGL_CA_CUSTODY` (OPS-156) |
| `make sigstore-up` | boot SPIRE and Fulcio/Rekor (see [transparency-log.md](transparency-log.md)) |
| `make sigstore-verify` | get a real Fulcio certificate for a real JWT-SVID |
| `make sigstore-down` | tear Sigstore down, volumes included (guarded) |
| `make rekor-tlog-id` | print and pin the log's tree |
| `make rekor-reindex` | backfill the log's search index from the whole log |
| `make innsegl-verify` | ask Postgres and the object store what the credentials can do |
| `make innsegl-canary` | SEG-005: the object store refuses to delete a segment |
| `make innsegl-retire` | end a run an operator knows is over, on the core: `RUN=<run_id>` |
| `make innsegl-init` | run `innsegl init` as a one-shot workload: `REPO=<path> ARGS='...'` |
| `make innsegl-verify-commit` | verify a commit with no route to the ledger: `COMMIT=<sha>` |
| `make innsegl-down` | stop the innsegl stack, keeping the ledger and segments |
| `make innsegl-purge` | tear the innsegl stack down AND delete its data volumes |
| `make innsegl-backup` | `pg_dump` the ledger and verify it against the sealed segments |
| `make backup-freshness` | age of the last verified backup, and whether its host copy landed |
| `make smoke` | the fresh-clone contract (OPS-004); takes the shipped projects down with volumes |
| `make smoke-down` | remove what a kept `make smoke` stack left |
| `make verify-branch` | verify every agent-signed commit on this branch before merging |
| `make verify-branch-selftest` | the branch gate, watched failing |
| `make innsegl-ca-rotate` | replace the Fulcio CA (see [ca-password-and-rotation.md](ca-password-and-rotation.md)) |
| `make innsegl-ca-rollback` | put an archived CA back |
| `make innsegl-ca-custody-init` | custody, once (see [ca-custody.md](ca-custody.md)) |
| `make ca-custody-up` | the CA key store and custodian |
| `make ca-custody-volumes` | the two custody trust volumes |
| `make ca-custody-ready` | is the store unlocked |
| `make ca-custody-stage` | mint the store's root and print it |
| `make ca-custody-restore` | restore custody from a backup |
| `make ca-custody-reset` | remove a CA key store nothing depends on, so `make update` provisions a fresh one (`CONFIRM=reset`) |
| `make ca-custody-switch` | Fulcio onto the store |
| `make innsegl-acme-credential FILE=<file>` | store the DNS provider's token for a public server certificate (ADR-0081, [gateway.md](gateway.md)); a changed token recreates a running core at once |
| `make ca-custody-back` | Fulcio onto the file CA |

`make update` in detail: refuses unless SPIRE and Rekor run; does nothing
when `.innsegl/deployed-commit` matches the checkout and the core runs.
Otherwise it checks the trust volumes and gets the images, once, then goes
through four steps in order: SPIRE's services, the log's, Fulcio, and
innsegl's own (`up -d --remove-orphans --no-build`). The deployed state is
the commit plus a checksum of the compose `.env`.

The images (`make innsegl-images`): nothing is loaded or built when the four
images already carry the commits of this checkout's inputs
(`scripts/image-bundle.sh current`); otherwise a matching bundle from `dist/`
is loaded, or the images are built.

A step runs only when what it reads has changed (ADR-0088, ADR-0092,
OPS-216 to OPS-219, OPS-224). `scripts/compose-up.py <compose args> state
[--recipe TARGET]... [--reads PATH]... [services]` prints one line, `<fingerprint> settled|unsettled`:

| The fingerprint covers | |
|---|---|
| the step's rendered compose definition | with the settings the step runs with |
| every path of the checkout a service of the step mounts | one-shot services included, so a new migration runs the step |
| the ID of every image the step runs | |
| every volume a service of the step reads at start | |
| the recipe of the step's own target, as `make -n` renders it | a change to another target is not a change to the step |
| the scripts that recipe names, and the scripts those name | not all of `scripts/`; a self-test is never followed. `scripts/compose-up.py recipe <target>` prints this part alone |
| `deploy/compose/`, without its Markdown files and without `.env` | `UPDATE_STEP_READS`. The settings file is not an input by its bytes: a setting reaches a step through the definition compose renders and the recipe make renders (ADR-0098). `scripts/env-set.sh FILE KEY VALUE` is how a script sets one line of it: the same value leaves the file untouched, a changed one is written where the line was |

An update whose commits touch only other targets, other scripts, tests or
documentation skips every step. The state is kept one input a line under
`.innsegl/update-steps/`, so a step that runs says which input changed:

```
update: log: what it reads has changed; it runs
update: log:   changed: script scripts/rekor-reindex.sh
```

A step that ran makes the steps after it run only when it replaced a
long-running container (ADR-0092); otherwise each is judged by its own state.

An update at the deployed commit and settings says `already up to date` only
when the core, and every long-running container a step recorded when it last
ran, is running. When one is not, it names the service and goes through the
steps.

`make update FULL=1` runs every step, at the deployed commit as well.

A step's own commands are not printed. `make update VERBOSE=1` prints them.

`settled` means every long-running service of the step is running, not
restarting, and healthy where it has a health check. A step is skipped when
its fingerprint is the one recorded after it last succeeded
(`.innsegl/update-steps/<step>`, written by `scripts/update-step.sh`) and it
is settled. Otherwise it runs whole, as before, and so does every step after
it. The update prints one line per step saying which. The first update with
this mechanism runs every step, because nothing is recorded yet.

After a good update, bundles in `dist/` for other commits are removed
(`scripts/image-bundle.sh prune`), and so are untagged images of innsegl's
own.

**Published images** (ADR-0087). After a merge, the `images` workflow builds
the four images for `linux/amd64` and `linux/arm64`, pushes them and signs
each one by digest. It is not one of a pull request's checks.
`scripts/image-registry.sh` names them, one image per input commit:

```
usage: image-registry.sh names | publish <file> | fetch | source | prune

<registry>/innsegl:<go commit>-<os>-<arch>
<registry>/innsegl-api:<go commit>-<ui commit>-<os>-<arch>
<registry>/innsegl-backup:<backup commit>-<os>-<arch>
<registry>/innsegl-ca-bootstrap:<go commit>-<os>-<arch>
```

`publish` skips a name the verifier already accepts for the workflow's own
identity, so a merge that changed none of an image's inputs builds nothing.
Before the first push it runs `scripts/image-secrets-check.sh` on the four
built images and pushes nothing when one holds a settings file, a password
file, a private key or a `.git` directory.
The build job cannot sign; the sign job checks nothing out and signs only a
digest of one of the four images. cosign is installed from one pin,
`scripts/cosign.pin`, by `scripts/cosign-install.sh <destination file>`,
which refuses a file that does not match it.

**A host that named a registry** has one source of images (ADR-0090): the
published ones. They are used as they are when they are already this
checkout's; otherwise they are fetched, and the update stops when one is not
published. It does not look for a bundle, and it builds only with
`make update INNSEGL_IMAGE_SOURCE=build`. A host that named no registry
takes a bundle for its commit, or builds. To opt in, add one line to
`deploy/compose/.env`:

```
INNSEGL_IMAGE_REGISTRY=ghcr.io/<org>/<name>
```

`scripts/image-registry.sh fetch` then, for each image: checks the name is
published; verifies a signature made by this repository's image workflow on
`main`, at a commit in the checkout's first-parent history; pulls by the
digest that was verified; checks the platform and the labels; and only then
gives it the name compose runs. The signer and issuer are fixed in the
script. No setting changes them or skips a check, and a refusal never falls
back to a build. cosign is installed into `.innsegl/tools/` from the pin.
After a good update, pulled images no longer in use are removed
(`scripts/image-registry.sh prune`).

Signing is proved on both sides of the update (OPS-190, OPS-191, #587):
`scripts/update-signing.sh before` runs the core's `innsegl signing-probe`
(`docker exec <prefix>-core`) first and, if it already fails, says so, so the
update is not blamed; `scripts/update-signing.sh after` runs it once the
services are up. A failure exits 1 with the reason and one repair line:
`innsegl doctor` on the operator machine ([doctor.md](doctor.md)); without
custody it also names `runbooks/ca-custody.md`, section "Signing stopped". Probe exit 36 (could not be set up) is
reported as that, not as a signing failure. A stack with no Fulcio
(`INNSEGL_FULCIO_URL` unset in the core) skips with `signing: not configured`.
A core built before the probe existed is not checked before the update
(`signing: not checked before the update`); that is no outage.

Every `up` goes through `scripts/compose-up.py` (OPS-165). Compose recreates
a service only when its own definition changes; a service that reads a key,
credential or config file at start would keep the old one. The script:

1. runs the one-shots that write those files (`innsegl-credentials`,
   `innsegl-s3-identities`, `sigstore-bootstrap`, `spire-bootstrap`, ...)
   and waits for them;
2. hashes each long-running service's start-read inputs: every volume it
   mounts read-only that no long-running service writes, and every
   read-only bind mount from this checkout;
3. runs the `up` with each hash in `INNSEGL_INPUTS_<SERVICE>`, which the
   compose files put in the service's `dev.innsegl.inputs` label;
4. with `-d`, waits for every long-running service the `up` started or
   replaced (OPS-179, #573): healthy when it has a health check, running
   and unrestarted for 5 s when it has none. One that stops, keeps
   restarting, turns unhealthy, or is not up within
   `INNSEGL_UP_WAIT_TIMEOUT` seconds fails the run with exit 1, its name
   and its last 30 log lines. The clock starts after compose returns, so an
   old container's slow stop is not counted. So `make update` and
   `make start` exit non-zero when the new core does not come up.

A changed input changes the label, so compose recreates that service and no
other. `scripts/compose-up.py <compose args> list` prints each service's
inputs. The first update with this mechanism recreates every labelled
service once, because the label was empty before.

| Service | Start-read inputs |
|---|---|
| `postgres` | ledger-owner password (used at first init only) |
| `innsegl-s3` | `identities.json` and its key; `object-store-start.sh` |
| `innsegl-core`, `innsegl-api`, `innsegl-sealer`, `innsegl-reconciler`, `innsegl-backup` | their ledger and object-store credentials; the core also the identity secret and admin JWKS; backup also `scripts/`, `runbooks/`, `deploy/compose/innsegl/` |
| `innsegl-trust-backup` | the trust volumes it backs up |
| `trillian-db` | `init.sql` (users reset at every start) |
| `trillian-log-server`, `trillian-log-signer` | the log database flags |
| `rekor` | its signing key and index credentials |
| `fulcio` | `serve.yaml`, CA key and password (`sigstore-fulcio-kms` under custody) |
| `spire-server`, `spire-agent`, `spire-oidc` | their `.conf` files, the authz policy, their keys |
| `spire-attestor-filter` | its rule file, `spire/attestor-filter.cfg` |

Every target that runs compose over the trust volumes (`innsegl-backup`,
`innsegl-verify`, `innsegl-init`, the `ca-custody-*` targets, ...) runs
`innsegl-trust-volumes` first (OPS-166).
Bringing the log up again passes Rekor's running host port, so a
recreated Rekor stays where `make start` put it (OPS-167).

### Host prerequisites (`install.sh`)

`install.sh` checks the core host before it runs anything, and names every
missing tool in one run with one install command for this OS: macOS from
`uname`, Debian/Ubuntu or Fedora from `/etc/os-release` (`ID`, `ID_LIKE`).
Any other OS gets the three lines, labelled. It installs nothing, and refuses
with nothing changed while one is missing.

| Tool | Why | Debian/Ubuntu | Fedora |
|---|---|---|---|
| Docker daemon, `docker compose` v2 | the stack | `sudo apt-get install -y docker.io docker-compose-plugin` | `sudo dnf install -y docker-ce docker-compose-plugin` |
| git 2.31 or later | version stamps, hooks | `sudo apt-get install -y git` | `sudo dnf install -y git` |
| make, python3, curl | every target; `compose-up.py`; setup and rotation scripts | `sudo apt-get install -y make python3 curl` | `sudo dnf install -y make python3 curl` |
| go 1.21 or later | `make build` (go.mod names the toolchain; 1.21 or later fetches it) | `sudo apt-get install -y golang-go` | `sudo dnf install -y golang` |
| openssl | `scripts/ca-rotate.sh` | `sudo apt-get install -y openssl` | `sudo dnf install -y openssl` |
| jq | `scripts/innsegl-migrate.sh` | `sudo apt-get install -y jq` | `sudo dnf install -y jq` |

On macOS the lines are Docker Desktop, `brew install <tool>` and
`xcode-select --install` for make. A client machine's tools are checked by
`innsegl connect` ([client-and-connect.md](client-and-connect.md)).

Developer tools pinned to what CI runs: golangci-lint v2.13.2, gobco v1.3.4
(`CONTRIBUTING.md`).

### Host hardening (`scripts/harden-host.sh`)

`install.sh` runs this after the prerequisite check and before the stack
comes up (ADR-0102). `install.sh --no-harden` skips it; `install.sh
--dry-run` prints what it would change. It can be run on its own at any time.

```
usage: harden-host.sh [--dry-run] [--ssh-from CIDR]... [--ports]

Hardens this host's SSH server and inbound firewall. A host that is already
hardened is left as it is.

  --dry-run         say what would change; change nothing
  --ssh-from CIDR   allow SSH from this network only (repeatable); the
                    default is the networks this host is on, and the address
                    this session came from
  --ports           only list the container ports published on a network
                    address, which the firewall does not filter
```

| Part | What it does | What it never does |
|---|---|---|
| SSH | writes `/etc/ssh/sshd_config.d/00-innsegl-hardening.conf` with `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin no`; runs `sshd -t`; reloads the server | turn passwords off for an account with no key in `~/.ssh/authorized_keys`; restart the server; touch a key or an account |
| Firewall (Debian, Ubuntu) | installs ufw when absent; `default deny incoming`, `default allow outgoing`; allows the SSH port from the host's private networks and the session's address; turns ufw on, now and at boot | change ufw when it is already on, or a host with firewalld or its own inbound rules; turn on over SSH with no terminal |
| Ports (`--ports`) | lists the container ports published on a network address | change where a port is published |

Over SSH the firewall first schedules its own undo (the transient unit
`innsegl-firewall-rollback`, after 300 seconds), turns on, and asks for a
second session to be opened. Pressing Enter cancels the undo. With no answer
the firewall turns itself off again.

Every line starts `host hardening:`. What was left undone is a `WARNING`
line on stderr. Exit 0 when it did what it safely could; 2 on a usage error.

To undo: remove the drop-in and reload the SSH server; `sudo ufw disable`.

| Setting | Default | What it is |
|---|---|---|
| `INNSEGL_INSTALL_HARDEN_CMD` | `scripts/harden-host.sh` | the command `install.sh` runs for this step |
| `INNSEGL_HARDEN_CONFIRM_SECONDS` | `300` | how long the firewall waits for the confirmation over SSH before it turns itself off |

## Settings

Stack mode (`scripts/stack-mode.sh`):

| Signal | Meaning |
|---|---|
| `INNSEGL_STACK=dev\|live` | wins |
| `.innsegl/stack-mode` in this checkout or its main worktree | written by `make dev-stack` |
| neither | live |

A dev stack: names prefixed `innsegl-dev` (overlays in `deploy/compose/dev/`),
trust volumes prefixed `innsegl-dev-trust`, host folders under
`~/.innsegl/dev/`, loopback bind only. The trust domain is unchanged.

Make variables and environment (defaults in brackets):

| Name | Used by | Meaning |
|---|---|---|
| `COMPOSE_ENV_FILE` | all | [`deploy/compose/.env`] |
| `INNSEGL_CODESIGN_IDENTITY` | build (macOS) | the identity to sign with, a SHA-1 hash or a name `security find-identity -v -p codesigning` lists; `none` leaves the binary unsigned [the newest-issued `Developer ID Application`] |
| `INNSEGL_SPIRE_JWT_ISSUER` | all | [`http://spire-oidc:8080`] |
| `INNSEGL_IMAGE` | verify-commit | [`innsegl:local`] |
| `REPO` | up-here, innsegl-init | `host/org/name`, default from `origin`; for innsegl-init a host path |
| `INNSEGL_MCP_ADMIN_LISTEN` | up-here | [empty: the identity lifecycle is served on no listener, ADR-0083] |
| `INNSEGL_CORE_ALSO` | up-here | empty keeps the compose default |
| `INNSEGL_REBASE_BRANCH`, `INNSEGL_REBASE_REPOS` | up-here | both or neither |
| `INNSEGL_WRITES_LOG_DIR`, `INNSEGL_WRITES_REPOS` | up-here | [`/harness-log`, empty] |
| `INNSEGL_LOG_DIR`, `INNSEGL_GATEWAY_CA_HOST_DIR`, `INNSEGL_BACKUP_HOST_DIR` | up-here | [`~/.innsegl/log`, `~/.innsegl/ca`, `~/innsegl-backups`] |
| `INNSEGL_IMAGE_PLATFORM`, `INNSEGL_IMAGE_BUNDLE` | image-bundle, update | [`linux/amd64`, `dist/` for this commit] |
| `INNSEGL_IMAGE_REGISTRY` | update, image-publish | where the published images are (lower case, no scheme). Read from `deploy/compose/.env`. Unset: a host takes a bundle or builds |
| `INNSEGL_IMAGE_WAIT`, `INNSEGL_IMAGE_WAIT_STEP` | update | [`900`, `15`] seconds an update waits for an image CI has not published or signed yet, and how often it asks again (ADR-0093). The time is one budget for all four names; a name that is missing is still asked for once more when the names before it used it up. `0`: refuse at once. Every check is made as without the wait |
| `INNSEGL_IMAGE_SOURCE` | update | `build`: build on this host although a registry is named. No other value |
| `INNSEGL_IMAGE_SIGNER`, `INNSEGL_IMAGE_ISSUER`, `COSIGN` | image-publish | the signing identity and its provider to look for; the verifier [`cosign`]. A host ignores the first two |
| `INNSEGL_PUSH_ATTEMPTS`, `INNSEGL_PUSH_WAIT` | image-publish | attempts per push [`4`], and seconds before the second, doubled after [`5`]. A push the registry refuses is tried again; nothing is rebuilt and no check is repeated or skipped |
| `INNSEGL_SUITE_SHARD`, `INNSEGL_SUITE_WEIGHTS` | `scripts/test-suite.sh packages` | `<i>/<n>` prints shard i of n of the suite and nothing else; CI runs the suite as four. Balanced by [`scripts/test-suite-weights.txt`]. Unset: the whole suite |
| `INNSEGL_PULL_ATTEMPTS`, `INNSEGL_PULL_WAIT`, `INNSEGL_PULL_PARALLEL` | `scripts/pull-test-images.sh` | attempts per image [`4`], seconds before the second attempt, doubled after [`5`], images pulled at a time [`4`]. The script pulls every image the tests start before any test runs: those a compose file pins and every Go `...Image` constant, never one built here. `--list` prints them. CI runs it in each job that starts containers |
| `INNSEGL_REKOR_PORT` | many | [`scripts/rekor-port.sh`, compose default `23000`] |
| `INNSEGL_BIND` | compose | [`127.0.0.1`] |
| `INNSEGL_UP_WAIT_TIMEOUT` | every `up` | seconds to wait for the services it started [`600`] |
| `DIR` | link | the repository |
| `COMMIT`, `DEMO_REPO` | verify-commit | the commit, and the repository identifier it is in |
| `ARGS` | innsegl-init | flags passed to `innsegl init` |
| `BASE` | verify-branch | [`origin/main`] |
| `INNSEGL_BACKUP_DIR` | innsegl-backup | [`backups`] |
| `INNSEGL_BACKUP_MARKER` | innsegl-core | the backup service's marker, mounted read-only; `/_core/status` reports it as `ledger_backup` for `innsegl doctor` |
| `INNSEGL_DEPLOYED_MARKER` | innsegl-core | the commit the deployment was last updated to, on the `innsegl-deployed` volume, mounted read-only; `make update` writes it there after its own marker, and `/_core/status` reports it as `deployed` for `innsegl status`. A failed write is said and does not fail the update |
| `INNSEGL_TEST_KEEP_STACK` | smoke | `1` keeps the stack |
| `INNSEGL_DESTROY_TRUST_ROOT` | teardown guard | name a trust volume to really remove |

## Files, volumes, containers

Compose files in `deploy/compose/`: `spire.yml`, `sigstore.yml`,
`innsegl.yml`; overlays `innsegl.custody.yml`, `sigstore.keycustody.yml`,
`dev/*.yml`.

Host folders. The services run as uid 1000 and write three folders of the
host: `~/.innsegl/log`, `~/.innsegl/ca` and `~/innsegl-backups`. On Linux a
folder keeps its host owner inside a container, so the stack expects to be
started by the host user with uid 1000. `make start` and `make update` make
the folders (`scripts/host-dirs.sh`) and ask whether the services can write
them. A log folder they cannot write is refused before anything starts,
with the `chown` that repairs it, because the core does not start without
it; the other two are named in a warning (OPS-237, PROPOSED). On macOS the
runtime maps owners and the question is the user's own.

Trust volumes (`deploy/compose/trust-volumes.sh names`; prefix
`innsegl-trust`, external to every project, label `dev.innsegl.trust-root`):

| Suffix | Holds |
|---|---|
| `ledger-data` | the hash chain and every event body |
| `identity-secret` | the pseudonymisation secret |
| `fulcio-pki` | the Fulcio CA key, certificate and password |
| `rekor-key` | the Rekor signing key |
| `trillian-db` | the transparency log |
| `history` | the trust history |

Custody adds `innsegl-trust-ca-store` and `innsegl-trust-ca-custody`.
`scripts/teardown-guard.sh` stands in front of every `down -v` and refuses
to remove a trust volume.

Containers (live names; dev adds `-dev`): SPIRE `innsegl-spire-*`; Sigstore
`innsegl-sigstore-*`; innsegl `innsegl-postgres`, `innsegl-db-init`,
`innsegl-s3`, `innsegl-s3-identities`, `innsegl-object-init`,
`innsegl-identity-init`, `innsegl-core`,
`innsegl-api`, `innsegl-backup`; by profile `innsegl-init` (`init`),
`innsegl-reconciler` and `innsegl-sealer` (`separate`),
`innsegl-trust-backup` (`trust-backup`),
`innsegl-canary` (`canary`).

The core is `innsegl-core` (`innsegl-dev-core` on a dev stack): it runs
`innsegl serve`, the MCP server and the gateway, with the sealer, reconciler
and reaper by default. Its name before RM-346 (#594) stays an alias for one
release on the `innsegl-mcp-clients` network:

    innsegl-mcp     old name; DNS alias only, removed in the next release

The first `make update` onto RM-346 removes the old container
(`--remove-orphans`) and starts `innsegl-core` on the same volumes;
`update-signing.sh before` probes the old container when the new one is not
there yet. The compose project (`innsegl-core`), volume names, network names
and SPIFFE ID are unchanged.

Host ports (all `127.0.0.1` unless `INNSEGL_BIND`): health
`28081`, gateway `28095` (bind), dashboard `8082` and `8443`
(bind), Fulcio `5555`, Rekor `23000`, SPIRE OIDC `28443`, admin relay `18081`.

Local state: `.innsegl/stack-mode`, `.innsegl/deployed-commit` (`-dev` on a
dev stack), `deploy/compose/.rekor-tlog-id`, `dist/`.

## Exit codes and error classes

| Script | Code | Meaning |
|---|---|---|
| `stack-mode.sh` | 2 | the marker holds something other than dev or live |
| `stack-mode.sh` | 4 | REFUSED: dev stack with a non-loopback bind, or a legacy trust prefix |
| `stack-mode.sh` | 5 | REFUSED: a live-named stack is running here |
| `teardown-guard.sh` | 9 | REFUSED: would have destroyed a trust volume |
| `image-bundle.sh` | 1 | refused (dirty tree, or a bundle that fails its checks); `current`: the images are not this checkout's |
| `image-registry.sh` | 1 | refused (no registry named, capitals in it, a dirty commit) or a push failed; `fetch`: an image is not published or has no accepted signature when the wait ends, or is not this checkout's |
| `image-secrets-check.sh` | 1 | an image holds something that looks like a secret, or could not be read |
| `cosign-install.sh` | 1 | refused: no checksum for this platform, the download failed, or the file does not match the pin |
| `update-step.sh unchanged` | 0, 1 | skip the step; run it |
| `make update` | 2 | SPIRE or Rekor is not running |
| `update-signing.sh` (`make update`) | 1 | after the update, signing fails or the probe could not be set up; reason and repair line printed |
| `update-signing.sh before` | 35, 36 | the probe's own code; never stops the update |
| `compose-up.py` (`make update`, `make start`) | 1 | a service the `up` started did not come up; named, with its last log lines |
| `codesign-cli.sh` (`make build`) | 1 | the identity asked for is not held, or `codesign` failed |
| `client-restart.sh` | 1 | not restarted: no service, it runs another binary (named), or the restart failed; or restarted and it did not answer within the timeout |
| `link-bin.sh` (`make build`) | 0 | always: a link it cannot make, or a file there that is not a link, is a warning |

## Tests

- `test/deploy/topology_test.go` (OPS-007, OPS-008), `adminlistener_test.go` (OPS-215), `buildonce_test.go`, `imagebundle_test.go`,
  `hostports_test.go`, `bindaddress_test.go` (OPS-127), `oneprocess*_test.go`,
  `volumeowner_test.go`, `destructivetag_test.go`, `awkportable_test.go` (OPS-134)
- `test/deploy/hostdirs_test.go` (OPS-237)
- `test/deploy/custody/devstack_test.go` (OPS-033, OPS-127, OPS-129),
  `trustroot_test.go` (OPS-031 to OPS-047)
- `test/deploy/lifecycle/updateenv_test.go` (OPS-135),
  `startinputs_test.go` (OPS-165 to OPS-167, PROPOSED), `upwait_test.go` (OPS-179, PROPOSED), `updatesigning_test.go` (OPS-190, OPS-191, PROPOSED), `updatesteps_test.go` (OPS-216 to OPS-219, PROPOSED: an update step runs only when what it reads changed), `corename_test.go` (OPS-197, PROPOSED: the core container is `innsegl-core`)
- `test/deploy/deploytest`: the container harnesses and compose helpers the
  `test/deploy` packages share. The container-heavy tests are split across
  `ledgerdb`, `objectstore`, `lifecycle` and `custody` so each package runs
  well inside `go test`'s ten-minute `-timeout` (`scripts/test-no-skips.sh`
  prints each package's runtime).
- `test/deploy/imageworkflow_test.go` (OPS-220 to OPS-223, PROPOSED: every target that starts a container passes `deploy-gate`; the image workflow runs after a merge and only its sign job can sign; every copy of the verifier pin equals `scripts/cosign.pin`; a host that named a registry never builds unless asked)
- `test/deploy/referencedocs_test.go` (DOC-001, PROPOSED); `devpins_test.go` (OPS-196, PROPOSED: install hints name the CI pins)
- `scripts/stack-mode-selftest.sh` (OPS-129), `innsegl-update-selftest.sh`,
  `image-bundle-selftest.sh`, `image-registry-selftest.sh`, `image-secrets-check-selftest.sh`, `cosign-install-selftest.sh`, `install-selftest.sh` (OPS-195, OPS-252, PROPOSED), `harden-host-selftest.sh` (OPS-240 to OPS-251, OPS-253, PROPOSED), `setup-link-selftest.sh`,
  `test-suite-selftest.sh` (also the shards: every package in exactly one), `pull-test-images-selftest.sh` (a failed pull is tried again; one that never works fails the run), `coverage-merge-selftest.sh`, `worktree-link-selftest.sh` (OPS-040, OPS-041),
  `codesign-cli-selftest.sh` (OPS-169, PROPOSED), `client-restart-selftest.sh`
  (OPS-170, PROPOSED), `link-bin-selftest.sh` (OPS-171, PROPOSED), `innsegl-migrate-selftest.sh` (OPS-168, PROPOSED, #560)
- `test/smoke/*_test.go` (OPS-004 to OPS-006, OPS-014 to OPS-018)

## Decisions

- [ADR-0010](../docs/adr/0010-self-hosted-sigstore-is-the-shipped-default.md) self-hosted Sigstore
- [ADR-0022](../docs/adr/0022-a-compose-project-per-test-process-for-the-shipped-spire-stack.md) compose project per test process
- [ADR-0029](../docs/adr/0029-compose-self-hosted-sigstore-as-its-own-project-joined-to-spires-oidc-network.md) Sigstore as its own project
- [ADR-0056](../docs/adr/0056-a-single-machine-deployment-runs-the-loops-in-the-mcp.md) loops in the MCP
- [ADR-0067](../docs/adr/0067-the-developer-machine-runs-a-development-stack-never-the-live-one.md) developer machine stack
- [ADR-0070](../docs/adr/0070-build-once-deploy-a-verified-image-bundle.md) image bundle
- [ADR-0072](../docs/adr/0072-a-development-stack-is-never-the-live-one.md) dev stack
- [ADR-0087](../docs/adr/0087-ci-publishes-signed-images-and-a-host-deploys-only-one-it-verified.md) CI publishes signed images
- [ADR-0088](../docs/adr/0088-an-update-runs-a-step-only-when-what-that-step-reads-has-changed.md) an update step runs only when its inputs changed
- [ADR-0092](../docs/adr/0092-a-steps-inputs-from-the-makefile-and-scripts-are-what-the-step-runs.md) a step's inputs from the Makefile and scripts are what it runs
- [ADR-0102](../docs/adr/0102-the-installer-hardens-the-core-host.md) the installer hardens the core host
- [ADR-0089](../docs/adr/0089-a-host-deploys-only-a-commit-an-approver-signed-for.md), [ADR-0090](../docs/adr/0090-one-gate-in-front-of-every-start-and-one-command-to-deploy.md) deployment approval, one gate, one command

## Runbooks

- [cutover.md](../runbooks/cutover.md)
- [backup-ledger.md](../runbooks/backup-ledger.md)
- [spire-admin-access.md](../runbooks/spire-admin-access.md)
