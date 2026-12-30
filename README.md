# innsegl

Innsegl records what AI agents do from their own model traffic, gives each
agent run a short-lived identity, and signs the commits an agent makes under
that identity: an attested SPIFFE workload, a short-lived Fulcio
certificate, and a Rekor transparency-log entry, so anyone can verify who —
or what — made a commit with no access to innsegl's own database. It ships
its own self-hosted Fulcio and Rekor by default
([ADR-0010](docs/adr/0010-self-hosted-sigstore-is-the-shipped-default.md)),
so no account and no third-party service is required. A dashboard shows the
resulting ledger.

## Quickstart

On the host that runs the core you need Docker with compose v2, git, make,
python3, curl, and the Go toolchain `go.mod` names (`go 1.27.1`):

```sh
git clone https://github.com/Raymalian/innsegl.git
cd innsegl
make build
./install.sh ~/path/to/project
```

`install.sh` checks the prerequisites, the binary `make build` wrote among
them, and refuses before changing anything if one is missing. Then it
hardens the host, brings the stack up, rebuilds the binary, and installs the
commit hook in `~/path/to/project`.

Hardening the host means: on a Linux server, SSH password login and root
login are turned off, and an inbound firewall is turned on. Each change is
printed as it is made. A host that is already hardened is left alone, an
account with no SSH key keeps its password login, and over SSH the firewall
turns itself off again unless you confirm that a second session still gets
in. `./install.sh --dry-run` shows what would change; `--no-harden` skips
the step ([reference](reference/stack-and-make.md)).
The core mounts no project folder: it reads each repository from its own
mirror, which a connected machine pushes to.
It prints the dashboard's address and, while no account exists, a one-time
setup link.

Then connect each machine that runs agents — this one too. Sign in to the
dashboard, open **Account**, choose **Connect a machine**, and run the
command it shows on that machine:

```sh
innsegl connect https://<core-name>:28095 --token <ie_…> --ca-fingerprint sha256:<hex> ~/path/to/project
```

The token is single use and lives 15 minutes. `--ca-fingerprint` fetches
the core's CA once and checks it; `--ca <file>` gives the CA file instead.
Without one of the two, `connect` refuses: the core is never trusted on
first use. `--hardened` also locks the harness down, and `--egress-control
<file>` with it limits the sandbox's network to the hosts in a file. A token
can also be minted on the core with `innsegl accounts enrol-token …`.

## Update an enrolled workstation

From the Innsegl checkout, run:

```sh
innsegl update client
```

This moves the checkout to the newest approved commit of `origin/main`, builds and installs the client release,
then restarts the existing client service and waits for it to answer. The
installer shows the source, destination, and expected SHA-256 before sudo can
prompt for your administrator password. On failure it names the failed step
and gives a retry hint.
`make install-release SHOW_COMMAND=1` prints the privileged command and
still runs the installer in a terminal.
If you already pulled, run `make update-client` to use the current checkout.

For a client service still pointing at an older checkout, run
`innsegl connect --update --service` with your existing managed-settings options
and flags, then retry the update.

## Update the core

From the Innsegl checkout on the approver's workstation, run:

```sh
innsegl update server
```

It shows the head of `origin/main`, asks to confirm, signs an approval with
the approver's key and pushes it, then runs the host's own update over SSH.
The host deploys only a commit an approver signed for
([ADR-0089](docs/adr/0089-a-host-deploys-only-a-commit-an-approver-signed-for.md)):
it fetches, checks the approval, verifies the commit signatures, and only
then updates. It moves forward only, and refuses a `main` that was rewritten
or moved back.

The host builds nothing. It pulls the images CI built for that commit and
runs them only when their signature verifies
([ADR-0087](docs/adr/0087-ci-publishes-signed-images-and-a-host-deploys-only-one-it-verified.md)),
and waits for an image that is not published yet. A step of the update runs
only when something it reads has changed, and restarts only the services
whose image or settings changed.

`innsegl update server -approve-only` signs the approval without contacting
the host; run `innsegl-update` on the host afterwards. One-time setup of the
approver's key and the host's approvers file is in
[`reference/deploy-approval.md`](reference/deploy-approval.md).

## Backups

The core takes a backup of the ledger once a day and proves it: the dump is
restored and checked against the sealed segments before it counts. The
newest 14 verified backups are kept, in a volume and in a host folder
outside the container runtime.

A deployment can also keep an encrypted copy outside the host, in an
S3-compatible bucket
([ADR-0094](docs/adr/0094-a-verified-backup-is-kept-in-bounded-number-and-an-encrypted-copy-leaves-the-host.md),
[ADR-0095](docs/adr/0095-the-backup-has-no-route-out-and-a-gated-uploader-carries-the-encrypted-copy.md)).
Each backup is encrypted on the host to a public key whose private key is
kept off the host, so neither the bucket's keeper nor the host can read a
copy. The service that reads the ledger has no route out; a separate
uploader reads only the encrypted files and reaches only the bucket's host.

On the core host, `make backup-freshness` reports the age of the last
verified backup and whether each copy landed. Settings are in
[`reference/ledger-and-segments.md`](reference/ledger-and-segments.md), and
setup and restore in [`runbooks/backup-ledger.md`](runbooks/backup-ledger.md).

## What gets installed where

On the core host, by `install.sh`:

| | |
|---|---|
| the host (Linux) | `/etc/ssh/sshd_config.d/00-innsegl-hardening.conf`, and ufw turned on with its rules (Debian, Ubuntu), by `scripts/harden-host.sh` |
| the stack | Docker containers, via `make start` — SPIRE, self-hosted Sigstore, and innsegl itself |
| each `DIR` argument | its `prepare-commit-msg` hook, the same as `innsegl link <dir>` (or `make link DIR=<dir>`) |

`install.sh` writes no Claude Code settings. Those are `innsegl connect`'s,
on every machine. Nothing is put on PATH for signing: an agent's commits are
signed through the gateway, and a human commits with plain git.

On a machine, by `innsegl connect`:

| | |
|---|---|
| `~/.innsegl/client/` | the machine's key (`key.pem`, mode 0600), its certificate, the trust bundle, the core's CA, the client's proxy CA and `core.json`. The sandbox denies `~/.innsegl` to an agent's shell, so an agent cannot read the key |
| the client service | `innsegl client serve`, a LaunchAgent (macOS, `~/Library/LaunchAgents/dev.innsegl.client.plist`) or a systemd user unit (Linux, `innsegl-client.service`). It listens on `127.0.0.1:28195` as Claude Code's HTTPS proxy, sends model requests to the core over the machine's certificate, and renews it at half-life. `GET /_client/status` shows the installation, the certificate's expiry and whether the core answers. `--no-service` skips it |
| Claude Code managed settings | the system managed-settings file: the proxy and its CA, telemetry, and two hooks — `innsegl hook pre-tool-use` on `PreToolUse` (Bash), and `innsegl hook session` on the session's start, each prompt, subagents, directory changes and the end. With `--hardened`, also the lockdown and the sandbox. After writing, `connect` checks that Claude Code loaded the file |
| each `DIR` argument | its `prepare-commit-msg` hook, the same as `innsegl link <dir>` |

Every one of these is additive. Settings you already have are left exactly
as they were, and each file gets a timestamped backup the moment before it
is changed for the first time. Running it again changes nothing that is
already in place. Writing the system path needs an administrator; when it
is not writable, `connect` prints the one command to run, before it spends
the token.

Machine enrollment outlives the 24-hour traffic certificate (ADR-0085).
Updated clients retain separate device proof in `recovery-key` (mode 0600)
and recover automatically after extended offline periods when the installation
is still authorized. Recovery preserves the installation identity and pending
data. It cannot bypass suspension or revocation. `innsegl status` reports
recovery attempts, failures and the next retry; `innsegl doctor` distinguishes
automatic recovery from required owner authentication.

Upgrade the core and apply its schema migrations before upgrading clients.
Existing clients enroll device proof using their still-valid certificate;
new enrollments register it with the enrollment token. An already expired
legacy enrollment without device proof needs one authenticated replacement:
obtain a fresh token from the account page and run
`innsegl connect <core-url> --replace --token <fresh-token> --ca <trusted-ca-file>`.
Use `innsegl connect --pause` and restart the harness to work without capture.

## How an agent is recorded

Nothing in the agent is configured to talk to innsegl. The client service is
the harness's HTTPS proxy, so the core's gateway sees every model request: it
registers the agent's run, records what the run does, and ends the run, all
from that traffic (ADR-0057, ADR-0058). The commit hook adds the run's
trailers to an agent's `git commit` and has the core sign it (ADR-0059).

Innsegl's MCP listener was removed in ADR-0084. Remove any manual Innsegl
MCP server entry from the harness when upgrading. The gateway and commit
hook handle capture and signing.

Agent commits are authored as an unlinked agent address by default. To author
them as yourself in one repository, run `innsegl author repo <path> operator`
on the machine; [`runbooks/commit-author.md`](runbooks/commit-author.md) has
the whole procedure.

To end a run you know is over, on the core host:

```sh
make innsegl-retire RUN=<run_id>
```

## When the core is down

Claude Code keeps working. When the core does not answer, the client sends
model requests straight to the provider and keeps a signed, hash-chained
journal of them, which the core checks and records when it is back. A
session's end and the harness's telemetry are kept the same way. Only a
client service that is not running stops a prompt, with a message saying so.

`innsegl status` says what is up and what is down between the machine and
its core, the versions, and what the machine may record. It exits non-zero
and names whatever is down.

To use Claude Code without innsegl for a while:

```sh
innsegl connect --pause     # sets the managed settings aside, unchanged
innsegl connect --resume    # puts them back
```

Restart Claude Code after either.

## Uninstall

On a machine, `innsegl connect --disconnect` removes exactly the managed
settings keys `connect` wrote — and what an older `install.sh` wrote —
stops and removes the client service, and deletes `~/.innsegl/client`.
Before deleting the key it revokes the machine's installation on the core.
If the core cannot be reached, it says so, and the machine is revoked from
the dashboard's Account page instead.

On the core host, `./install.sh --uninstall` removes the `innsegl-commit`
symlink an older install put on PATH, if one is still there. It does not stop
or delete anything running. To do that:

```sh
make innsegl-down     # stop innsegl, keep the ledger and the signed history
make innsegl-purge    # stop innsegl AND delete its data volumes
```

An install from before the gateway wired six hooks into
`~/.claude/settings.json` and an `innsegl` MCP entry into `~/.claude.json`.
`./install.sh --uninstall-legacy` removes exactly those.

## More

[`deploy/compose/README.md`](deploy/compose/README.md) is the full
reference: what the stack is made of, how to boot it by hand, the
`make smoke` first-run contract, and what it deliberately does not expose.
[`reference/`](reference/README.md) has one page per part of innsegl, every
command and make target, and [`runbooks/`](runbooks/README.md) the operator
procedures.
