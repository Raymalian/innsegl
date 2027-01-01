# Deploying, and deployment approval

## Purpose

A merge to `main` and a deployment are two decisions. A host that has an
approvers file runs only a commit an approver signed for
([ADR-0089](../docs/adr/0089-a-host-deploys-only-a-commit-an-approver-signed-for.md)),
and there is one gate in front of every way of starting the stack and one
command to deploy
([ADR-0090](../docs/adr/0090-one-gate-in-front-of-every-start-and-one-command-to-deploy.md)).

## The one command

On the operator's machine:

```sh
innsegl update server
innsegl update client
```

| Command | It does |
|---|---|
| `innsegl update server` | shows the head of `origin/main`, asks to confirm, signs the approval with the approver's key, pushes it, then runs `innsegl-update --yes` on the host over SSH in a login shell. The host fetches, checks the approval, verifies the commit signatures, fast-forwards and updates |
| `innsegl update client` | fetches, moves the checkout to the newest approved commit, builds, installs and restarts the client |

When the operator's machine cannot reach the host:
`innsegl update server -approve-only`, then `innsegl-update` on the host.

`innsegl update server` can be run again for a commit that is already
approved: the approval on `origin` stands, nothing is signed a second time,
and the update on the host is run.

It works from the checkout, and from anywhere once it has been run there.

```
usage:
  innsegl update client                        update this workstation's client
  innsegl update server                        approve and update the deployment host
  innsegl update server -approve-only          sign the approval; do not contact the host

innsegl update client moves the checkout forward to the newest approved commit
of origin/main, then builds, installs and restarts the client. On a
workstation with no client approvers file it moves to the head, and says so.

innsegl update server shows the head of origin/main, asks to confirm, signs the
approval with the approver's key and pushes it, then runs the host's own
update over SSH. The host fetches, checks the approval, verifies the commit
signatures, and only then updates. -approve-only is for a host this machine
cannot reach: run innsegl-update on the host afterwards.

Flags:
  -checkout <dir>   the innsegl checkout; default: the one this is run in,
                    else the one used last
  -commit <commit>  server only: approve this commit, not the head of origin/main

Exit status:
  0   updated, or nothing to do
  2   usage: the command line was not understood, or no checkout was found
  37  a step failed or was refused; what it printed says why
```

## What passes the gate

`make deploy-gate` refuses when the checked-out commit is not approved.
Every Makefile target whose recipe starts a container runs it first: `start`,
`update`, `innsegl-up-here`, `innsegl-here-services`, and each target that
starts one part of the stack. A test reads the Makefile and fails when one
does not (OPS-223). There is no setting that passes the gate.

| Way of starting or changing the stack | Asks for approval |
|---|---|
| `innsegl update server` (operator's machine) | yes, on the host |
| `innsegl update client` (workstation) | yes, with the client's own approvers file |
| `innsegl-update` (host) | yes, before the new code is checked out; goes to the newest approved commit |
| `make update`, `make start`, `make innsegl-up-here` and the per-part targets (host) | yes, for the commit that is checked out |
| `innsegl-update --rollback` (host) | returns to a commit this host already ran |

`innsegl-update` also verifies the signature of every new commit, with
`scripts/verify-commit-here.sh`: the image of the running core, the checkout
mounted read-only, and the core's own certificate authority, log and trust
history. The host needs Docker and no Go toolchain.

Only `VERDICT: VERIFIED` is admitted, with one exception (ADR-0101): a
dependency update. It is written by the dependency bot and signed by the
hosting platform, so the verifier calls it `UNATTRIBUTED`. The update admits
it when `scripts/dependency-bot-commit.sh` finds the bot as author, the
hosting platform as committer and a good signature from a key in
`deploy/trust/dependency-bot-signer.asc`. Both the script and the key file
are read from the checkout already deployed. Any other unattributed commit
is refused.

`innsegl-update` is the stronger check: it decides with the copy of the
script that is already deployed, before the new code is there.

## Commands

```
usage: deploy.sh [<commit>]
usage: deploy-approval.sh approve [--yes] [<commit>] | check <commit> | newest <from> <to> | required
```

The scripts are what `innsegl update` runs; they are not typed by hand.

| Command | Where | Does |
|---|---|---|
| `scripts/deploy.sh` | operator's machine | run by `innsegl update server`: approve, then update the host |
| `scripts/deploy-approval.sh approve` | operator's machine | run by `innsegl update server -approve-only`: sign the tag `deploy/<commit>` and push it |
| `scripts/client-pull.sh` | workstation | run by `innsegl update client`: move to the newest approved commit |
| `make deploy-gate` | host | exit 0 when the checked-out commit is approved, or when the host has no approvers file |
| `scripts/deploy-approval.sh check <commit>` | host | the same answer for any commit |
| `scripts/deploy-approval.sh newest <from> <to>` | host | the newest approved commit of the first-parent line |
| `innsegl-update` | host | update to the newest approved commit and no further; refuse when nothing new is approved. Ends with `make update`. With no new commit at all it still runs `make update` at the commit already deployed, so a changed setting in the compose `.env` is applied and a stopped service is started; `make update` says "already up to date" when nothing differs |
| `scripts/verify-commit-here.sh <commit>` | host | verify one commit of the checkout with the running core's image. Exit status is the verifier's; 4 when the core is not running |
| `scripts/dependency-bot-commit.sh <repository> <commit>` | host | exit 0 when the commit is a dependency update with a good signature from a pinned key; 1 with the reason when it is not |

## Setting it up

On the approver's machine, once. The key file can be the public half when an
agent holds the private key; name that agent's socket when it is not the
session's own:

```sh
git config innsegl.approverKey <path to your SSH key file>
git config innsegl.approverAgent <path to the agent's socket>
git config innsegl.deployHost <the host, as ssh names it>
```

On a workstation, once, so its client moves only to an approved commit:

```sh
mkdir -p ~/.innsegl/client && echo "<name> <key type> <public key>" >> ~/.innsegl/client/approvers
```

On the host, once. One approver a line, `<name> <key type> <public key>`:

```sh
mkdir -p ~/.innsegl && echo "<name> <key type> <public key>" >> ~/.innsegl/approvers
sudo ln -s <checkout>/scripts/innsegl-update.sh /usr/local/bin/innsegl-update
```

## Settings

| Setting | Read by | Meaning |
|---|---|---|
| `INNSEGL_APPROVER_KEY` | `innsegl update server` | the approver's SSH key file. Default: `git config innsegl.approverKey` |
| `INNSEGL_APPROVER_AGENT` | `innsegl update server` | the socket of the agent that holds the key. Default: `git config innsegl.approverAgent`, else the session's own agent |
| `INNSEGL_DEPLOY_HOST` | `innsegl update server` | the host, as ssh names it. Default: `git config innsegl.deployHost` |

No setting turns the check off or names another approvers file.

## Files

| Path | Where | Holds |
|---|---|---|
| `~/.innsegl/approvers` | host | who may approve, in git's allowed-signers format. Its existence turns the check on; an empty file approves nobody |
| `~/.innsegl/client/approvers` | workstation | the same, for what `innsegl update client` may move to (ADR-0091). It does not gate a stack started on that machine |
| `refs/tags/deploy/<commit>` | repository | one signed tag per approved commit |

## Exit codes

| Command | Exit | Meaning |
|---|---|---|
| `deploy-approval.sh` | 0 | done, approved, or approval is not enforced here |
| `deploy-approval.sh` | 1 | refused or not approved: no tag, no signature, a key that is not listed, or a tag for another commit |
| `deploy.sh` | 1 | no host named, the approval was not made, or the host's update failed or was refused. An approval that was made stands |
| both | 2 | usage |
| `innsegl update` | 0 / 2 / 37 | updated or nothing to do / usage or no checkout found / a step failed or was refused |

## Tests

- `scripts/deploy-approval-selftest.sh`: real signatures, every refusal driven, a key held by an agent
- `scripts/deploy-selftest.sh`: the approval first, the host after
- `scripts/client-pull-selftest.sh`: a client moves only to an approved commit
- `cmd/innsegl/updatecli_test.go`: which steps `innsegl update` runs, in which order, and that a failed step stops the rest
- `scripts/innsegl-update-selftest.sh` cases 10 to 15
- `scripts/innsegl-update-selftest.sh` cases 17 to 22: a dependency update is admitted with the pinned key and refused with another key, another author, no signature or a failed verdict; the shipped key checks a real dependency update
- `scripts/verify-commit-here-selftest.sh`: the image, the mounts and the settings the verifier is run with
- `scripts/update-selftest.sh`: the update stops before anything when the commit is not approved
- `test/deploy/imageworkflow_test.go` OPS-223: every target that starts a container passes the gate

## Needs

git 2.34 or later, `ssh-keygen` and `gpgv` on the host. SSH from the
approver's machine to the host for `innsegl update server`.

## A host whose update command is older than ADR-0101

Such a host refuses at the first dependency update, and the copy of the
command it runs is the one that refuses. It takes the newer copy once. On
the host, after the commit has been approved, with `<checkout>` the
deployment's checkout and `<commit>` the approved commit:

```bash
git -C <checkout> fetch origin main
git -C <checkout> worktree add --detach /tmp/innsegl-newer <commit>
INNSEGL_UPDATE_REPO=<checkout> INNSEGL_VERIFY_REPO=<checkout> /tmp/innsegl-newer/scripts/innsegl-update.sh
git -C <checkout> worktree remove /tmp/innsegl-newer
```

The newer copy runs every gate: the approval, the fast-forward, the merge
commits and the signatures. After it the host updates as usual.
