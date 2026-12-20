# Deploying, and deployment approval

## Purpose

A merge to `main` and a deployment are two decisions. A host that has an
approvers file runs only a commit an approver signed for
([ADR-0089](../docs/adr/0089-a-host-deploys-only-a-commit-an-approver-signed-for.md)),
and there is one gate in front of every way of starting the stack and one
command to deploy
([ADR-0090](../docs/adr/0090-one-gate-in-front-of-every-start-and-one-command-to-deploy.md)).

## The one way to deploy

On the approver's machine:

```sh
make deploy
```

It shows the commit, asks to confirm, signs the approval with the approver's
key, pushes it, and then runs `innsegl-update --yes` on the host over SSH,
in a login shell so it has the environment the operator has there.
The host checks the approval itself before it changes anything.

When the approver's machine cannot reach the host, the same two steps by
hand: `make approve` on the approver's machine, then `innsegl-update` on the
host.

## Updating everything

| Machine | One command | It does |
|---|---|---|
| approver's machine | `make deploy` | approve, then on the host: fetch, check the approval, verify commit signatures, fast-forward, update |
| host, by hand | `innsegl-update` | the host half of the above |
| workstation | `make update-client PULL=1` | fetch, move to the newest approved commit, build, install, restart the client |

## What passes the gate

`make deploy-gate` refuses when the checked-out commit is not approved.
Every Makefile target whose recipe starts a container runs it first: `start`,
`update`, `innsegl-up-here`, `innsegl-here-services`, and each target that
starts one part of the stack. A test reads the Makefile and fails when one
does not (OPS-223). There is no setting that passes the gate.

| Way of starting or changing the stack | Asks for approval |
|---|---|
| `make deploy` (approver's machine) | yes, on the host |
| `innsegl-update` (host) | yes, before the new code is checked out; goes to the newest approved commit |
| `make update`, `make start`, `make innsegl-up-here` and the per-part targets (host) | yes, for the commit that is checked out |
| `innsegl-update --rollback` (host) | returns to a commit this host already ran |

`innsegl-update` also verifies the signature of every new commit, with
`scripts/verify-commit-here.sh`: the image of the running core, the checkout
mounted read-only, and the core's own certificate authority, log and trust
history. The host needs Docker and no Go toolchain.

`innsegl-update` is the stronger check: it decides with the copy of the
script that is already deployed, before the new code is there.

## Commands

```
usage: deploy.sh [<commit>]
usage: deploy-approval.sh approve [--yes] [<commit>] | check <commit> | newest <from> <to> | required
```

| Command | Where | Does |
|---|---|---|
| `make deploy` | approver's machine | approve, then update the host. `APPROVE=<commit>` names a commit other than the head of `origin/main` |
| `make approve` | approver's machine | approve only: sign the tag `deploy/<commit>` and push it |
| `make deploy-gate` | host | exit 0 when the checked-out commit is approved, or when the host has no approvers file |
| `scripts/deploy-approval.sh check <commit>` | host | the same answer for any commit |
| `scripts/deploy-approval.sh newest <from> <to>` | host | the newest approved commit of the first-parent line |
| `innsegl-update` | host | update to the newest approved commit and no further; refuse when nothing new is approved. Ends with `make update` |
| `scripts/verify-commit-here.sh <commit>` | host | verify one commit of the checkout with the running core's image. Exit status is the verifier's; 4 when the core is not running |

## Setting it up

On the approver's machine, once. The key file can be the public half when an
agent holds the private key; name that agent's socket when it is not the
session's own:

```sh
git config innsegl.approverKey <path to your SSH key file>
git config innsegl.approverAgent <path to the agent's socket>
git config innsegl.deployHost <the host, as ssh names it>
```

On the host, once. One approver a line, `<name> <key type> <public key>`:

```sh
mkdir -p ~/.innsegl && echo "<name> <key type> <public key>" >> ~/.innsegl/approvers
sudo ln -s <checkout>/scripts/innsegl-update.sh /usr/local/bin/innsegl-update
```

## Settings

| Setting | Read by | Meaning |
|---|---|---|
| `INNSEGL_APPROVER_KEY` | `approve`, `deploy` | the approver's SSH key file. Default: `git config innsegl.approverKey` |
| `INNSEGL_APPROVER_AGENT` | `approve`, `deploy` | the socket of the agent that holds the key. Default: `git config innsegl.approverAgent`, else the session's own agent |
| `INNSEGL_DEPLOY_HOST` | `deploy` | the host, as ssh names it. Default: `git config innsegl.deployHost` |

No setting turns the check off or names another approvers file.

## Files

| Path | Where | Holds |
|---|---|---|
| `~/.innsegl/approvers` | host | who may approve, in git's allowed-signers format. Its existence turns the check on; an empty file approves nobody |
| `~/.innsegl/client/approvers` | workstation | the same, for what `make update-client PULL=1` may move to (ADR-0091). It does not gate a stack started on that machine |
| `refs/tags/deploy/<commit>` | repository | one signed tag per approved commit |

## Exit codes

| Command | Exit | Meaning |
|---|---|---|
| `deploy-approval.sh` | 0 | done, approved, or approval is not enforced here |
| `deploy-approval.sh` | 1 | refused or not approved: no tag, no signature, a key that is not listed, or a tag for another commit |
| `deploy.sh` | 1 | no host named, the approval was not made, or the host's update failed or was refused. An approval that was made stands |
| both | 2 | usage |

## Tests

- `scripts/deploy-approval-selftest.sh`: real signatures, every refusal driven, a key held by an agent
- `scripts/deploy-selftest.sh`: the approval first, the host after
- `scripts/client-pull-selftest.sh`: a client moves only to an approved commit
- `scripts/innsegl-update-selftest.sh` cases 10 to 15
- `scripts/verify-commit-here-selftest.sh`: the image, the mounts and the settings the verifier is run with
- `scripts/update-selftest.sh`: the update stops before anything when the commit is not approved
- `test/deploy/imageworkflow_test.go` OPS-223: every target that starts a container passes the gate

## Needs

git 2.34 or later and `ssh-keygen` on the host. SSH from the approver's
machine to the host for `make deploy`.
