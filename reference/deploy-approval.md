# Deployment approval

## Purpose

A merge to `main` and a deployment are two decisions. A host that has an
approvers file deploys only a commit an approver signed for
([ADR-0089](../docs/adr/0089-a-host-deploys-only-a-commit-an-approver-signed-for.md)).

## Commands

```
usage: deploy-approval.sh approve [--yes] [<commit>] | check <commit> | newest <from> <to> | required
```

| Command | Where | Does |
|---|---|---|
| `make approve` | approver's machine | signs the tag `deploy/<commit>` for the head of `origin/main` and pushes it. `APPROVE=<commit>` names another commit |
| `scripts/deploy-approval.sh check <commit>` | host | exit 0 when the commit is approved, or when the host has no approvers file |
| `scripts/deploy-approval.sh newest <from> <to>` | host | prints the newest approved commit of the first-parent line |
| `innsegl-update` | host | updates to the newest approved commit and no further; refuses when nothing new is approved |
| `make update` | host | refuses a checkout whose commit is not approved, before anything else |

`innsegl-update` is the stronger check: it decides with the copy of the
script that is already deployed, before the new code is checked out.

## Setting it up

On the approver's machine, once. The key file can be the public half when an
agent holds the private key:

```sh
git config innsegl.approverKey <path to your SSH key file>
```

On the host, once. One approver a line, `<name> <key type> <public key>`:

```sh
mkdir -p ~/.innsegl && echo "<name> <key type> <public key>" >> ~/.innsegl/approvers
```

From then on: `make approve` on the approver's machine, then
`innsegl-update` on the host.

## Settings

| Setting | Read by | Meaning |
|---|---|---|
| `INNSEGL_APPROVER_KEY` | `approve` | the approver's SSH key file. Default: `git config innsegl.approverKey` |

No setting turns the check off or names another approvers file.

## Files

| Path | Where | Holds |
|---|---|---|
| `~/.innsegl/approvers` | host | who may approve, in git's allowed-signers format. Its existence turns the check on; an empty file approves nobody |
| `refs/tags/deploy/<commit>` | repository | one signed tag per approved commit |

## Exit codes

| Command | Exit | Meaning |
|---|---|---|
| `deploy-approval.sh` | 0 | done, approved, or approval is not enforced here |
| `deploy-approval.sh` | 1 | refused or not approved: no tag, no signature, a key that is not listed, or a tag for another commit |
| `deploy-approval.sh` | 2 | usage |

## Tests

- `scripts/deploy-approval-selftest.sh`: real signatures, every refusal driven
- `scripts/innsegl-update-selftest.sh` cases 10 to 13
- `scripts/update-selftest.sh`: the update stops before anything when the commit is not approved

## Needs

git 2.34 or later and `ssh-keygen` on the host.
