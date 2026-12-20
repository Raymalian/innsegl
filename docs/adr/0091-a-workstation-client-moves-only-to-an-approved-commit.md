# ADR-0091: A workstation client moves only to an approved commit

- Status: accepted
- Date: 2026-12-20
- Deciders: the operator

## Context

ADR-0089 and ADR-0090 made an approval the condition of running a commit on
a deployment host. The workstation client is built from the same repository,
and its hooks see every prompt and tool call of every agent session. Its
update, `make update-client PULL=1`, ran `git pull` and built and installed
whatever had been merged.

A workstation is also where development stacks are started from unapproved
branches. Putting a host approvers file there would gate those too.

## Decision

1. `make update-client PULL=1` moves the checkout with
   `scripts/client-pull.sh`. On a workstation with a client approvers file it
   moves to the newest commit of `origin/main` an approver signed for, by
   fast-forward, and no further. When nothing new is approved it refuses and
   the checkout does not move.

2. The client's approvers file is `$HOME/.innsegl/client/approvers`, in the
   same format as a host's. It is a second fixed path, chosen by role, never
   a path given in a setting. A host reads only its own file, and a client
   only its own, so approval for the client does not gate a development
   stack on the same machine.

3. With no client approvers file the checkout moves to the head of
   `origin/main`, as before, and the command says approval is not enforced.

4. One approval serves both. The tag an approver signs for a deployment is
   the tag the client reads.

## Alternatives considered

- **One approvers file for both roles.** Every start of a development stack
  on the approver's workstation would need an approved commit.
- **Verify commit signatures on the workstation.** The certificate authority
  and the log are reachable from the deployment host. The host verifies them
  in its own update; the approval is what a workstation can check.

## Consequences

- A merge reaches a workstation client only after an approver signed for it.
- A workstation with the file cannot update its client to an unapproved
  head; the remedy is to approve.
