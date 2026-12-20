# ADR-0091: One command updates a client or the host, and a client runs only an approved commit

- Status: accepted
- Date: 2026-12-20
- Deciders: the operator
- Supersedes in part: ADR-0089 decision 2 and ADR-0090 decision 3, in the
  name of the command only (`make approve` and `make deploy` are removed)

## Context

ADR-0089 and ADR-0090 made an approval the condition of running a commit on
a deployment host. Two things were left.

- The workstation client is built from the same repository, and its hooks
  see every prompt and tool call of every agent session. Its update ran
  `git pull` and built and installed whatever had been merged.
- Updating was spread over Make targets and scripts: one to approve, one to
  approve and deploy, one to update the client with a variable that also
  pulled. Each new need had added a command.

A workstation is also where development stacks are started from unapproved
branches. Putting a host approvers file there would gate those too.

## Decision

1. **One command, in the binary.** `innsegl update client` updates this
   workstation's client. `innsegl update server` approves and updates the
   deployment host. It is run on the operator's machine, from the checkout
   or from anywhere once it has been run there.

2. **It adds no authority.** It runs the checkout's own steps in order and
   stops at the first that fails. The approval is signed with the approver's
   key. The host checks the approval and the commit signatures itself, with
   its own copy of the update, before it changes anything.

3. **A client moves only to an approved commit.** `innsegl update client`
   first moves the checkout to the newest commit of `origin/main` an
   approver signed for, by fast-forward, and no further. When nothing new is
   approved it refuses and the checkout does not move. Then it builds,
   installs and restarts.

4. **The client has its own approvers file,**
   `$HOME/.innsegl/client/approvers`, in the same format as a host's. It is
   a second fixed path chosen by role, never a path given in a setting. A
   host reads only its own file and a client only its own, so approval for
   the client does not gate a development stack on the same machine. With
   no file the checkout moves to the head of `origin/main` and the command
   says approval is not enforced.

5. **One approval serves both.** The tag an approver signs for a deployment
   is the tag the client reads.

6. **The commands it replaces are removed:** `make approve`, `make deploy`,
   and `PULL=1` on `make update-client`. `make update-client` stays as the
   step that builds and installs what is checked out.

### What is kept, and why

- **The host's own update command.** It is what `innsegl update server` runs
  over SSH, and what the operator runs by hand, after
  `innsegl update server -approve-only`, when the workstation cannot reach
  the host. The host holds no `innsegl` binary outside its containers.

## Alternatives considered

- **One approvers file for both roles.** Every start of a development stack
  on the approver's workstation would need an approved commit.
- **Verify commit signatures on the workstation.** The certificate authority
  and the log are reachable from the deployment host. The host verifies them
  in its own update; the approval is what a workstation can check.
- **Write the steps again inside the binary.** Two copies of the gates, and
  the host would still run its own. The binary drives the one copy.

## Consequences

- A merge reaches a workstation client only after an approver signed for it.
- An installed client older than this command is updated once with
  `git pull` and `make update-client`; after that, `innsegl update client`.
- The approver's machine needs to reach the host over SSH for
  `innsegl update server`.
