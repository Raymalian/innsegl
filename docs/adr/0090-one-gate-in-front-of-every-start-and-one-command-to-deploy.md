# ADR-0090: One gate in front of every start, and one command to deploy

- Status: accepted
- Date: 2026-12-20
- Deciders: the operator
- Supersedes in part: ADR-0087 decision 5 (a host that named a registry no
  longer looks for a bundle first)

## Context

ADR-0089 made an approval a condition of deploying. An audit on the day it
was turned on found the condition guarded one door of several.

- The approval was asked for by `make update` and by the host update command.
  `make start`, `make innsegl-up-here`, `make innsegl-here-services` and the
  targets that start one part of the stack started whatever was checked out
  without asking.
- A host had three sources of images at once: the published images, whose
  signature is verified; a bundle copied into `dist/`, which is checked
  against a checksum that travels with it and carries no signature; and a
  build on the host. A host that named a registry still took a bundle first.
- A deployment was two commands on two machines, and the host had two
  routines for the second one.
- The approver's key is held by an agent that is not the session's default,
  so the approval could not be signed from an ordinary terminal.

Each extra door is a place where a check can be missed, and a routine with
more steps than it needs is one that gets shortened by hand.

## Decision

1. **One gate.** `deploy-gate` asks whether the checked-out commit is
   approved. Every Makefile target whose recipe starts a container has it as
   a prerequisite: the whole-stack targets and every target that starts one
   part. A test reads the Makefile and fails when a target starts a container
   without it. The gate has no setting that passes it.

2. **One source of images on a host.** A host that named a registry takes the
   published images and nothing else. It does not look for a bundle. It
   builds only when the operator asks for a build by name
   (`INNSEGL_IMAGE_SOURCE=build`), as ADR-0087 already says. A host that
   named no registry is unchanged: a bundle for its commit, or a build
   (ADR-0070).

3. **One command to deploy.** `make deploy`, on the approver's machine,
   approves the head of `origin/main` and then asks the host to run its own
   update command. The host is contacted only after the approval is made.
   The command holds no authority of its own: the host checks the approval
   itself, and refuses exactly as it does when run by hand.

4. **The approver names the agent that holds the key.**
   `git config innsegl.approverAgent` is the agent's socket. With it set, an
   approval is signed through that agent whatever the session's own agent
   is.

### What is kept, and why

- **`make update` and the host update command on the host.** They are what
  `make deploy` runs, and a host must be updatable when the approver's
  machine cannot reach it. Both pass the gate.
- **The bundle, on a host with no registry.** It is the only way to deploy a
  verified build to a host that cannot reach a registry.
- **A build on the host, asked for by name.** The source it builds is the
  approved commit.

## Alternatives considered

- **Remove the bundle everywhere.** A host with no registry would have only a
  build on the host, the slow path ADR-0070 was written to avoid.
- **Have the host poll for approvals and update itself.** It removes the last
  command, and adds a process on the host that acts with nobody watching.
  The deployment stays a thing a person starts.
- **Let `make deploy` pass the commit to the host and have the host deploy
  that commit.** The host would then act on what it was told. It acts on
  what it verified.
- **Check approval in the steps' own scripts.** Several places that each have
  to be right. One prerequisite, and a test that finds a target without it,
  is one place.

## Consequences

- On a host with an approvers file, no Makefile target starts a container
  from an unapproved commit.
- A bundle left in `dist/` on a registry host is not used. The update's
  cleanup removes it.
- The approver's machine needs to reach the host over SSH for `make deploy`.
  When it cannot, the two steps are run by hand as before.
- The gate runs once for each target in a chain. It is a signature check on
  one tag and takes a fraction of a second.
