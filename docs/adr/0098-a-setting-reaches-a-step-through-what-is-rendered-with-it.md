# ADR-0098: A setting reaches a step through what is rendered with it

- Status: accepted
- Date: 2026-12-22
- Deciders: the operator
- Amends: ADR-0092, ADR-0088

## Context

The compose directory is a declared input of every update step (ADR-0092,
decision 4), and the settings file `.env` is in it. So the file was hashed,
as a file, into every step.

Measured in an in-place rehearsal on 2026-12-20: one line added to `.env`
ran all four steps, each naming `file deploy/compose/.env` as what had
changed, although the setting was read by one service. The update after it
ran three of them again. The registration script, which runs in the last
step, rewrote the file with its own line moved to the end; no value had
changed, and the file had.

## Decision

1. **The settings file is not an input by its bytes.** A declared path is
   hashed without its `.env`, as it already is without its Markdown files,
   and a script that names the file does not make it one of the scripts a
   recipe runs.

2. **A setting is an input where it lands.** Compose renders each service's
   definition with the settings, and make renders each step's recipe with
   them. Both are inputs of the step already (ADR-0088, ADR-0092). A setting
   one service reads changes that service's definition and runs its step. A
   setting no service of a step reads changes nothing in the step.

3. **The update as a whole still looks at the file.** Whether there is
   nothing to do at all is decided from the commit and the settings file
   (ADR-0088). That is unchanged: a changed file makes the update judge each
   step, and each step is then judged by its own state.

4. **A script sets one line and changes nothing else.** `scripts/env-set.sh`
   leaves the file untouched when it already has the value, writes a changed
   value where the line was, and adds a missing key at the end. The
   registration script writes its line with it.

## What reads the file other than through compose

Found before the file was taken out, since a reader of this kind would no
longer make a step run:

- The Makefile reads the custody switch and the image registry from it. Both
  land in rendered recipes and image names, which are inputs.
- `scripts/stack-mode.sh` and `scripts/setup-link.sh` read it to check and
  to print. Neither changes what a step starts.
- The registration script writes it.

A service that mounts a file of the checkout still has that file as an
input (ADR-0092, decision 8), `.env` included, should one ever mount it.

## Consequences

- An added or changed setting runs the steps whose services read it.
- A setting that changes how a script behaves without passing through
  compose or a recipe would not run a step. None exists; one that is added
  has to be passed through the recipe or a service's environment.
- Tests: OPS-224 (the settings file a step's script names leaves the
  recipe's value as it was), OPS-216 (a settings file under a declared path, and a line added to
  it, leave the state as it was; a setting a service reads still changes
  it), OPS-232 (PROPOSED: the registration script leaves a settings file
  that has its value untouched, and replaces a stale one in place),
  `scripts/env-set-selftest.sh`.
