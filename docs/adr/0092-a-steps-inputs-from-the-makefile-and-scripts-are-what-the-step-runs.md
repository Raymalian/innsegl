# ADR-0092: A step's inputs from the Makefile and scripts are what the step runs

- Status: accepted
- Date: 2026-12-20
- Deciders: the operator
- Amends: ADR-0088 (what a step's state is made of)

## Context

ADR-0088 lets an update skip a step whose state is the one recorded after it
last succeeded. The state was the step's rendered compose definition, its
images, its start-read volumes, the checkout paths its services mount, and
three paths every step declared: the Makefile, the whole `scripts/`
directory and the compose directory.

Measured on a deployment host on 2026-12-20, two updates in a row: the
commits changed deploy targets in the Makefile and scripts no step runs, and
all four steps ran each time. Any edit to the Makefile, to any script or to
a self-test counted as a change to every step. The rule was safe and it
made the skip rare in practice.

## Decision

1. **The recipe, as make renders it.** A step's state takes the recipe of
   the step's own target from `make -n`, rendered the way the update runs
   the step. A change to another target is not in it. A changed variable
   that the recipe uses is.

2. **The scripts the recipe names, and the scripts those name.** Each file
   under `scripts/` or the compose directory that the rendered recipe names
   is an input, by content. A script is followed: the paths it names under
   those two directories, and the scripts it names that sit beside it. A
   self-test is never followed; no step runs one.

3. **The deployment gate is left out.** It decides whether a step may run,
   not what the step does.

4. **The compose directory stays declared for every step**, without its
   Markdown files. Configuration there is read in ways a recipe does not
   name.

5. **A recipe that cannot be rendered has no state**, so the step runs.

The rest of ADR-0088 stands: a step that runs makes every later step run,
an unsettled step runs, and `FULL=1` runs them all.

## Alternatives considered

- **A hand-kept list of files per step.** It is right on the day it is
  written. The rendered recipe is right by construction.
- **Leave out named files, such as self-tests and deploy scripts.** A list
  of exclusions fails the other way: a new script is an input until someone
  remembers to exclude it, and the Makefile, the file that changes most,
  cannot be excluded at all.

## Consequences

- An update whose commits touch only other targets, other scripts, tests or
  documentation skips every step.
- A script reached only through a name built at run time is not followed.
  The scripts the steps run name each other literally today; OPS-224 pins
  the following, and `FULL=1` remains for an operator who wants every step.
- A comment inside a step's own recipe is part of the rendered recipe, so
  editing it runs the step once.
- Each state costs one `make -n` of the step's target.
