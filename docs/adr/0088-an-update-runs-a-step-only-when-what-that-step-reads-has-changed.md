# ADR-0088: An update runs a step only when what that step reads has changed

- Status: accepted
- Date: 2026-12-19
- Deciders: the operator

## Context

`make update` walks four steps in order: SPIRE's services, the transparency
log, the CA, and innsegl's own services. Each step hands its whole compose
project to `docker compose up -d` and relies on compose to leave an unchanged
service alone.

That is safe, and long-running services are in fact left alone. But the
update does not ask what changed before it does the work around them.
Measured from one update on a deployment host, 2026-12-19, in which no
long-running service was recreated:

- eight one-shot setup containers were started again, some taking 11 to 15
  seconds each;
- the image step ran twice, because two steps each ask for it;
- the trust-volume check ran three times, for the same reason;
- the SPIRE registration ran again and printed every entry;
- five bundles for other commits were read and ignored.

The update already records what it deployed (the commit and a checksum of the
settings file), and uses it for one decision only: whether there is nothing
to do at all.

The opposite failure is on record too. On 2026-10-09 an update changed a file
that a long-running service reads at start; the service's own definition had
not changed, so it kept running with the old file, and the update stopped
half way. The project rule since then is that a file a service reads at start
must restart that service when it changes, by a mechanism in the code that a
test enforces. A step that is skipped wrongly is that failure again, so the
decision below is written around what makes a skip safe.

## Decision

1. **A step's inputs are read from the step, not listed by hand where they
   can be.** They are:
   - the step's rendered compose definition, for the services it brings up
     and what they depend on, with the settings the step is run with;
   - every path of the checkout one of those services mounts, one-shot
     services included;
   - the ID of every image they run;
   - the content of every volume one of them reads at start;
   - three declared paths that no compose file names: the Makefile, the
     scripts the steps run, and the compose directory with its settings file.
   The declaration is one line in the Makefile, beside the steps.

2. **A step's fingerprint is a hash over the content of those inputs.**
   Content, not commits: an uncommitted change moves the fingerprint as a
   committed one does, and the settings file and the images, which git does
   not hold, are covered the same way.

3. **A step is skipped only when all of this holds:**
   - its fingerprint equals the one recorded when it last succeeded;
   - every long-running service it owns is running, and healthy where it
     declares a health check;
   - the operator has not asked for a full run.
   Otherwise the step runs exactly as it does today. Skipping is the
   exception that has to be earned; running is the default. A step whose
   inputs cannot be read runs.

   **A step that runs makes every step after it run.** The steps are in
   dependency order, and a later step may rest on what an earlier one just
   rewrote.

4. **A step that runs, runs whole.** Its one-shot setup containers run with
   it. Nothing inside a step is skipped piece by piece: the setup containers
   write the files the services read, and running half of a step is how a
   service ends up with a file from another version.

5. **Each kind of input is held by a test that changes it.** A test changes
   the rendered definition, a declared path, a mounted checkout path, an
   image and a start-read volume in turn, and requires the fingerprint to
   move each time and to return when the change is undone. Another requires
   each step's state to be asked with the same compose command as its `up`,
   so the two cannot render different definitions.

6. **Shared work happens once per update.** The trust-volume check and the
   image step run once, before the steps, and the steps use the result. The
   image step loads or builds nothing when the three images already carry
   the commits of this checkout's inputs (the labels of ADR-0070).

7. **The fingerprint is recorded only after the step succeeded,** and after
   the services it started are up. A step that failed has no record and runs
   again next time.

8. **The update says what it did.** For each step it prints whether it ran or
   was skipped, and for a skip, that its inputs are unchanged since the
   last time it ran. `make update FULL=1` runs every step. `make start` is
   unchanged and always runs everything.

10. **A good update removes what it no longer needs:** the bundles in
    `dist/` that are for another commit, and untagged images of innsegl's
    own. A failed update removes nothing.

9. **The signing probe always runs,** before and after, as it does today. It
   is the check that the deployment still does its one job, and it is not a
   step.

## Alternatives considered

- **Leave it to compose.** Compose decides per service, correctly, but only
  after the update has rendered configuration, started the setup containers
  and repeated the shared work. The time goes into finding out that nothing
  changed.
- **Skip individual setup containers.** It saves the most seconds and
  reintroduces the 2026-10-09 failure: a setup container that did not run
  leaves the file its service reads at whatever version wrote it last.
- **Decide from the list of files changed between two commits.** The deployed
  commit may not be an ancestor of the new one, and the settings file and the
  images are not in git at all. A fingerprint of the current inputs needs no
  history and covers all three.
- **List every input by hand.** A first version declared each step's paths
  and tested the list against the compose files. The test found, before
  anything shipped, that a one-shot service mounts the migrations and three
  SQL files from the Go source tree. A hand-kept list would have had to name
  them, and the next mount after them. What can be read from the step is now
  read from it.
- **Derive every input, with no declaration at all.** Scripts the Makefile
  runs around compose are inputs too and are in no compose file. Those three
  paths stay declared.
- **A per-service fingerprint in place of a per-step one.** Finer, but the
  dependencies between services in one project would have to be modelled
  again outside compose. The step is the unit the update already has.

## Consequences

- An update after a change to Go or dashboard code runs the image step and
  the innsegl step. The three trust steps are skipped.
- An update after a change that touches no input of any step, a
  documentation change for one, records the new commit and starts nothing.
- A change to the Makefile, to any script or to anything in the compose
  directory runs every step, as today. The declared paths are wide on
  purpose: a step skipped wrongly costs more than a step run for nothing.
- Asking for a step's state costs two renders of its compose files and a
  read of its start-read volumes, a few seconds per step, on every update.
- An input that is none of the kinds in decision 1 is not seen. A file a
  service reads from outside the checkout and outside a volume is the case;
  none exists today.
- The record of what was deployed grows from one line to one line per step.
  A host with the old record has no step fingerprints, so its first update
  runs every step.
