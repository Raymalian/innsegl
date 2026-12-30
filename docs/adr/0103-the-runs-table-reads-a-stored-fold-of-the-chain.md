# ADR-0103: The runs table reads a stored fold of the chain

- Status: accepted
- Date: 2026-12-30
- Deciders: the operator

## Context

The query API derived the runs table from the event chain on every read. Its
rule was that every identifying field is read out of an event's canonical
bytes and nothing is duplicated into new storage, so that a read can never
disagree with the chain.

The cost of that rule grows with the ledger, not with the answer. Listing
runs parsed the body of every event the ledger holds, whatever the page size.
Measured on one deployment on 2026-12-30: 6 to 7 seconds of server time for
`GET /api/v1/runs` with a limit of one row, against 0.6 seconds for the
overview's counts, which read the same events without parsing a body. The
dashboard's overview, runs, repository and agent-type views all wait on that
read.

Three things a faster read must not cost:

- **The append path.** An event that cannot be recorded is the failure this
  system exists to prevent. Nothing added for the sake of a read may be able
  to refuse or delay an append.
- **Exactness.** A runs list that lags the chain shows a working run as
  absent, or a retired one as active. "As of a few seconds ago" is not an
  answer the dashboard may give without saying so.
- **Erasure.** A repository name resolves from a pseudonym through an alias
  that erasure deletes (ADR-0080). A copy of the resolved name kept anywhere
  else would outlive it.

## Decision

1. **The run index is stored, per run, for the events up to a mark.**
   `innsegl.run_index` holds what the derivation produced for one run: its
   registration, its newest event, its commit count, whether it was retired,
   its newest withdrawal, its newest activity and its repositories.
   `innsegl.run_index_mark` holds the chain position those rows are folded
   through.

2. **A read merges the stored rows with the events after the mark.**
   `innsegl.run_facts()` is what every reader of the runs table reads. It
   derives the facts of the events after the mark exactly as before and
   merges them with the stored rows. The answer is exact at every instant,
   whatever the mark is. With the mark at zero it is the old derivation.

3. **A fold moves the mark, and nothing depends on it having run.**
   `innsegl.fold_run_index()` stores the merged rows for the runs that have
   new events and moves the mark to the newest event. The core runs it once
   at start and every five seconds. A fold that fails or never runs makes
   reads slower and never wrong; the core says so once and keeps serving.

4. **An append does not touch the index.** There is no trigger on the events
   table and no statement added to an append. The fold reads the chain after
   the fact.

5. **The merge is written once.** One function merges stored rows with a
   range of events. A read calls it for the events after the mark; a fold
   stores what it returns. The fold cannot store something a read would not
   have answered.

6. **The index holds a repository as the chain carries it.** A pseudonym is
   stored as the pseudonym and resolved through the alias at the read.
   Erasing a name erases it from the runs table with nothing folded again.

7. **The index is a cache of the chain and is outside it.** It is not
   hashed, not in any segment and not anchored. It carries no evidence and no
   verification reads it. It can be emptied, with the mark set to zero, and
   the next fold rebuilds it from the chain.

8. **One function writes it, and no role's own statements do.** The fold
   runs with its owner's rights. The role that appends may execute it and
   holds no right on the two tables. The dashboard's read-only role can read
   them and cannot execute the fold.

9. **The package's rule stands for everything else.** The run page, the
   alerts feed, the proofs and the record still read canonical bytes. This
   is one stated exception, held to the derived answer by a test that keeps
   the old derivation as its oracle.

## Consequences

- Measured on a ledger of 40,400 events in 400 runs: one page of the runs
  table took 89 ms derived and 0.6 ms from the stored index, with or without
  twenty unfolded events. The first fold of that whole ledger took 84 ms and
  a fold of twenty events under 1 ms. A deployment whose event bodies are
  larger gains more, because the derivation's cost was the parsing.
- The first fold on an existing deployment reads the whole ledger once. Until
  it finishes, reads cost what they did before.
- A status is still computed at the read from the stored facts and the
  deployment's horizon, by the one rule in `internal/ledger`. Changing the
  horizon needs no fold.
- The aggregate lives in a migration, so the activity rule appears there as
  well as in `internal/ledger`. A test holds the two together. A change to
  what the index stores is a new migration that empties the index and zeroes
  the mark.
- The overview's counts still read every event without parsing a body. They
  can move to the same source when their cost warrants it.

## Tests

API-042 to API-045, LED-050, LED-051, OPS-254 and OPS-255 (all PROPOSED),
and the appending role's cases in `test/deploy/ledgerdb`. OPS-255 applies
the update to a database provisioned as the release before, with a core's
connection left open.
