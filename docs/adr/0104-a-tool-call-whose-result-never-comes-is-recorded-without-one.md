# ADR-0104: A tool call whose result never comes is recorded without one

- Status: accepted
- Date: 2026-12-31
- Deciders: the operator

## Context

The gateway records a tool call as one event, when it has both halves: the
call the model made, and the result the harness sent back on its next
request (ADR-0057). Between the two the call waits in a bounded pending set,
kept on disk so that a restart does not lose it.

A call left that set in two ways only. Its result arrived, or the set was
full and the oldest entry was pushed out and recorded input-only.

A session that simply ends has neither. The harness is stopped, the machine
sleeps, the connection goes. The last calls of that session were relayed to
the harness and may have run. They stayed in the pending set for good, and
the ledger did not hold them. A paired call whose recording failed was in
the same place: stored, and retried only if the same call was seen again.

The deployment's promise is that what an agent was told to do is on record.
These calls were the one place it was not.

The telemetry cross-check had a second problem with such calls. It raises a
drift alert when a recorded tool call has no result in the harness's own
telemetry. A call recorded input-only has no result on either side, so the
two sources agree, and the alert said they did not.

## Decision

1. **A relayed call is recorded once it has waited 24 hours for its result.**
   It is recorded input-only, with `result_observed` false and a note that
   gives the time the gateway relayed it. The event's own timestamp is the
   time it was recorded, so the note is where the call's time is kept.

2. **The pass reads both places a waiting call can be.** The pending set in
   memory, and the call-state store on disk, which holds calls an earlier
   process left behind. The first pass runs when the gateway starts.

3. **A stored recording that failed is sent again by the same pass,** as it
   was stored, with its result.

4. **The pass is beside the relay, never in it.** It runs on a timer. A
   request is not held for it, and a pass that fails is logged once and
   tried again. Nothing is deleted when it fails.

5. **A result that arrives after its call was recorded is not recorded.**
   The ledger is append-only and the call's event is already written. This
   was already so for a call pushed out of a full pending set. The bound is
   long so that this stays rare.

6. **The cross-check judges such a call by what telemetry saw.**
   - No result in telemetry either: the sources agree. No alert.
   - A result in telemetry: the harness produced a result the ledger does
     not hold. One `ledger_drift_detected`, with its own reason.

   This replaces the earlier rule that a call with no observed result and
   no telemetry is reported as missing telemetry.

No event type, field or protected string changes. The note and
`result_observed` are members of the stored body, which doc 02 leaves free.

## Consequences

- A session that ends mid-call leaves a record of the call within a day.
- Calls left behind before this decision are recorded by the first pass
  after an update. Their events carry the time of that pass, and their notes
  the time of the call.
- A tool call that runs for more than 24 hours loses its result to the
  ledger, and the cross-check says so if the harness reports one.
- A killed session no longer adds a drift alert for its last call.
- The pass lists the run directories of the call-state store. It skips a
  directory that has not changed since every call in it was found recorded,
  so a pass does not read every stored call each time.

## Tests

GW-022 (PROPOSED): `internal/gateway/unanswered_test.go`,
`cmd/innsegl/unanswered_test.go`, `internal/reconciler/witness_test.go`,
`web/src/views/alerts/groups.test.ts`.
