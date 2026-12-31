# ADR-0105: A withdrawn run's waiting calls are recorded before the withdrawal

- Status: accepted
- Date: 2026-12-31
- Deciders: the operator

## Context

ADR-0104 records a tool call that has waited 24 hours for its result. The
event is appended when the pass runs, so its timestamp is a day or more
after the call.

A tool call is the run's own activity. A run whose credential was withdrawn
for silence is shown as lapsed only while nothing of its own is newer than
the withdrawal. A call recorded after the withdrawal is newer, so the run
read as active again. The first pass after ADR-0104 did this to two runs,
and the identity check then reported each as an active run with no
identity entry.

The late record could be marked as not being the run's activity. Doc 02
fixes the source of a tool call, so that is a schema change and is not
taken here.

## Decision

1. **The pass of ADR-0104 does not record a call of a withdrawn run.** It
   asks the run's state first. A call of a lapsed or abandoned run stays
   stored. A state that cannot be read holds the run's calls too, and the
   pass reports the error.

2. **The reaper says which run it is about to withdraw from, before it
   records the withdrawal.** The gateway in the same process records every
   waiting call of that run at that moment, whatever its age, input-only
   with the note of ADR-0104. The calls then precede the withdrawal on the
   chain and the run stays lapsed.

3. **The reaper does not wait on the answer.** It withdraws whether the
   calls were recorded or not. A call that could not be recorded stays
   stored and is held by rule 1.

4. **A reaper in a process of its own tells nobody.** The calls stay
   stored and held. They are recorded if the run becomes active again or
   is ended.

5. **A result that arrives after a restore is not recorded,** as in
   ADR-0104 rule 5. The call's event was written at the withdrawal.

No event type, field or protected string changes.

## Consequences

- A run withdrawn for silence has its last calls on record at the moment of
  withdrawal, not a day later.
- The calls recorded at that moment are newer than the silence the reaper
  judged. They are older than the withdrawal, so the run's state does not
  change. Its last activity moves to that moment.
- Calls of runs that were withdrawn before this decision stay stored and are
  not on the chain, unless the run becomes active again or is ended.
- ADR-0104's first consequence, a record within a day, now holds for a run
  that is still active. For a withdrawn run it is the withdrawal that
  records them.

## Tests

GW-023, GW-024 (PROPOSED): `internal/gateway/unanswered_test.go`,
`internal/spire/population_test.go`, `cmd/innsegl/unanswered_test.go`.
