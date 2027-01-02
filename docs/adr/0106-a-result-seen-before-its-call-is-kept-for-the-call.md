# ADR-0106: A result seen before its call is kept for the call

- Status: accepted
- Date: 2027-01-02
- Deciders: the operator

## Context

A tool call is recorded when its result arrives (ADR-0057). The gateway
pairs the two by the call's id: it holds each call it has observed, and a
result takes the call that is waiting for it.

A call the gateway relays live is always observed before its result. A call
that arrives through the client journal (ADR-0068) is not. The client keeps
the exchange whose reply made the call and delivers it afterwards. It
delivers held exchanges before its next live request, but only within a
bound, and not while another delivery is running. Past either limit, the
live request that carries the result reaches the gateway first.

A result with no call known had nothing to pair with and was dropped. A
later request offers it again, because every request resends the
conversation. A conversation that sends no later request never does: a
subagent that has finished, or a history that was shortened.

Measured on a deployment, 2026-12-30 to 2027-01-01: three replies delivered
through the journal, thirteen tool calls, none paired. Each was recorded
without a result a day later (ADR-0104), and the harness's telemetry
reported a result for every one, so each raised a drift alert. Since the
first pass of ADR-0104, every call recorded without a result on that
deployment came from the journal. The records do not show the order of
arrival; the order is what the client's delivery allows.

## Decision

1. **A result whose call the gateway has never observed is kept.** It is
   held under its run and call id, in memory.

2. **Never observed is read from the stored observations.** They keep every
   call ever observed, recorded or not. The result of a call recorded long
   ago is resent on every request and is not kept. A gateway with no stored
   observations cannot tell the two apart and keeps nothing.

3. **Only a call from the client journal takes a kept result.** A call
   relayed live cannot follow its own result, so a result of that id seen
   earlier is not its own. The call then waits for a result as before.

4. **The pair is recorded at once, as one event,** with the call's input,
   the result, the journal entry it came from, and a note that the result
   reached the gateway first. Nothing is left for the pass of ADR-0104.

5. **What is kept is bounded.** By count and by total size, oldest out
   first; a result larger than the size bound is not kept. A kept result is
   used for 24 hours, the time after which ADR-0104 would have recorded its
   call without it.

6. **A kept result does not survive a restart.** The next request of the
   conversation offers it again. A conversation that sends none has lost
   the pairing, and ADR-0104 records the call without a result.

No event type, field or protected string changes. The note is a body field.

## Consequences

- A journaled call whose result arrived first is recorded with its result,
  and raises no alert.
- The gateway holds results for calls it has not seen. The bounds of rule 5
  cap what a harness can make it hold.
- A result is a harness's assertion, as it was when it arrived second. The
  pairing is by run and call id, as before.
- The case of rule 6 still ends as an alert. It needs a restart between the
  result and the delivery, in a conversation that then sends nothing.
- A pair made from a kept result carries no workspace snapshot taken by the
  core at that request. A client's snapshot is looked up as for any pair.

## Tests

GW-026 (PROPOSED): `internal/gateway/earlyresult_test.go`.
