# ADR-0084: The MCP wire is removed

- Status: accepted
- Date: 2026-10-12
- Deciders: the operator
- Supersedes: ADR-0077 decision 5 (carried out here); ADR-0048 wholly; the
  parts of other ADRs listed under "What lapses"

## Context

ADR-0077 deprecated the MCP wire surface and said phase 3 would remove it in
a superseding ADR. Nothing ships that calls the wire:

- The gateway registers, retires and records each run in process (ADR-0058).
- The commit path signs in process; adoption moved to it (ADR-0079).
- `innsegl retire` runs on the core (ADR-0077 decision 4).
- The identity lifecycle is served on no listener by default (ADR-0083).

The tool names are protected surface 4 (VERSIONING.md). innsegl is before
v1.0.0, so the removal ships in the next minor, `v0.1.0`, under the
major-release procedure taken early (VERSIONING.md, Pre-1.0).

## Decision

1. **The wire goes.** The eight tools' MCP binding, the main and admin MCP
   listeners, the admin credential, the run-token secret, the
   `-lifecycle-on-agent-listener` flag and the MCP SDK dependency are removed.
   ADR-0071's stubs (`describe_workspace`, `observe_session`) go with them.
2. **The engine stays.** Registration, retirement, signing, recording and
   adoption keep their code and their tests, called by the gateway and the
   commit path. The core still holds SPIRE admin in one process (ADR-0053).
3. **The names are retired, never reused.** Surface 4 keeps the error-class
   vocabulary; the eight tool names leave it and may never name anything else.
4. **No migration attestation.** No schema version changes, so no
   `schema_migrated` event is appended. This ADR and a `CHANGELOG.md` entry
   carry the change (VERSIONING.md rules, surfaces 2–5).
5. **Settings are renamed.** `INNSEGL_MCP_*` becomes `INNSEGL_CORE_*`. The old
   names are accepted for one release, with a warning at start (ENG-020).
   `INNSEGL_MCP_LIFECYCLE_ON_AGENT_LISTENER` is removed, not renamed.
6. **The smoke test drives the real path.** `make smoke` and OPS-004 run an
   agent session through the gateway. The demo profile and `demo-agent` go.
7. **The event value `source: "mcp"` stays.** It is part of the event schema
   (surface 1). The commit path keeps writing it, and it is never renamed or
   removed, even though no MCP wire exists. It names the source of the event,
   not a transport.
8. **Recorded replies survive the update.** The idempotency store keys
   recorded replies by tool name today. Phase 3 keeps those keys readable, or
   maps them to the engine operation's name, so a retry after the update
   returns the same recorded reply. A test proves it before the wire is
   removed.
9. **One active core per deployment.** The writer lease (#580) decides it;
   nothing in this change makes the core stateless.

## What lapses

ADRs are history and are not edited. These parts no longer hold:

| ADR | What lapses |
|---|---|
| 0048 | Wholly: the three ingestion tools and their pinned names. |
| 0059 §8 | `sign_commit` staying bound for hookless automation. |
| 0071 | The stubs and `observe_tool_call`'s `session_id`. |
| 0053 | "The attested MCP" now means the minter in the core. |
| 0016 | The vocabulary stays; rendering moves to the gateway and commit path. |
| 0021 | `record_event`; nothing writes a `tool_call` on an agent's report. |
| 0030 | The MCP entry point and tool listener; the health listener stays. |
| 0060 | The admin and tool listeners; variables renamed per decision 5. |
| 0046 | Mechanism 1, workspace linking for `sign_commit`. |
| 0028, 0031, 0033 | Signing by running `git commit` in a mounted repository. |
| 0024 | Readiness no longer reports the admin credential. |
| 0011, 0012 | `demo-agent`; the container is `innsegl-core`. |
| 0004, 0017, 0023 | Idempotency holds per engine operation, not per tool call. |
| 0025, 0056, 0062, 0063 | Wording only; the reasoning stands. |

## Consequences

- No process outside the core can ask it for any run's credential: the
  callers that could are gone, not guarded (doc 04 AB-13, AB-15, AB-16 close;
  AB-14 narrows).
- A harness that still configures innsegl as an MCP server gets nothing; the
  installer already removes that entry as legacy.
- Old ledger records that name the tools stay valid; their bytes never change.

## Tests

ENG-* replace the MCP-* rows that covered the engine (MCP-012 and MCP-013 are
kept, reworded). ENG-020 covers the renamed settings. SNAP-010 keeps the
`safe.directory` rule. OPS-004 drives a gateway session. A new ENG row covers
decision 8: a reply recorded under a tool name is returned on retry after the
update.
