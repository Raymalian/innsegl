# Architecture decision records

This directory is the project's decision record. It is the one part of `docs/`
that ships in the public repository — everything else under `docs/` is local
only.

An ADR is written for every significant decision. The test is: would a new
maintainer ask "why is it like this?"

## Rules

- ADRs live at `docs/adr/NNNN-title.md`, numbered sequentially.
- **ADRs are immutable once accepted.** A reversal is a *new* ADR that
  supersedes the old one; the superseded ADR keeps its text and gains a
  `Status: superseded by ADR-MMMM` line. Never rewrite history here.
- Start from [`0000-template.md`](0000-template.md). Every ADR carries all five
  sections: Status, Context, Decision, Alternatives considered, Consequences.
- "We preferred X" is not a reason. Each rejected alternative states the
  concrete reason it lost.

## Index

| ADR | Title | Status | Date |
|---|---|---|---|
| [0000](0000-template.md) | Template | — | — |
| [0001](0001-language-and-module-path.md) | Implement the backend in Go; the dashboard in TypeScript | accepted | 2026-08-28 |
| [0002](0002-public-sigstore-default.md) | Default to public Sigstore; self-hosted as first-class configuration | accepted; superseded in part by [0010](0010-self-hosted-sigstore-is-the-shipped-default.md) | 2026-08-28 |
| [0003](0003-apache-2-0-license.md) | License Innsegl under Apache-2.0 | accepted | 2026-08-28 |
| [0004](0004-idempotency-key-scope.md) | Scope `idempotency_key` to the MCP tools that accept one | accepted | 2026-08-28 |
| [0005](0005-one-chain-per-database.md) | Scope a ledger chain to a database | accepted | 2026-08-28 |
| [0006](0006-segment-object-format-and-content-addressed-segment-id.md) | Address a sealed segment by the digest of its object, and make that digest its `segment_id` | accepted | 2026-08-28 |
| [0007](0007-protected-surfaces-gate-semantics.md) | Enforce the protected surfaces with a self-verifying gate, and define what it does before the first tag exists | accepted | 2026-08-28 |
| [0008](0008-worm-canary-proves-refusal-by-attempting-deletion.md) | Prove the WORM configuration by attempting a real deletion, and fail closed on anything short of a refusal | accepted; amended 2026-10-05 | 2026-08-28 |
| [0009](0009-anchor-a-segment-as-a-signed-hashedrekord-entry.md) | Anchor a sealed segment as a signed `hashedrekord` entry, verify it from first principles, and accept at-least-once anchoring | accepted | 2026-08-28 |
| [0010](0010-self-hosted-sigstore-is-the-shipped-default.md) | Ship self-hosted Fulcio/Rekor as the default, and demote public Sigstore to "where an accepted issuer already exists" | accepted; amended 2026-10-05 | 2026-08-28 |
| [0011](0011-compose-spire-admin-api-segmentation.md) | Segment the SPIRE admin API by mount and by network, and state the part SPIRE will not segment | accepted | 2026-08-28 |
| [0012](0012-scope-the-mcp-admin-credential-with-an-opa-authorization-policy.md) | Scope the MCP admin credential with an OPA authorization policy | accepted; amended 2026-10-01 | 2026-08-28 |
| [0013](0013-record-spire-entry-drift-as-ledger-drift-detected.md) | Record SPIRE entry drift as `ledger_drift_detected` where a subject event exists, and refuse to record the unattributed case at all | accepted | 2026-08-29 |
| [0014](0014-reaper-orphan-test-and-expiry-idempotency-key.md) | Bound a run identity by its entry's TTL plus a configured grace, and key `run_expired` by run id | accepted | 2026-08-29 |
| [0015](0015-failure-injection-stack-per-test-process.md) | Give SPIRE failure injection a stack per test process, and record the half of SPI-007 that `sign_commit` must finish | accepted | 2026-08-29 |
| [0016](0016-error-class-carries-retryability-and-one-place-renders-it.md) | Make `retryable` a property of the error class, narrowable but never widenable, and render IP §4's error in exactly one place | accepted | 2026-08-29 |
| [0017](0017-record-the-tool-call-reply-not-only-the-event.md) | Record the tool call's reply in Postgres, above the ledger's event-level dedupe | accepted | 2026-08-29 |
| [0018](0018-record-run-registered-before-creating-the-spire-entry.md) | Record `run_registered` before creating the SPIRE entry, and derive the run id from the call | accepted | 2026-08-29 |
| [0019](0019-scope-mintjwtsvid-to-the-agent-subtree-and-issue-one-audience-per-credential.md) | Allow `MintJWTSVID` to the admin credential only inside the agent subtree, and issue exactly one audience per credential | accepted | 2026-08-29 |
| [0020](0020-retire-a-run-by-its-run-id-alone-recording-before-deleting.md) | Retire a run by its `run_id` alone, recording before deleting, and answer every later call from the ledger | accepted | 2026-08-29 |
| [0021](0021-record-event-writes-only-tool-call-and-its-event-type-argument-names-the-tool.md) | Let `record_event` write exactly one event type, `tool_call`, and read its `event_type` argument as the agent tool's name | accepted | 2026-08-29 |
| [0022](0022-a-compose-project-per-test-process-for-the-shipped-spire-stack.md) | Give every test process that drives the shipped SPIRE stack a compose project of its own, and require the project name rather than defaulting it | accepted | 2026-08-29 |
| [0023](0023-read-the-recorded-reply-through-a-locking-read.md) | Read the recorded reply through a locking read, so a completion that loses the race is handed the winner's bytes | accepted | 2026-08-29 |
| [0024](0024-readiness-probes-sigstore-by-fetching-its-trust-material.md) | Define Sigstore reachability as serving parseable trust material, and keep every readiness probe read-only | accepted | 2026-08-29 |
| [0025](0025-rate-limit-register-agent-per-asserted-caller-and-alert-out-of-band.md) | Rate-limit `register_agent` per asserted caller, meter it on the ledger appender, and raise the trip out of band | accepted; amended 2026-10-01 | 2026-08-29 |
| [0026](0026-mcp-006-is-reachability-through-the-shipped-tool-and-an-unreachable-cell-is-a-finding.md) | Read MCP-006 as reachability through the shipped tool, and record an unreachable cell as a finding rather than manufacturing a path to it | accepted | 2026-08-29 |
| [0027](0027-crash-mcp-011-by-sigkilling-a-purpose-built-server-and-hold-the-narrow-windows-open.md) | Crash MCP-011 by SIGKILLing a purpose-built MCP process, fuzz the kill timing against a measured call, and hold the two narrowest windows open rather than chase them | accepted | 2026-08-29 |
| [0028](0028-place-commit-trailers-in-process-and-refuse-the-messages-git-places-ambiguously.md) | Place commit trailers in process, refuse the messages git places ambiguously, and read I6 as "never emit `Co-authored-by:` at all" | accepted | 2026-08-30 |
| [0029](0029-compose-self-hosted-sigstore-as-its-own-project-joined-to-spires-oidc-network.md) | Compose self-hosted Sigstore as its own project joined to SPIRE's OIDC network, give the log a key that survives a restart, and issue no SCT | accepted | 2026-08-30 |
| [0030](0030-ship-the-mcp-entry-point-and-read-a-run-out-of-the-chain.md) | Ship the MCP entry point, read a run out of the chain in its own package, and make the earliest `run_retired` the answer | accepted; amended 2026-10-01 | 2026-08-30 |
| [0031](0031-orchestrate-released-gitsign-through-git-commit-and-configure-around-the-absent-ct-log.md) | Orchestrate released gitsign through `git commit`, build its environment from nothing, and configure around the absent CT log | accepted | 2026-08-30 |
| [0032](0032-inject-a-sigstore-outage-by-stopping-the-shipped-container-and-assert-the-absence-of-a-commit-against-the-object-database.md) | Inject a Sigstore outage by stopping the shipped container, inject slowness by delaying a real one, and assert the absence of a commit against the object database | accepted | 2026-08-30 |
| [0033](0033-append-the-intent-before-the-credential-is-spent-and-derive-a-ledger-key-per-phase.md) | Order `sign_commit` so nothing that can fail cheaply happens after Phase A, and give each phase its own derived ledger key | accepted | 2026-08-30 |
| [0034](0034-verify-against-the-logs-record-of-the-commit-sha-and-evaluate-the-certificate-at-its-signed-integration-time.md) | Verify against the log's record of the commit SHA, and evaluate the certificate at the log's signed integration time | accepted | 2026-08-30 |
| [0035](0035-drive-the-repair-from-the-intent-and-record-an-expiry-only-on-an-answer.md) | Drive the reconciler's repair from the intent rather than from the log, and record an expiry only on an answer | accepted | 2026-08-30 |
| [0036](0036-cross-check-the-chain-against-rekor-in-both-directions-and-sweep-a-trailing-window.md) | Cross-check the chain against Rekor in both directions, and sweep a bounded trailing window of the log | accepted | 2026-08-30 |
| [0037](0037-gate-i6-over-the-repositorys-own-commits-and-date-the-empirical-half.md) | Gate I6 over every commit the repository already has, refuse a shallow clone, and make GH-001's run date a tracked artefact that expires | accepted | 2026-08-30 |
| [0038](0038-headless-primitives-with-a-governed-token-layer-over-ibm-carbon.md) | Build on headless primitives with a governed token layer rather than IBM Carbon, ship the tokens as plain CSS, and make doc 06 §5.3's colour rule a build failure | accepted | 2026-08-30 |
| [0039](0039-size-from-ops-002s-measurements-and-retire-doc-05-4s-estimates.md) | Size the deployment from OPS-002's measurements, and record what each measured number replaces in doc 05 §4 | accepted | 2026-09-02 |
| [0040](0040-threat-model-review.md) | Close doc 04's open abuse cases against tests that exist, assign REL-001 to release signing, and pin the framework mappings to documents fetched on the review date | accepted | 2026-09-02 |
| [0041](0041-pseudonymise-agent-type-and-task-ref-in-the-spiffe-id-and-resolve-through-the-ledger-row.md) | Pseudonymise `agent_type` and `task_ref` in the SPIFFE ID, and resolve them through the ledger row rather than a key | accepted | 2026-09-02 |
| [0042](0042-answer-anyone-can-verify-with-a-public-rekor-anchor-over-a-self-hosted-fulcio-root.md) | Answer #117's "anyone can verify" with a public Rekor anchor over a self-hosted Fulcio root | accepted | 2026-09-05 |
| [0043](0043-enforce-the-branch-floor-with-gobco-as-a-separate-rerunning-ci-job.md) | Enforce IP §2's 100% branch floor with gobco, in a job that reruns the tests | accepted | 2026-09-05 |
| [0044](0044-resolve-an-alert-into-a-separate-table-and-keep-the-write-off-the-read-only-dashboard.md) | Resolve an alert into a separate table, and keep the write off the read-only dashboard | accepted; amended 2026-10-03 | 2026-09-07 |
| [0045](0045-record-repo-branch-and-parentage-on-a-run.md) | Record which repository, which branch, and which agent started it | accepted | 2026-09-08 |
| [0046](0046-make-every-agent-commit-signed-without-anyone-remembering-to.md) | Make every agent commit signed, without anyone remembering to | accepted | 2026-09-08 |
| [0047](0047-anchor-attribution-to-the-change-not-the-commit-object.md) | Anchor attribution to the change, not the commit object | accepted | 2026-09-09 |
| [0048](0048-drive-the-three-ingestion-tools-from-a-second-harnesss-transcript-and-pin-their-names.md) | Drive the three ingestion tools from a second harness's transcript, and pin their names | accepted | 2026-09-13 |
| [0049](0049-decide-whether-ownership-belongs-in-the-spiffe-id-or-in-a-record-beside-it.md) | Decide whether ownership belongs in the SPIFFE ID or in a record beside it | proposed | 2026-09-16 |
| [0050](0050-prune-the-hot-tier-without-deleting-a-row.md) | Prune the hot tier without deleting a row | accepted | 2026-09-17 |
| [0051](0051-let-a-live-run-adopt-a-dead-runs-work-and-record-the-handover.md) | Let a live run adopt a dead run's work, and record the handover as an event | accepted; superseded in part by [0079](0079-adoption-runs-on-the-commit-path.md) | 2026-09-24 |
| [0052](0052-a-withdrawn-credential-is-a-lapse-not-a-death.md) | A withdrawn credential is a lapse, not a death | accepted | 2026-09-26 |
| [0053](0053-issue-a-runs-identity-only-through-the-attested-mcp.md) | Issue a run's identity only through the attested MCP, never to a workload that declares a label | accepted; amended 2026-10-01 | 2026-09-26 |
| [0054](0054-alerts-live-in-a-header-notification-menu.md) | Alerts live in a header notification menu, not in banners on one page | accepted; amended 2026-10-03 | 2026-09-27 |
| [0055](0055-an-anchor-resolves-the-drift-alert-about-its-segment.md) | An anchor resolves the drift alert about its segment | accepted | 2026-09-27 |
| [0056](0056-a-single-machine-deployment-runs-the-loops-in-the-mcp.md) | A single-machine deployment runs the loops in the MCP | accepted | 2026-09-27 |
| [0057](0057-capture-agent-activity-at-a-model-gateway-with-independent-witnesses.md) | Capture agent activity at a model gateway, with independent witnesses | accepted | 2026-09-28 |
| [0058](0058-an-agents-identity-lifecycle-is-driven-by-its-traffic.md) | An agent's identity lifecycle is driven by its traffic | accepted; amended 2026-10-01, 2026-10-03 and 2026-10-07 | 2026-09-28 |
| [0059](0059-a-commit-is-attributed-through-the-tool-call-that-made-it.md) | A commit is attributed through the tool call that made it | accepted | 2026-09-28 |
| [0060](0060-the-gateway-runs-inside-the-one-innsegl-process.md) | The gateway runs inside the one innsegl process | accepted; amended 2026-10-01 and 2026-10-03 | 2026-09-28 |
| [0061](0061-schema-version-4-records-forks-agent-messages-and-workspace-trees.md) | Schema version 4 records a fork's origin, an agent's own messages, and a per-step workspace tree hash | accepted | 2026-09-28 |
| [0062](0062-reading-the-ledger-requires-a-signed-in-user.md) | Reading the ledger requires a signed-in user | accepted; amended 2026-10-01 and 2026-10-03 | 2026-09-28 |
| [0063](0063-the-core-runs-on-its-own-host-and-every-client-machine-holds-its-own-enrolled-certificate.md) | The core runs on its own host, and every client machine holds its own enrolled certificate | accepted | 2026-10-01 |
| [0064](0064-the-client-derives-the-workspace-and-the-core-binds-it-to-the-installations-scope.md) | The client derives the workspace; the core binds it to the installation's scope | accepted | 2026-10-01 |
| [0065](0065-a-per-repository-mirror-on-the-core-is-the-evidence-store.md) | A per-repository mirror on the core is the evidence store | accepted; amended 2026-10-03 | 2026-10-01 |
| [0066](0066-one-name-one-certificate.md) | One name, one certificate | accepted; amended 2026-10-02 and 2026-10-04 | 2026-10-01 |
| [0067](0067-the-developer-machine-runs-a-development-stack-never-the-live-one.md) | The developer machine runs a development stack, never the live one | accepted | 2026-10-01 |
| [0068](0068-the-client-journals-what-the-core-cannot-record-the-core-imports-it.md) | The client journals what the core cannot record; the core imports it | accepted; amended 2026-10-04 | 2026-10-02 |
| [0069](0069-claude-code-reaches-the-client-as-its-https-proxy.md) | Claude Code reaches the client as its HTTPS proxy | accepted | 2026-10-03 |
| [0070](0070-build-once-deploy-a-verified-image-bundle.md) | Build the images once; the host deploys a bundle only for the commit it verified | accepted | 2026-10-04 |
| [0071](0071-the-projects-mount-tools-are-deprecated-and-their-implementation-removed.md) | The projects-mount tools are deprecated and their implementation removed | accepted | 2026-10-05 |
| [0072](0072-a-development-stack-is-never-the-live-one.md) | A development stack is never the live one | accepted | 2026-10-05 |
| [0073](0073-trust-roots-are-kept-as-an-append-only-history.md) | Trust roots are kept as an append-only history | accepted | 2026-10-07 |
| [0074](0074-trust-keys-are-backed-up-encrypted-and-off-the-host.md) | Trust keys are backed up encrypted, and off the host | accepted; amended by [0082](0082-a-second-unlock-device-a-hardware-security-key-through-the-dashboard.md) | 2026-10-07 |
| [0075](0075-each-host-has-its-own-ca-password-and-the-ca-rotates-by-script.md) | Each host has its own CA password, and the CA rotates by script | accepted | 2026-10-07 |
| [0076](0076-the-ca-key-store-is-unlocked-by-the-operators-machine.md) | The CA key store is unlocked by the operator's machine | accepted; amended by [0082](0082-a-second-unlock-device-a-hardware-security-key-through-the-dashboard.md) | 2026-10-07 |
| [0077](0077-the-mcp-wire-surface-is-deprecated.md) | The MCP wire surface is deprecated | accepted; decision 2 superseded in part by [0083](0083-the-identity-lifecycle-is-served-on-no-listener-by-default.md) | 2026-10-08 |
| [0078](0078-every-service-credential-is-generated-per-host-and-read-from-a-file.md) | Every service credential is generated per host and read from a file | accepted | 2026-10-09 |
| [0079](0079-adoption-runs-on-the-commit-path.md) | Adoption runs on the commit path | accepted | 2026-10-09 |
| [0080](0080-schema-version-5-records-repository-and-branch-as-keyed-pseudonyms.md) | Schema version 5 records repository and branch as keyed pseudonyms, resolved through an erasable alias table | accepted | 2026-10-10 |
| [0081](0081-the-core-can-serve-a-publicly-trusted-server-certificate-obtained-through-acme-dns-01.md) | The core can serve a publicly trusted server certificate, obtained through ACME DNS-01 | accepted | 2026-10-10 |
| [0082](0082-a-second-unlock-device-a-hardware-security-key-through-the-dashboard.md) | A second unlock device: a hardware security key through the dashboard | accepted | 2026-10-11 |
| [0083](0083-the-identity-lifecycle-is-served-on-no-listener-by-default.md) | The identity lifecycle is served on no listener by default | accepted | 2026-10-12 |
| [0084](0084-the-mcp-wire-is-removed.md) | The MCP wire is removed | accepted | 2026-10-12 |
| [0085](0085-machine-enrollment-outlives-its-session-certificate.md) | Machine enrollment outlives its session certificate | accepted | 2026-11-12 |
| [0086](0086-the-credential-kind-selects-between-the-fixed-codex-routes.md) | The credential's kind selects between the two fixed Codex routes | accepted | 2026-12-19 |
| [0087](0087-ci-publishes-signed-images-and-a-host-deploys-only-one-it-verified.md) | CI publishes signed images; a host that names a registry deploys only an image it verified | accepted | 2026-12-19 |
| [0088](0088-an-update-runs-a-step-only-when-what-that-step-reads-has-changed.md) | An update runs a step only when what that step reads has changed | accepted | 2026-12-19 |
| [0089](0089-a-host-deploys-only-a-commit-an-approver-signed-for.md) | A host deploys only a commit an approver signed for | accepted | 2026-12-20 |
| [0090](0090-one-gate-in-front-of-every-start-and-one-command-to-deploy.md) | One gate in front of every start, and one command to deploy | accepted | 2026-12-20 |
| [0091](0091-one-command-updates-a-client-or-the-host-and-a-client-runs-only-an-approved-commit.md) | One command updates a client or the host, and a client runs only an approved commit | accepted | 2026-12-20 |
| [0092](0092-a-steps-inputs-from-the-makefile-and-scripts-are-what-the-step-runs.md) | A step's inputs from the Makefile and scripts are what the step runs | accepted | 2026-12-20 |
| [0093](0093-an-update-waits-for-an-image-that-is-not-published-yet.md) | An update waits for an image that is not published yet | accepted | 2026-12-20 |
| [0094](0094-a-verified-backup-is-kept-in-bounded-number-and-an-encrypted-copy-leaves-the-host.md) | A verified backup is kept in bounded number, and an encrypted copy leaves the host | accepted | 2026-12-20 |
| [0095](0095-the-backup-has-no-route-out-and-a-gated-uploader-carries-the-encrypted-copy.md) | The backup has no route out, and a gated uploader carries the encrypted copy | accepted | 2026-12-21 |
| [0096](0096-the-core-compacts-its-mirrors-and-loses-no-object-by-it.md) | The core compacts its mirrors, and loses no object by it | accepted | 2026-12-21 |
| [0097](0097-a-copy-in-the-bucket-is-filed-by-its-day-and-the-bucket-says-what-it-holds.md) | A copy in the bucket is filed by its day, and the bucket says what it holds | accepted | 2026-12-22 |
| [0098](0098-a-setting-reaches-a-step-through-what-is-rendered-with-it.md) | A setting reaches a step through what is rendered with it | accepted | 2026-12-22 |
| [0099](0099-the-ca-bootstrap-is-the-fourth-image.md) | The CA bootstrap is the fourth image | accepted | 2026-12-22 |
| [0100](0100-client-secrets-are-sealed-by-the-hardware-store.md) | The client's secrets at rest are sealed by the hardware store | accepted | 2026-12-23 |
| [0101](0101-an-update-admits-a-dependency-update-the-hosting-platform-signed.md) | An update admits a dependency update the hosting platform signed | accepted | 2026-12-29 |
| [0102](0102-the-installer-hardens-the-core-host.md) | The installer hardens the core host | accepted | 2026-12-30 |
| [0103](0103-the-runs-table-reads-a-stored-fold-of-the-chain.md) | The runs table reads a stored fold of the chain | accepted | 2026-12-30 |
| [0104](0104-a-tool-call-whose-result-never-comes-is-recorded-without-one.md) | A tool call whose result never comes is recorded without one | accepted | 2026-12-31 |
| [0105](0105-a-withdrawn-runs-waiting-calls-are-recorded-before-the-withdrawal.md) | A withdrawn run's waiting calls are recorded before the withdrawal | accepted | 2026-12-31 |
| [0106](0106-a-result-seen-before-its-call-is-kept-for-the-call.md) | A result seen before its call is kept for the call | accepted | 2027-01-02 |

## Open items

- **ADR-0007** flags a gap it does not close: `VERSIONING.md` protects "the
  `error_class` values they return" without enumerating them, and the only
  enumeration is IP §4, which is local-only. `scripts/protected-surfaces.sh`
  therefore carries the sole shipped copy of that vocabulary. Publishing the
  list belongs with the MCP tool work (RM-022..025).
- **ADR-0009** leaves one question for the human: doc 02 §3 gives
  `ledger_drift_detected` as emitted by `reconciler`, but the component that
  discovers an anchoring failure is the sealer, whose other output
  (`segment_sealed`) doc 02 marks `system`. The alert defaults to `system` and
  the caller may override; which value doc 02 intends needs deciding.
- **ADR-0004** requires one edit outside `docs/adr/`: doc 02 §2's
  `idempotency_key` description must be narrowed to "MCP tool calls that accept
  an `idempotency_key`", and its "≤128" made explicit as bytes. Implementing
  agents do not edit `docs/` outside this directory, so the ADR is the operative
  reading until a human makes that edit.
- **ADR-0005** leaves one question for the human: doc 02 §2 says
  `chain_position` is consecutive "per chain" and never defines a chain, and
  the envelope has no `chain_id`. The ADR defines a chain as a database, which
  is sufficient for the single-chain deployment doc 05 describes. A deployment
  needing several chains in one ledger requires doc 02 to say what names a
  chain and how a verifier reading a sealed segment learns which one it holds.
- ~~**ADR-0002** carries a blocking open verification item: whether public-good
  Fulcio will accept a project-operated OIDC issuer (`oidc.innsegl.dev`).~~
  **Closed 2026-08-28 by [ADR-0010](0010-self-hosted-sigstore-is-the-shipped-default.md).**
  Measured against the live instance: public-good Fulcio accepts no issuer of
  type `spiffe`, and the SPIFFE federation enrollment process ADR-0002's first
  fallback assumed was closed `not_planned` upstream. The second fallback
  triggered — self-hosted Fulcio/Rekor is now the shipped default and
  `oidc.innsegl.dev` is not stood up.
- **ADR-0010** leaves one question that cannot be settled from public sources:
  whether Sigstore's maintainers would entertain a SPIFFE issuer request from a
  project of this size if asked directly. Nobody has asked. Settling it costs
  one issue on `sigstore/fulcio` per that project's own new-IDP process; it is
  not on the critical path and the decision does not change if the answer is
  friendly. ADR-0010 also names a standing re-measurement: one unauthenticated
  `GET https://fulcio.sigstore.dev/api/v2/configuration` tells you whether a
  `spiffe` issuer has reappeared, and belongs with the threat model §6 review
  triggers — a human edit, outside this directory.
- **ADR-0017** leaves two questions for the human. IP §4's error-class
  vocabulary is closed and has no class for "the original call has not finished
  yet"; the MCP idempotency store returns `LEDGER_UNAVAILABLE` because it is the
  only candidate whose `retryable` flag gives the caller the right instruction,
  and whether IP §4 should gain a twelfth class is a protected-surface decision.
  And doc 07 has no test ID for the tool-call idempotency store itself: LED-008
  is the ledger's event-level dedupe, and MCP-007 and MCP-011 reach this layer
  only through tools that do not exist yet.
- **ADR-0018** leaves two questions for the human. IP §4's closed vocabulary
  has no class for "the caller sent an argument that cannot name a run";
  `register_agent` reports `INVARIANT_VIOLATION`, following the precedent
  already in the shipped source, which is alert-level for what may be a typo.
  And doc 07 has no ID for the ordering the ADR fixes — that the identity is
  never created before its record — which is the property a future reordering
  would silently break; **MCP-017** is proposed for it.
- **ADR-0020** leaves two questions for the human. Doc 07 has no ID for
  retirement's ordering either — the same gap ADR-0018 proposed **MCP-017** for,
  seen from the other direction: with SPIRE down the `run_retired` event exists
  and the entry survives, and with the ledger down SPIRE is never asked. And
  doc 07's MCP-009 row carries retirement's own idempotency in a parenthesis
  while doc 01 §4 states it as part of the signature and RM-025 states it as an
  acceptance criterion of its own; whether it should be a separate ID is a
  doc 07 edit. The ADR also records a consequence a later issue must honour: a
  run directory answering `CredentialRuns.CredentialRun` must report the
  **earliest** `run_retired` for a run, because concurrent first retirements can
  append two and IP §4 requires every later call to be answered with the
  original.
- **ADR-0024** leaves two items for the human. Readiness proves reachability,
  never writability — a read-only Postgres, a full disk or a Fulcio that serves
  its root and refuses to issue are all reported healthy — and that limit must
  appear wherever the endpoint is documented for operators. And doc 07 has no ID
  for the Sigstore half against a *real* Fulcio and Rekor, which cannot be
  written until RM-030 (#38) lands them in `deploy/compose/`; **MCP-018** is
  proposed for it.
- **ADR-0025** leaves four items for the human. IP §6.10 says "per caller" and
  E1 exempts the authorization that would make a caller identifiable, so the
  bucket is keyed on the asserted (`agent_type`, `task_ref`) pair: a runaway
  loop is bounded, an adversary who varies either value is not, and doc 04 §5's
  residual risks should say so rather than letting AB-07 read as fully closed.
  Doc 02 §3 has no event type for a rate-limit trip, so the trip is an operator
  alert and not a ledger record — conformant with doc 05 §2's "an event type
  **or** test", and `rate_limit_exceeded` is what doc 02 §3 would need if a
  record is wanted. And IP §4 has no class for "slow down" and no `retry_after`
  field; the refusal ships as `IDENTITY_UNAVAILABLE` with the wait in the
  message, which is the **third** situation to share that workaround after
  ADR-0017's and ADR-0018's — the case for a twelfth class is now cumulative.
- **ADR-0027** leaves three items for the human. IP §6.6 opens with "Every tool
  call is idempotent via required `idempotency_key`", and doc 07's MCP-011 row
  expects "Original result returned" from every tool — but ADR-0004 already
  decided that `get_credential` and `retire_agent` take no key, and that
  `get_credential` must *not* be deduplicated because "each issuance is a
  distinct auditable fact". Read literally, IP §6.6 and MCP-011 therefore ask
  for behaviour ADR-0004 forbids; read with ADR-0004, they ask for three
  different things of four tools. The harness asserts the ADR-0004 reading and
  names it per tool, and IP §6.6 should say "every tool call that accepts an
  `idempotency_key`" with MCP-011 stating what the two unkeyed tools owe a
  replay instead — which is IP §4's own words for `retire_agent` (the original
  timestamp) and "no second identity, one record per issuance" for
  `get_credential`. Second: IP §6.6 is written about a process and there is no
  process — nothing wires the five tools onto a listener, which RM-026 and
  RM-027 both flagged; `test/failure/crashd` is a test-only stand-in and the
  real `cmd/innsegl mcp serve` should replace it. Third: `internal/mcp`
  declares `CredentialRuns` and ships no implementation of it, so `crashd`
  carries the second private copy after RM-028's; the reader belongs with that
  entry point.
- **ADR-0026** leaves two items for the human. IP §4 presents the eleven error
  classes as one vocabulary shared by all five tools; RM-028's reachability
  matrix found that for four of the five whole columns are empty — no MCP tool
  can raise `ATTESTATION_FAILED` at all, because attestation happens at the
  Workload API and the tools only ever touch SPIRE's admin APIs — so IP §4
  should say per tool which classes a caller must handle, or state that the
  vocabulary is deliberately shared and over-broad. And doc 07's MCP-006 says
  "reachable per tool" without saying reachable *through what*: RM-020's matrix
  proves each class renderable over the transport and RM-028's proves each one
  reachable through a shipped tool, and the two readings currently collide on
  one line.
- **ADR-0029** leaves one spec edit for the human, and it is the second half of
  an edit ADR-0010 already named. Doc 05 §1's `fulcio` row still reads "Compose
  default is the **local** stack so CI needs no network; the *installed product*
  default is public Sigstore per ADR-0002 — the compose README states this
  asymmetry explicitly." ADR-0010 removed that asymmetry, so the row instructs
  the compose README to state something untrue;
  `deploy/compose/sigstore/README.md` states the current position and names the
  row as stale instead. Doc 05 §3's `oidc.innsegl.dev` row is the same edit's
  other half — ADR-0010 decision 1 already decided it is not built. Separately,
  and inside the repository rather than the specs,
  `deploy/compose/spire.yml` still defaults `INNSEGL_SPIRE_JWT_ISSUER` to
  `https://oidc.innsegl.dev`: every path the project actually uses needs
  `http://spire-oidc:8080`, which is why `make sigstore-up` sets it for both
  compose files and `sigstore.yml` refuses to start without it. Changing that
  default is RM-014's file.
- **ADR-0030** leaves three things for the human and resolves none of them.
  `run_expired` does not set `CredentialRun.RetiredAt`, so a run the reaper
  expired reads as live to the run directory and is refused one layer down as
  `RUN_NOT_FOUND` rather than `RUN_ALREADY_RETIRED`; whether an expired run
  should be reported as retired is a question about IP §4's vocabulary and
  doc 02 §3's two terminal events. Doc 07 has no test-catalog ID for the entry
  point, so "the server starts and answers a real call end to end" and "the
  served `register_agent` is metered" are unnumbered — the fourth and fifth
  such cases since ADR-0018 proposed MCP-017. And the register_agent rate limit
  is now ON in the shipped entry point, which makes ADR-0025's follow-up 1 — a
  twelfth error class, or a `retry_after` on IP §4's error object — a live cost
  rather than a hypothetical one.
- **ADR-0031** leaves four. `gitsign` is a runtime dependency with no `go.mod`
  entry, pinned only by the test harness's `harnessGitsignVersion` — deliberate,
  and it means a version bump is invisible to `go mod` tooling.
  `internal/signing/testdata/sigstore-testscope.yml` is a compose overlay under
  `internal/` because RM-032 does not own `deploy/`; ADR-0029 asked for it in
  `deploy/compose/` and moving it there is a rename that should happen the
  moment a second suite needs it. `deploy/compose/spire/register.sh` cannot be
  driven against a per-process stack — it hardcodes `innsegl-spire-oidc` and
  `-f spire.yml` with no project — so the Go harness reimplements its five
  selectors; parameterising the script is `deploy/`'s to do, and until it
  happens every suite that needs Fulcio will rediscover that a missing OIDC
  registration presents as Fulcio's "There was an error processing the identity
  token". And doc 07 has no ID for the wrapper's own certificate check, the
  INVARIANT_VIOLATION that arrives from our own side; proposed **SIG-010**.
- **ADR-0032** leaves four, and two of them are questions about the spec rather
  than about the code. IP §6.3 asks the signing path for "bounded retries with
  backoff and jitter"; MEASURED, `internal/signing`'s trust-material probe makes
  exactly one attempt and its Rekor lookup makes exactly five at a constant
  500 ms — bounded, waiting, and with neither growth nor jitter — so whether
  that sentence is a requirement is a question for the human, and RM-034 could
  not answer it because `internal/**` is outside its scope. Doc 07's SIG-004
  parenthesis, "assert lock released", assumes a lock that the shipped
  `git commit --file` invocation never takes: measured, the whole-index path
  releases `.git/index.lock` before calling the signing program, while a
  pathspec would hold it across the signature — so the clause is satisfied
  structurally and is one argument away from not being. A warm `Signer` maps a
  Rekor outage to `ErrSigning` rather than `ErrTransparencyUnavailable`, which
  RM-033's `sign_commit` has to render as `TRANSPARENCY_UNAVAILABLE` or the
  class is right only on a run's first commit. And `test/failure` now carries a
  second Sigstore compose overlay for the same reason ADR-0031 carried the
  first — no ownership of `deploy/` — so the move ADR-0031 asked for now has two
  copies to delete instead of one.
- **ADR-0033** leaves three, and one of them is a question about the spec. IP §4
  names `sign_commit`'s `staged_ref` argument once and no document in `docs/`
  defines it, so reading it as "a git revision naming the tree the caller
  staged, which must equal the index" is an INFERENCE — a caller who reads it as
  the branch being committed to gets a refusal, and that is a question for the
  human rather than permission to widen the reading. Doc 07 has no ID for the
  property IP §6.5 exists to state: SIG-001's "intent+recorded events in order"
  covers the two events, and the assertion that the SIGNATURE fell between them
  is unnumbered — proposed **SIG-011**. And the five-selector registration of
  `spire-oidc` that ADR-0031 had to reimplement now exists in three places
  (`internal/signing`, `internal/mcp`, `test/failure`), because
  `deploy/compose/spire/register.sh` still hardcodes one container name and one
  project; parameterising it is `deploy/`'s to do and every suite that needs
  Fulcio pays for its absence again.
- **ADR-0034** leaves five, and the first is the one to act on. The verifier
  FETCHES Fulcio's root and Rekor's log key from the URLs it is given, because
  that is what a stranger has, which means `innsegl verify` pointed at an
  endpoint an attacker controls proves nothing; pinning them (`--rekor-key`,
  `--fulcio-root`, with the fetch as a named fallback) is the next serious step
  for that package and it was not invented quietly here. A second CMS
  certificate reader now exists, in a package that may not import the first —
  threat model §5.4's concern, doubled. Doc 07 has no ID for the signed entry
  timestamp, which is what makes VER-004's and VER-005's "moment" trustworthy;
  proposed **VER-007**. `scripts/coverage-floors.sh` has no line floor for
  `internal/verify` (the branch floor does apply); the entry to add is
  `"internal/verify 95"`, and `scripts/` is not RM-037's to change. And
  `register.sh` has now been reimplemented a FOURTH time, and
  `sigstore-testscope.yml` is now referenced by a second suite from inside
  `internal/signing/testdata/` — both are the same unowned `deploy/` work
  ADR-0031 and ADR-0032 already asked for.
- **ADR-0035** leaves three, and the first is a defect in shipped code. The run
  directory (`internal/rundir`) uses `task_ref` VERBATIM as the SPIFFE ID's
  `{task_id}`, and doc 02 §5 makes `{task_id}` lowercase — so doc 02's own
  golden fixture 01, whose `task_ref` is `"JIRA-118"` and whose SPIFFE ID holds
  `jira-118`, would be refused by the shipped directory as an identity that
  "does not name run … of task …". `internal/mcp`'s SIG-001 harness lowercases
  it and the shipped directory does not; RM-035's integration case uses an
  already-lowercase `task_ref` and says so rather than papering over it. It is
  RM-068's (#89) to answer. Doc 07 has no ID for the property that keeps an
  expiry honest — that a Rekor outage produces no `commit_intent_expired` —
  proposed **REC-006**. And IP §6.5 does not say what to do when two signed
  commits claim one intent; the reconciler refuses and alerts, and superseding
  one with the other is a schema question and a human's.
- **ADR-0036** leaves four, and the first is that the control ships dark.
  `Config.Drift` is optional and `cmd/innsegl/reconcile.go` — not RM-036's —
  does not set it, so REC-003 and REC-004 are proved by tests and are not
  running in a deployment; wiring it, with a `-sweep-window` flag, is the
  follow-up. Doc 07 has no ID for the negative control that makes both cases
  mean anything (a legitimate signed commit raising nothing), proposed
  **REC-007**, nor for the second-order fabrication — a `commit_recorded`
  pointed at a real entry belonging to another commit or another identity —
  proposed **REC-008**; both are written and green. And issue #44's acceptance
  criteria claim AB-04, which doc 04 §3 assigns to MCP-008, SPI-004 and
  MCP-014; this work closes AB-03 and is only a partial detection for AB-04,
  and says so rather than claiming it.
- **ADR-0037** leaves five, and the first is that I6 is only half demonstrated.
  GH-001 has never been run — it needs a throwaway GitHub repository and a push
  credential — so `test/e2e/testdata/gh-001-run.json` reads status `never-run`,
  `TestGH001TheRecordedRunDateIsHonest` logs UNPROVEN on every CI run, and the
  monthly job in `author-gate.yml` fails until a human provisions it. Per IP §8
  that makes I6's outward half unimplemented, and it says so rather than
  claiming the gate covers it. doc 07 has no ID for the anti-vacuity guard that
  makes GH-002 mean anything — the same scan over this history under the
  zero-value policy must refuse every commit — proposed **GH-003**, nor for the
  honesty of the dated record itself, proposed **GH-004**; both are written and
  green. `test/e2e/testdata/author-policy.json` is a repository-level policy
  living under `testdata/` because RM-038 owns no better home; moving it beside
  `CONTRIBUTING.md` belongs to whoever owns root markdown. And the co-authorship
  half of the gate cannot see a line whose carriage return survived into the
  commit object, because `signing.CommitMessage` refuses a C0 control before it
  looks for the trailer — bounded, flagged, not resolved.
- **ADR-0038** leaves three, and the first is a question about doc 06 rather
  than about the code. doc 06 §3.1 puts "verification pass rate" on the overview
  and says a rate below 100% is "rendered as a warning state, not a neutral
  number"; it does not say what a rate *at* 100% is, and §5.3 reserves green for
  cryptographic verification while assigning "positive trends" to neutral grey.
  The tokens permit either reading and RM-044 (#52) has to pick one. Second,
  doc 07 has no ID for the token layer's half of the colour rule: FE-013 scans
  *rendered* views for green and cannot run until views exist, while the
  structural half — that the sheet cannot express a green outside
  `proof-verified`, and that all 32 declared contrast pairs hold in both modes —
  runs today with no browser; proposed **FE-014** (U), with the ten-case
  anti-vacuity self-test proposed **FE-015** (U). Both are written and green.
  Third, the token gate is not wired into CI: `web/src/tokens/check-tokens.sh`
  and its self-test need no Go, no Docker and no Node, and adding them is two
  lines in a workflow RM-039 does not own — the same unowned-`.github/` and
  unowned-`scripts/` gap ADR-0031 and ADR-0037 already recorded.
- **ADR-0040** is the Phase 5 threat-model review and leaves five things for a
  human, four of them edits to normative documents the ADR is not allowed to
  make. doc 04 §2, §3 and §4 still read "open — add TC", "open — CI check" and
  "Open: add release-signing test/CI check ID" for abuse cases the review closed
  against `SPI-008`, `SER-005` and the newly assigned `REL-001`; the full list
  of rows doc 04 must be given is in that ADR's last section. doc 07 has no row
  for `SPI-008` and no `TC-REL` family for `REL-001`/`REL-002`/`REL-003`, and it
  is now sixty-six IDs behind the source — every `FE-016`…`FE-107`, `OPS-005`
  and `OPS-006` — which means an artifact that ships cites IDs the catalogue
  cannot resolve. `REL-001` is assigned but unimplemented: RM-056 (#64) built
  the release workflow in the same wave without being able to see this ADR, so
  whoever reconciles the wave has to decide whether what it built matches the
  six obligations §"REL-001" states, and rename it if not. AB-12's first control
  as doc 04 words it — "signed instruction files" — has nothing in the public
  tree to sign, because `.gitignore` excludes `.*` and all of `docs/` bar this
  directory; the ADR records that as a residual rather than as pending work, and
  doc 04 should either strike the control or say why it cannot exist. And one
  OWASP identifier is deliberately blank: doc 04's "identity-spoofing/
  impersonation" is pinned to `ASI03`, which is primary-sourced, but its
  T-number could not be read from any OWASP document reachable on 2026-09-02 and
  was left unguessed.
- **ADR-0041** pseudonymises the SPIFFE ID's `{agent_type}` and `{task_id}` and
  leaves three things for a human. doc 07 has no IDs for it: `PRI-001`…`PRI-004`
  are used in the code and are not in the catalogue, which is a new family and
  not only four more rows. doc 02 §6's golden fixture 01 still shows
  `spiffe://innsegl.dev/agent/fix-ci/jira-118/run-42` beside `task_ref`
  `JIRA-118`; the fixture is immutable bytes and correct as bytes, but the
  section reads as though that composition is what `register_agent` produces,
  which is now true only under identity mode `literal`. And the ADR narrows one
  invariant check — `mcp.credentialRunIdentity` can no longer compare the
  identity's first two segments against the recorded values — with the residue
  asserted as a test; whether that trade is acceptable is a human's call to
  ratify, and re-tightening it needs a way to make the comparison without
  holding the deployment secret on a read path.
- **ADR-0042** answers #117's "anyone can verify" with a public Rekor anchor
  over a self-hosted Fulcio root, **accepted on 2026-09-05**. It rests
  on two measurements — public Fulcio's allowlist enrolls no `spiffe` issuer
  (ADR-0010, re-cited), and public Rekor performs no issuer or chain validation
  on submission (`sigstore/rekor` read at `main` on 2026-09-03, with the three
  call sites quoted). It leaves four things for a human, all still open. Where the Fulcio root
  is published and how a verifier survives its rotation is unsettled, and a
  verification story resting on a certificate nobody can fetch is not one. doc
  05 §1's twelve rows assume a local Rekor and do not describe a deployment
  whose log is somebody else's. doc 07 has no IDs, and what can honestly be
  tested is a smaller claim than the arrangement makes, so naming them is not a
  mechanical addition. And one empirical point is deliberately left open: no
  already-published entry in the public log bearing a foreign CA's certificate
  was located, and the ADR says so rather than presenting the source finding as
  though an example had been seen.
