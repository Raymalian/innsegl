// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"

	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/mcp"
	"innsegl.dev/innsegl/internal/spire"
)

// ---------------------------------------------------------------------------
// The retryability table.
//
// It is transcribed BY HAND from IP §4 and ADR-0016 and is never read from the
// code under test. A matrix that asks the implementation what it thinks the
// flag is proves only that the implementation agrees with itself; this table
// is the specification, and a production change that disagrees with it shows
// up as a diff against the documents rather than as a green run.
//
// Where IP states the flag verbatim the quotation is the source. Where it does
// not — eight of the eleven — ADR-0016 is binding and each row is marked
// *stated* or *derived* exactly as that ADR marks it.
// ---------------------------------------------------------------------------

type retryRule struct {
	retryable bool
	source    string
}

var ip4Retryable = map[mcp.Class]retryRule{
	mcp.ClassAttestationFailed:       {false, `stated — IP §6.1: "ATTESTATION_FAILED, not retryable"`},
	mcp.ClassIdentityUnavailable:     {true, `stated — IP §6.1: "spire-server down at register_agent → IDENTITY_UNAVAILABLE, retryable"`},
	mcp.ClassCredentialExpired:       {false, "derived — ADR-0016: the credential is part of the request; IP §6.2 forbids extending a TTL to help"},
	mcp.ClassAudienceMismatch:        {false, "derived — ADR-0016: the allowlist does not change between two identical calls"},
	mcp.ClassLedgerUnavailable:       {true, "derived — ADR-0016: IP §6.4, Postgres down is a dependency outage"},
	mcp.ClassSigningUnavailable:      {true, `stated — IP §6.3: "Fulcio down → SIGNING_UNAVAILABLE, retryable"`},
	mcp.ClassTransparencyUnavailable: {true, "derived — ADR-0016: IP §6.3, Rekor down is the same shape as Fulcio down"},
	mcp.ClassRunNotFound:             {false, "derived — ADR-0016: an absent run does not appear by being asked for twice"},
	mcp.ClassRunAlreadyRetired:       {false, "derived — ADR-0016: IP §6.2, retirement is immediate and terminal, and I4 forbids un-retiring"},
	mcp.ClassDuplicateRequest:        {false, "derived — ADR-0016: the second answer to a duplicate is the same duplicate (ADR-0004)"},
	mcp.ClassInvariantViolation:      {false, "derived — ADR-0016: IP §6.2 makes it alert-level; a retry repeats the violation"},
}

// ---------------------------------------------------------------------------
// The matrix.
// ---------------------------------------------------------------------------

// verdict records whether an engine operation can return an error class.
type verdict int

const (
	// reachable cells supply a fixture that drives the engine to the class.
	reachable verdict = iota
	// unreachable: no input can. IP §4 lists the class for every tool, so this
	// is a finding about the document, not a hole in the tests. why says which
	// dependency or argument the tool does not have.
	unreachable
)

// runIDRule is what IP §4's optional `run_id` must do on this cell. doc 02 §1
// makes absent and empty distinct states, so "absent" is asserted as the key
// not being there, never as the empty string.
type runIDRule int

const (
	runIDAbsent runIDRule = iota
	runIDPresent
)

type cell struct {
	op      operation
	class   mcp.Class
	verdict verdict
	// why explains an unreachable cell. It is the finding.
	why string
	// runID says whether the error is scoped to a run.
	runID runIDRule
	// deadLedger marks a cell that needs Postgres to be genuinely down. Those
	// cells run together against one killed container.
	deadLedger bool
	// drive sends the input that reaches the class and returns what came back.
	drive func(t *testing.T, s *stack) *mcp.Error
}

var engineOperations = []operation{registerOperation, issueOperation, retireOperation, recordOperation}

// ENG-002 records each operation's reachable and unreachable error classes.
var matrix = []cell{
	// -----------------------------------------------------------------------
	// register_agent(agent_type, task_id, idempotency_key)
	// -----------------------------------------------------------------------
	{
		op: registerOperation, class: mcp.ClassAttestationFailed, verdict: unreachable,
		why: "register_agent reaches SPIRE only through the admin entry API, and internal/spire's " +
			"classifyAdmin (client.go) has no path to ATTESTATION_FAILED — it maps PermissionDenied " +
			"to INVARIANT_VIOLATION. The class is raised only by classifyWorkload (credential.go), " +
			"on the Workload API, which no MCP tool calls: attestation happens when the WORKLOAD " +
			"fetches its SVID from spire-agent, not when the MCP creates an entry. IP §6.1's " +
			"selector-mismatch case is real, and it is SPI-002's, not an MCP tool's.",
	},
	{
		op: registerOperation, class: mcp.ClassIdentityUnavailable, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			// IP §6.1's headline case: spire-server down at register_agent.
			s.spire.failRegister = &spire.Error{
				Class: spire.ClassIdentityUnavailable, Op: "register_agent",
				Message: "connection refused", Retryable: true,
			}
			return s.registerError(t, mcp.GatewayRegistration{
				AgentType: testAgentType, TaskID: testTaskID, IdempotencyKey: "ident-down",
				Repo: testRepo, Branch: testBranch,
			})
		},
	},
	{
		op: registerOperation, class: mcp.ClassCredentialExpired, verdict: unreachable,
		why: "register_agent is handed no credential and mints none — IP §4 gives it three arguments, " +
			"none of them a token, and RegisterAgentConfig has no minter. There is nothing whose " +
			"validity window could have passed.",
	},
	{
		op: registerOperation, class: mcp.ClassAudienceMismatch, verdict: unreachable,
		why: "Registration neither requests a credential nor presents one to a relying party.",
	},
	{
		op: registerOperation, class: mcp.ClassLedgerUnavailable, verdict: reachable,
		runID: runIDAbsent, deadLedger: true,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			return s.registerError(t, mcp.GatewayRegistration{
				AgentType: testAgentType, TaskID: testTaskID, IdempotencyKey: "after-outage",
				Repo: testRepo, Branch: testBranch,
			})
		},
	},
	{
		op: registerOperation, class: mcp.ClassSigningUnavailable, verdict: unreachable,
		why: "no MCP tool but sign_commit talks to Fulcio (IP §6.3). RegisterAgentConfig has no " +
			"Sigstore dependency to fail; RM-033 (#41) is where this class becomes reachable.",
	},
	{
		op: registerOperation, class: mcp.ClassTransparencyUnavailable, verdict: unreachable,
		why: "no MCP tool but sign_commit talks to Rekor (IP §6.3). Deferred to RM-033 (#41) the same " +
			"way SIGNING_UNAVAILABLE is.",
	},
	{
		op: registerOperation, class: mcp.ClassRunNotFound, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			// classifyAdmin maps codes.NotFound to RUN_NOT_FOUND, and a
			// registration whose attested PARENT node is gone is exactly that:
			// SPIRE has nothing to hang the entry off.
			s.spire.failRegister = &spire.Error{
				Class: spire.ClassRunNotFound, Op: "register_agent",
				Message: "no such parent entry " + testParentID, Retryable: false,
			}
			return s.registerError(t, mcp.GatewayRegistration{
				AgentType: testAgentType, TaskID: testTaskID, IdempotencyKey: "no-parent",
				Repo: testRepo, Branch: testBranch,
			})
		},
	},
	{
		op: registerOperation, class: mcp.ClassRunAlreadyRetired, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			// SPIRE says the entry exists and then says it holds none. The
			// only things that delete a run's entry are retirement and the
			// reaper, so register_agent fails closed rather than resurrecting
			// a retired identity under the same key.
			s.spire.duplicateOnRegister = true
			s.spire.vanishOnLookup = true
			return s.registerError(t, mcp.GatewayRegistration{
				AgentType: testAgentType, TaskID: testTaskID, IdempotencyKey: "vanished",
				Repo: testRepo, Branch: testBranch,
			})
		},
	},
	{
		op: registerOperation, class: mcp.ClassDuplicateRequest, verdict: reachable,
		runID: runIDAbsent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			s.registerRun(t, "reused-key")
			// The same key, a different request. ADR-0004: the caller is
			// refused rather than handed an answer to a question it did not
			// ask. Real Postgres, real UNIQUE index.
			return s.registerError(t, mcp.GatewayRegistration{
				AgentType: "other-agent", TaskID: testTaskID, IdempotencyKey: "reused-key",
				Repo: testRepo, Branch: testBranch,
			})
		},
	},
	{
		op: registerOperation, class: mcp.ClassInvariantViolation, verdict: reachable,
		runID: runIDAbsent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			// agent_type is a component of the run's SPIFFE ID, so doc 02 §5's
			// identifier grammar applies. Refused before any dependency is
			// consulted, which is why there is no run to name.
			return s.registerError(t, mcp.GatewayRegistration{
				AgentType: "Not An Identifier!", TaskID: testTaskID, IdempotencyKey: "bad-type",
			})
		},
	},

	// -----------------------------------------------------------------------
	// get_credential(run_id, audience)
	// -----------------------------------------------------------------------
	{
		op: issueOperation, class: mcp.ClassAttestationFailed, verdict: unreachable,
		why: "get_credential's two SPIRE calls are RequireActiveRun (the admin entry API) and " +
			"MintJWTSVID (the admin SVID API). Neither classifier can produce ATTESTATION_FAILED: " +
			"credentialMintCodes maps PermissionDenied to INVARIANT_VIOLATION, and " +
			"TestENG002SigningMinterGRPCFailures sweeps every gRPC code through the " +
			"SHIPPED minter to prove it.",
	},
	{
		op: issueOperation, class: mcp.ClassIdentityUnavailable, verdict: reachable,
		// FINDING: the mint path classifies with an empty run id
		// (credentialMintError("", err) in get_credential.go), so the one
		// class a caller is most likely to retry arrives without the run it
		// belongs to. IP §4 makes run_id optional, so this is legal — it is
		// asserted here as the observed behaviour, not endorsed.
		runID: runIDAbsent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			run := s.registerRun(t, "cred-ident-down")
			s.conn.failWith(codes.Unavailable, "spire-server is not accepting connections")
			return s.issueError(t, run.RunID)
		},
	},
	{
		op: issueOperation, class: mcp.ClassCredentialExpired, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			run := s.registerRun(t, "cred-expired")
			// SPIRE hands back a token whose validity window has already
			// closed. IP §6.2: never sign with an expired credential, never
			// extend a TTL to help — so it is refused rather than released.
			s.conn.set(func(f *fakeConn) { f.expiry = time.Now().Add(-time.Minute) })
			return s.issueError(t, run.RunID)
		},
	},
	{
		op: issueOperation, class: mcp.ClassAudienceMismatch, verdict: unreachable,
		why: "IssueForSigning always requests the Sigstore audience. Audience validation for a mismatched minter reply is covered by the credential engine tests.",
	},
	{
		op: issueOperation, class: mcp.ClassLedgerUnavailable, verdict: reachable,
		runID: runIDPresent, deadLedger: true,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			return s.issueError(t, s.outageRunID)
		},
	},
	{
		op: issueOperation, class: mcp.ClassSigningUnavailable, verdict: unreachable,
		why: "get_credential mints a JWT-SVID; it never reaches Fulcio. IP §1 puts Fulcio downstream " +
			"of the credential, in sign_commit — RM-033 (#41).",
	},
	{
		op: issueOperation, class: mcp.ClassTransparencyUnavailable, verdict: unreachable,
		why: "get_credential mints a token and records the issuance; it never reaches Rekor. " +
			"CredentialConfig has no transparency dependency to be down. IP §6.3's case belongs to " +
			"sign_commit, RM-033 (#41).",
	},
	{
		op: issueOperation, class: mcp.ClassRunNotFound, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			return s.issueError(t, unknownRunID)
		},
	},
	{
		op: issueOperation, class: mcp.ClassRunAlreadyRetired, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			run := s.registerRun(t, "cred-retired")
			s.retireRun(t, run.RunID)
			// IP §6.2: retirement is effective immediately, with no
			// cached-credential grace path through the MCP.
			return s.issueError(t, run.RunID)
		},
	},
	{
		op: issueOperation, class: mcp.ClassDuplicateRequest, verdict: unreachable,
		why: "ADR-0004 forbids get_credential an idempotency_key, now or ever: IP §6.2 requires an " +
			"expired SVID to be re-fetched, so a repeat call is a second issuance and its own " +
			"auditable fact. With no key there is no claim to conflict with, and CredentialConfig " +
			"holds no idempotency store. There is no caller-supplied key.",
	},
	{
		op: issueOperation, class: mcp.ClassInvariantViolation, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			run := s.registerRun(t, "cred-wrong-identity")
			// SPIRE returns a credential belonging to another run. I2 and
			// IP §6.2: a credential is bound to one run, and what came back is
			// checked against what was asked for before anything is released.
			s.conn.set(func(f *fakeConn) {
				f.id = "spiffe://" + testTrustDomain + "/agent/" + testAgentType + "/" + testTaskID + "/" + unknownRunID
			})
			issued, err := s.issue(t, run.RunID, run.SPIFFEID)
			if issued.Token != "" || s.countEvents(t, run.RunID, event.EventTypeCredentialIssued) != 0 {
				t.Fatal("issuing for the wrong identity released or recorded a credential")
			}
			return expectError(t, issueOperation, err)
		},
	},

	// -----------------------------------------------------------------------
	// retire_agent(run_id)
	// -----------------------------------------------------------------------
	{
		op: retireOperation, class: mcp.ClassAttestationFailed, verdict: unreachable,
		why: "retire_agent's one SPIRE call is RetireRun on the admin entry API, whose classifier " +
			"(classifyAdmin) has no ATTESTATION_FAILED case. Deleting an entry attests nothing.",
	},
	{
		op: retireOperation, class: mcp.ClassIdentityUnavailable, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			run := s.registerRun(t, "retire-spire-down")
			s.spire.failRetire = &spire.Error{
				Class: spire.ClassIdentityUnavailable, Op: "retire_agent",
				Message: "connection refused", Retryable: true,
			}
			// ADR-0018: the record lands first, so this reports an INCOMPLETE
			// retirement — the run is retired as far as every MCP path is
			// concerned, and the entry is left for a retry or the reaper.
			return s.retireError(t, run.RunID)
		},
	},
	{
		op: retireOperation, class: mcp.ClassCredentialExpired, verdict: unreachable,
		why: "IP §4 gives retire_agent one argument, a run_id, and RetireAgentConfig has no minter. " +
			"No credential reaches it and none is issued by it, so there is nothing whose validity " +
			"window could have passed.",
	},
	{
		op: retireOperation, class: mcp.ClassAudienceMismatch, verdict: unreachable,
		why: "Retirement operates on a run ID and never presents a credential to a relying party.",
	},
	{
		op: retireOperation, class: mcp.ClassLedgerUnavailable, verdict: reachable,
		runID: runIDPresent, deadLedger: true,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			return s.retireError(t, s.outageRunID)
		},
	},
	{
		op: retireOperation, class: mcp.ClassSigningUnavailable, verdict: unreachable,
		why: "retire_agent appends `run_retired` and deletes a SPIRE entry. RetireAgentConfig has no " +
			"Fulcio dependency to be down; IP §6.3's case belongs to sign_commit, RM-033 (#41).",
	},
	{
		op: retireOperation, class: mcp.ClassTransparencyUnavailable, verdict: unreachable,
		why: "retire_agent never reaches Rekor; segment anchoring is asynchronous and is not on any " +
			"tool call path. IP §6.3's case belongs to sign_commit, RM-033 (#41).",
	},
	{
		op: retireOperation, class: mcp.ClassRunNotFound, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			return s.retireError(t, unknownRunID)
		},
	},
	{
		op: retireOperation, class: mcp.ClassRunAlreadyRetired, verdict: unreachable,
		why: "IP §4 makes this the one tool that must NOT report it: \"Idempotent: retiring a retired " +
			"run returns success with the original timestamp\", which doc 07 MCP-009 restates as the " +
			"parenthesised carve-out. retire_agent reads run.Retired() and SKIPS the append rather " +
			"than refusing. Asserted by TestENG005RetirementRetainsItsOriginalTimestamp.",
	},
	{
		op: retireOperation, class: mcp.ClassDuplicateRequest, verdict: unreachable,
		why: "ADR-0004: retire_agent accepts no idempotency_key and `run_retired` carries none — " +
			"\"a run retires once; a separate key would invent a way for two retirements of one run " +
			"to disagree\". RetireAgentConfig holds no idempotency store, so there is no claim to " +
			"conflict with. There is no caller-supplied key.",
	},
	{
		op: retireOperation, class: mcp.ClassInvariantViolation, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			// The run directory answers with an identity that is not this
			// run's. retire_agent checks the answer rather than trusting it,
			// because a directory that named another run's identity would
			// otherwise be a way to delete an entry that is not this run's.
			const forged = "run-ffffffffffffffffffffffffffffffff"
			s.appendRaw(t, event.Fields{
				event.FieldSchemaVersion:  event.SchemaVersion,
				event.FieldEventType:      event.EventTypeRunRegistered,
				event.FieldSource:         event.SourceMCP,
				event.FieldRunID:          forged,
				event.FieldSpiffeID:       "spiffe://" + testTrustDomain + "/agent/" + testAgentType + "/" + testTaskID + "/" + unknownRunID,
				event.FieldIdempotencyKey: "forged-directory",
				event.FieldAgentType:      testAgentType,
				event.FieldTaskRef:        testTaskID,
				event.FieldRepo:           testRepo,
				event.FieldBranch:         testBranch,
			})
			return s.retireError(t, forged)
		},
	},

	// -----------------------------------------------------------------------
	// observe_tool_call(run_id, tool, body, run_token?)
	//
	// RM-127 (#206), E11. The tool takes an observed call WITH its body, digests
	// and stores the body on the operator's own volume, and appends the
	// `tool_call` by reference. Two consequences decide most of these eleven.
	//
	// It holds no credential and reaches no remote service. ObserveToolCallConfig
	// has four members — a run directory, the ledger, the idempotency store and
	// a body volume — and a run-token secret; there is no SPIRE client, no
	// minter, no Fulcio and no Rekor. Five of the eleven classes name a
	// dependency this tool does not have.
	//
	// And it writes to TWO stores, not one. That is why LEDGER_UNAVAILABLE is
	// driven below through the volume rather than through Postgres: a broken
	// volume is a failure no other tool on the surface can produce, and the
	// class it returns is the whole of I3's converse — a body that could not be
	// kept must not be recorded as observed.
	// -----------------------------------------------------------------------
	{
		op: recordOperation, class: mcp.ClassAttestationFailed, verdict: unreachable,
		why: "ObserveToolCallConfig has no SPIRE client of any kind: a run directory, the ledger, " +
			"the idempotency store and a body volume. observe_tool_call attests nothing — it " +
			"records what a harness ALREADY observed, after the fact.",
	},
	{
		op: recordOperation, class: mcp.ClassIdentityUnavailable, verdict: unreachable,
		why: "same reason: no SPIRE dependency. The run's identity is read off the `run_registered` " +
			"the ledger already holds, so SPIRE being down cannot stop an observation being " +
			"stored and recorded.",
	},
	{
		op: recordOperation, class: mcp.ClassCredentialExpired, verdict: unreachable,
		why: "The gateway recorder starts with a resolved run ID and neither mints nor validates credentials.",
	},
	{
		op: recordOperation, class: mcp.ClassAudienceMismatch, verdict: unreachable,
		why: "The recorder only stores an observed tool call. It never presents a credential to a relying party.",
	},
	{
		op: recordOperation, class: mcp.ClassLedgerUnavailable, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			// The BODY VOLUME is the second store this tool writes to, and the
			// only one of the two that is not Postgres. IP §4's vocabulary is
			// closed (doc 08 §3), so there is no BODY_STORE_UNAVAILABLE to add
			// and this is the class that carries it: a mount that came back
			// clears it, which is exactly what retryable tells the caller.
			//
			// What the cell pins is the refusal, not the message: a volume
			// this tool cannot write to must stop the call, because a
			// `tool_call` naming a digest whose body never landed is a
			// permanent claim about evidence that never existed (I3).
			//
			// A dead Postgres reaches the same class here as it does for
			// record_event, one gate earlier — the idempotency claim is taken
			// before the run is resolved — and the dead-ledger group below
			// pins that shape. This drive is the half of the class only this
			// tool has.
			run := s.registerRun(t, "observe-volume-gone")
			observeOnBlockedVolume(t, s)
			got := s.recordError(t, mcp.GatewayToolCallInput{
				RunID: run.RunID, Tool: "Edit", Body: []byte(observedBody),
			})
			if count := s.countEvents(t, run.RunID, event.EventTypeToolCall); count != 0 {
				t.Errorf("blocked body store left %d tool_call events", count)
			}
			return got
		},
	},
	{
		op: recordOperation, class: mcp.ClassSigningUnavailable, verdict: unreachable,
		why: "observe_tool_call signs nothing: it writes a body to a local volume and appends a " +
			"`tool_call` by reference. There is no Fulcio dependency in its configuration to be " +
			"down; IP §6.3's case belongs to sign_commit.",
	},
	{
		op: recordOperation, class: mcp.ClassTransparencyUnavailable, verdict: unreachable,
		why: "observe_tool_call never reaches Rekor. It appends to the innsegl chain, and it is the " +
			"SEGMENT that is anchored, asynchronously and not on this path; the stored body is " +
			"evidence held locally and is deliberately published nowhere (doc 05).",
	},
	{
		op: recordOperation, class: mcp.ClassRunNotFound, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			// The same refusal a bad run_token produces, which is the point of
			// it: a run_id is public, so the two must be indistinguishable.
			return s.recordError(t, mcp.GatewayToolCallInput{
				RunID: unknownRunID, Tool: "Edit", Body: []byte(observedBody),
			})
		},
	},
	{
		op: recordOperation, class: mcp.ClassRunAlreadyRetired, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			run := s.registerRun(t, "observe-retired")
			s.retireRun(t, run.RunID)
			// I4: a retired run's history stays readable; it stops growing.
			// An observation arriving after the retirement is refused rather
			// than appended late.
			return s.recordError(t, mcp.GatewayToolCallInput{
				RunID: run.RunID, Tool: "Edit", Body: []byte(observedBody),
			})
		},
	},
	{
		op: recordOperation, class: mcp.ClassDuplicateRequest, verdict: reachable,
		runID: runIDAbsent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			// A REPLAY is not this class and must never be: doc 01 §4 makes the
			// tool idempotent on (run_id, digest), so the same body observed
			// twice returns the stored reply and appends nothing (IP §6.6).
			//
			// Here the key is DERIVED from (run_id, digest) rather than
			// supplied, so the caller cannot present it against anything by
			// choice. It still happens, and this is how: the same body under
			// the same run, reported as a different tool. The key is
			// necessarily the same and the fingerprint is not, and answering
			// with the first call's reply would attest a tool this caller never
			// named.
			run := s.registerRun(t, "observe-dupe-setup")
			out := s.record(t, mcp.GatewayToolCallInput{
				RunID: run.RunID, Tool: "Edit", Body: []byte(observedBody),
			})
			if !out.Stored {
				t.Fatalf("the setup call did not store the body: %+v", out)
			}
			return s.recordError(t, mcp.GatewayToolCallInput{
				RunID: run.RunID, Tool: "Bash", Body: []byte(observedBody),
			})
		},
	},
	{
		op: recordOperation, class: mcp.ClassInvariantViolation, verdict: reachable,
		runID: runIDPresent,
		drive: func(t *testing.T, s *stack) *mcp.Error {
			// IP E4 at this tool's own narrowest point. `tool` names the agent
			// tool that was observed and becomes doc 02 §3's `tool_name`, under
			// record_event's grammar; `body` is where a body goes, and it goes
			// to the volume and nowhere else. A body sent where the name
			// belongs is refused before the run is ever looked up — which is
			// why an unknown run id here is not the failure that comes back.
			return s.recordError(t, mcp.GatewayToolCallInput{
				RunID: unknownRunID, Tool: observedBody, Body: []byte(observedBody),
			})
		},
	},
}

const observedBody = `{"tool_name":"Edit","tool_input":` +
	`{"file_path":"/w/a.go","new_string":"apiKey := \"redacted\""}}`

// observeOnBlockedVolume configures observe_tool_call against a volume that
// genuinely cannot be written to: the run directory's parent is a regular
// file, so MkdirAll fails whatever uid the tests run as. Nothing here is
// stubbed — the same reason the dead-ledger cells kill a real Postgres.
func observeOnBlockedVolume(t *testing.T, s *stack) {
	t.Helper()
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, []byte("the volume is not mounted"), 0o600); err != nil {
		t.Fatalf("preparing the blocked volume: %v", err)
	}
	observeConfigured(t, s, filepath.Join(blocked, "bodies"))
}

// observeConfigured installs one body volume over the stack's own, for the
// life of the cell that asked for it.
func observeConfigured(t *testing.T, s *stack, bodyDir string) {
	t.Helper()
	restore, err := mcp.ConfigureObserveToolCall(mcp.ObserveToolCallConfig{
		Runs: ledgerRuns{store: s.store}, Ledger: s.store, Idempotency: s.idem,
		BodyDir: bodyDir,
	})
	if err != nil {
		t.Fatalf("ConfigureObserveToolCall: %v", err)
	}
	t.Cleanup(restore)
}

func TestENG002MatrixCoversAllOperationsAndClasses(t *testing.T) {
	tools, classes := engineOperations, mcp.Classes()
	if want := len(tools) * len(classes); len(matrix) != want {
		t.Fatalf("matrix has %d cells, IP §4 has %d operations × %d classes = %d",
			len(matrix), len(tools), len(classes), want)
	}
	seen := map[string]bool{}
	for _, c := range matrix {
		key := string(c.op) + "/" + string(c.class)
		if seen[key] {
			t.Errorf("%s appears twice in the matrix", key)
		}
		seen[key] = true
		if !slices.Contains(tools, c.op) {
			t.Errorf("%q is not one of the four engine operations", c.op)
		}
		if !c.class.Valid() {
			t.Errorf("%q is not one of the eleven IP §4 error classes", c.class)
		}
		switch c.verdict {
		case reachable:
			if c.drive == nil {
				t.Errorf("%s is marked reachable with no input that reaches it", key)
			}
			if c.why != "" {
				t.Errorf("%s is marked reachable and also carries a why", key)
			}
		case unreachable:
			if c.drive != nil {
				t.Errorf("%s is marked unreachable and carries an input", key)
			}
			if len(c.why) < 40 {
				t.Errorf("%s is marked unreachable with no explanation; the finding IS the value", key)
			}
		}
	}
	for _, tool := range tools {
		for _, class := range classes {
			if !seen[string(tool)+"/"+string(class)] {
				t.Errorf("the matrix has no cell for %s × %s", tool, class)
			}
		}
	}
	if len(ip4Retryable) != len(classes) {
		t.Fatalf("the retryability table has %d rows, IP §4 has %d classes", len(ip4Retryable), len(classes))
	}
	for _, class := range classes {
		if _, ok := ip4Retryable[class]; !ok {
			t.Errorf("the retryability table has no row for %s", class)
		}
	}
}

// TestENG002EngineClassifiesFailures is the matrix.
//
// Reachable cells call the shipped engine against PostgreSQL. The matrix
// checks the class, retryability and whether the engine scopes the error to
// a run.
func TestENG002EngineClassifiesFailures(t *testing.T) {
	requirePG(t)

	assert := func(t *testing.T, c cell, got *mcp.Error) {
		t.Helper()
		rule := ip4Retryable[c.class]
		if got.Class != c.class {
			t.Fatalf("error_class = %q, want %q — the matrix says this input reaches %s (%s)",
				got.Class, c.class, c.class, got.Message)
		}
		if got.Retryable != rule.retryable {
			t.Errorf("retryable = %v, want %v — %s", got.Retryable, rule.retryable, rule.source)
		}
		switch c.runID {
		case runIDAbsent:
			if got.RunID != "" {
				t.Errorf("run_id present as %q; doc 02 §1 distinguishes absent from empty and this "+
					"failure is not scoped to a run", got.RunID)
			}
		case runIDPresent:
			if got.RunID == "" {
				t.Errorf("run_id absent; this failure names a run and IP §4 carries it")
			}
		}
		if got.Message == "" {
			t.Errorf("message is empty; an operator receives a class and nothing else")
		}
	}

	for _, c := range matrix {
		if c.verdict != reachable || c.deadLedger {
			continue
		}
		t.Run(fmt.Sprintf("%s/%s", c.op, c.class), func(t *testing.T) {
			assert(t, c, c.drive(t, newStack(t)))
		})
	}

	// IP §6.4's Postgres outage: one container, brought up, proven working,
	// then SIGKILLed. Every dead-ledger cell runs against that one corpse,
	// because a stack cannot be built once the database it opens is gone.
	t.Run("LEDGER_UNAVAILABLE/real-postgres-outage", func(t *testing.T) {
		s, victim := newDeadLedgerStack(t)
		t.Logf("killed %s; every call below meets a Postgres that is no longer there", victim.id[:12])
		for _, c := range matrix {
			if c.verdict != reachable || !c.deadLedger {
				continue
			}
			t.Run(string(c.op), func(t *testing.T) {
				assert(t, c, c.drive(t, s))
			})
		}
	})
}

// newDeadLedgerStack builds a working stack on a dedicated Postgres, proves it
// works, and then kills the database out from under it.
//
// The tool calls that follow meet a process that went away, not a pool that
// was closed politely — IP §6.4's "Postgres down", not a tidy shutdown.
func newDeadLedgerStack(t *testing.T) (*stack, *pgContainer) {
	t.Helper()
	requirePG(t)

	ctx := testCtx(t, 3*time.Minute)
	victim, err := startPG(ctx)
	if err != nil {
		t.Fatalf("starting a Postgres to kill: %v", err)
	}
	t.Cleanup(func() {
		if rerr := victim.remove(); rerr != nil {
			t.Logf("warning: removing the killed container: %v", rerr)
		}
	})

	s := newStackOn(t, victim.dsn(postgresDB))

	// While it is up: a real registration, so the reads that fail afterwards
	// are reads for a run that genuinely exists and the outage is the only
	// thing that changed.
	run := s.registerRun(t, "before-the-outage")
	s.outageRunID = run.RunID

	if err := victim.kill(ctx); err != nil {
		t.Fatalf("killing Postgres: %v", err)
	}
	settleOutage(t, s)
	return s, victim
}

// settleOutage drains the connections the two pools were holding when the
// postmaster died, so that what the matrix asserts afterwards is a SETTLED
// outage and not a race with a stale socket.
//
// FORMER FINDING (RM-028, #36; fixed by RM-067, #87): the two states used to
// classify differently. Once no stale connection was left, every new dial was
// refused and both internal/ledger's classify and internal/mcp's
// classifyStorage reported LEDGER_UNAVAILABLE **retryable**, which is the
// value ADR-0016 requires of a dependency outage. On the FIRST call after the
// kill the server could still deliver `SQLSTATE 57P01: terminating connection
// due to unexpected postmaster exit`, and classifyStorage sent every SQLSTATE
// that was not a constraint violation to LEDGER_UNAVAILABLE with
// retryable=**false** — "the database answered, but not usefully" — while
// internal/ledger, over the same database, got the same condition right. One
// outage, two layers, opposite advice to the caller: precisely "a false on a
// dependency outage turns a thirty-second Postgres restart into a failed run"
// (ADR-0016). RM-067 made classifyStorage apply the same SQLSTATE-class rule
// internal/ledger.classify does, so this is no longer a *transitional*
// disagreement tolerated on the way to a settled state — every iteration
// below, settled or not, is now asserted to agree, and this function fails
// loudly the moment one does not.
//
// The drain loop itself stays: reaching the state where every new dial is
// refused is still useful groundwork for the matrix that runs after this, and
// costs nothing now that it is also a live regression check rather than a
// tolerated log line.
func settleOutage(t *testing.T, s *stack) {
	t.Helper()
	ctx := testCtx(t, time.Minute)

	// Bounded by the pools' size, not by a clock: a pool holds a finite number
	// of connections and each one surfaces its death exactly once.
	const drain = 64
	assertAgrees := func(layer string, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) {
			return
		}
		ce := mcp.Classify(err)
		t.Logf("%s answered the outage with SQLSTATE %s (%s) — %s retryable=%v",
			layer, pgErr.Code, pgErr.Message, ce.Class, ce.Retryable)
		if ce.Class != mcp.ClassLedgerUnavailable || !ce.Retryable {
			t.Fatalf("RM-067 (#87): %s reported SQLSTATE %s as %s retryable=%v; a Postgres "+
				"outage must classify LEDGER_UNAVAILABLE retryable=true on every call, settled "+
				"or not (ADR-0016)", layer, pgErr.Code, ce.Class, ce.Retryable)
		}
	}
	for i := 0; i < drain; i++ {
		_, err := s.store.Head(ctx)
		if err == nil {
			t.Fatalf("the ledger still answers after the container was killed")
		}
		assertAgrees("internal/ledger", err)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) {
			break
		}
	}
	for i := 0; i < drain; i++ {
		_, _, err := s.idem.Lookup(ctx, "settle-the-outage")
		if err == nil {
			t.Fatalf("the idempotency store still answers after the container was killed")
		}
		assertAgrees("internal/mcp idempotency store", err)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) {
			break
		}
	}
}

func reachableClasses(tool operation) []mcp.Class {
	var out []mcp.Class
	for _, c := range matrix {
		if c.op == tool && c.verdict == reachable {
			out = append(out, c.class)
		}
	}
	return out
}

// TestENG002SigningMinterGRPCFailures sweeps every gRPC status
// code through the SHIPPED minter — mcp.NewSPIREMinter over a faked connection
// — and asserts what get_credential does with each.
//
// This is the assertion behind the ATTESTATION_FAILED row of the matrix. The
// class exists for a workload that failed to attest (IP §6.1), and attestation
// happens at the Workload API, which no MCP tool calls. Nothing here is a
// mocked classifier: mcp's own credentialMintCodes decides every answer below.
func TestENG002SigningMinterGRPCFailures(t *testing.T) {
	requirePG(t)
	s := newStack(t)
	run := s.registerRun(t, "mint-sweep")

	allowed := reachableClasses(issueOperation)
	// codes.OK is not a failure; the sweep starts at Canceled and runs past
	// the last code the gRPC package defines, so an unrecognised code is
	// covered too.
	for code := codes.Code(1); code <= codes.Code(20); code++ {
		t.Run(code.String(), func(t *testing.T) {
			s.conn.failWith(code, "sweep")
			got := s.issueError(t, run.RunID)
			if got.Class == mcp.ClassAttestationFailed {
				t.Fatalf("MintJWTSVID answering %s reached the caller as ATTESTATION_FAILED. "+
					"The matrix says no MCP tool can produce that class; either the mapping changed "+
					"or the matrix is now wrong.", code)
			}
			if !slices.Contains(allowed, got.Class) {
				t.Fatalf("MintJWTSVID answering %s produced %s, which the matrix calls unreachable "+
					"for get_credential: %s", code, got.Class, got.Message)
			}
		})
	}
}

// TestENG005RetirementRetainsItsOriginalTimestamp is the
// negative assertion behind the one cell IP §4 explicitly carves out.
//
// IP §4: "Idempotent: retiring a retired run returns success with the original
// timestamp." doc 07 MCP-009 restates it. So retire_agent is the one tool for
// which RUN_ALREADY_RETIRED is a BUG, and the second call must succeed with
// the instant the first one recorded — not merely with some instant.
func TestENG005RetirementRetainsItsOriginalTimestamp(t *testing.T) {
	requirePG(t)
	s := newStack(t)
	run := s.registerRun(t, "retire-twice")

	first := s.retireRun(t, run.RunID)
	if first == "" {
		t.Fatalf("retire_agent returned no retired_at")
	}
	if s.spire.hasEntry(run.RunID) {
		t.Errorf("the SPIRE entry survived retirement")
	}

	for i := 2; i <= 4; i++ {
		again := s.retireRun(t, run.RunID)
		if again != first {
			t.Fatalf("retirement %d returned retired_at %q, want the original %q",
				i, again, first)
		}
	}

	// And exactly one `run_retired` is on the chain: idempotent means one
	// record, not one reply over many records.
	if got := s.countEvents(t, run.RunID, event.EventTypeRunRetired); got != 1 {
		t.Errorf("the chain holds %d run_retired events for %s, want exactly 1", got, run.RunID)
	}
}

func TestENG001EngineLifecycle(t *testing.T) {
	s := newStack(t)
	run := s.registerRun(t, "engine-lifecycle")
	if !s.spire.hasEntry(run.RunID) || s.countEvents(t, run.RunID, event.EventTypeRunRegistered) != 1 {
		t.Fatal("registration did not create one ledger event and a SPIRE entry")
	}
	issued, err := s.issue(t, run.RunID, run.SPIFFEID)
	if err != nil {
		t.Fatalf("issuing the run's signing credential: %v", err)
	}
	if issued.Token == "" || issued.SPIFFEID != run.SPIFFEID || issued.ExpiresAt.IsZero() || issued.Audience != mcp.AudienceSigstore {
		t.Error("issuance did not return the expected credential metadata")
	}
	input := mcp.GatewayToolCallInput{RunID: run.RunID, Tool: "Edit", Body: []byte(observedBody)}
	stored := s.record(t, input)
	if !stored.Stored || stored.Digest != event.Digest(input.Body) {
		t.Errorf("recording returned %+v", stored)
	}
	path := filepath.Join(s.bodyDir, run.RunID, strings.TrimPrefix(stored.Digest, event.HashPrefix)+".json")
	body, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(body, input.Body) {
		t.Errorf("body store returned %q for digest %s: %v", body, stored.Digest, err)
	}
	if count := s.countEvents(t, run.RunID, event.EventTypeToolCall); count != 1 {
		t.Errorf("recording produced %d tool_call events, want 1", count)
	}
	if retiredAt := s.retireRun(t, run.RunID); retiredAt == "" || s.spire.hasEntry(run.RunID) {
		t.Error("retirement did not return a timestamp and remove the SPIRE entry")
	}
}

func TestENG005RetirementAndAMissingSPIREEntryAreDistinct(t *testing.T) {
	s := newStack(t)
	retired := s.registerRun(t, "distinction-retired")
	s.retireRun(t, retired.RunID)
	live := s.registerRun(t, "distinction-missing-entry")
	s.spire.deleteEntry(live.RunID)

	for _, tc := range []struct {
		runID string
		class mcp.Class
	}{
		{retired.RunID, mcp.ClassRunAlreadyRetired},
		{live.RunID, mcp.ClassRunNotFound},
	} {
		got := s.issueError(t, tc.runID)
		if got.Class != tc.class || got.RunID != tc.runID {
			t.Errorf("issuance for %s: got %v, want %s scoped to that run", tc.runID, got, tc.class)
		}
	}
	stored := s.record(t, mcp.GatewayToolCallInput{RunID: live.RunID, Tool: "Edit", Body: []byte(observedBody)})
	if !stored.Stored || s.countEvents(t, live.RunID, event.EventTypeToolCall) != 1 {
		t.Error("the recorder did not preserve the observation for the live ledger run")
	}
}
