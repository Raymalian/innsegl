// SPDX-License-Identifier: Apache-2.0

// Package mcp implements the in-process identity and signing engine.
package mcp

import (
	"slices"
)

// ToolName identifies an engine operation in historical records. ADR-0084
// retires the public names and reserves their values for historical replay.
type ToolName string

// The eight tool names of IP §4.
const (
	// ToolRegisterAgent: register_agent(agent_type, task_id, idempotency_key)
	// → {spiffe_id, run_id, expires_at}. RM-022.
	ToolRegisterAgent ToolName = "register_agent"
	// ToolGetCredential: get_credential(run_id, audience) → {jwt_svid,
	// expires_at}. RM-023.
	//nolint:gosec // G101: this is a protected IP §4 tool name, not a credential.
	ToolGetCredential ToolName = "get_credential"
	// ToolRecordEvent: record_event(run_id, event_type, payload_digest,
	// idempotency_key) → {event_id, chain_position}. RM-024.
	ToolRecordEvent ToolName = "record_event"
	// ToolSignCommit: sign_commit(run_id, repo, staged_ref, message, task_ref,
	// idempotency_key) → {commit_sha, rekor_entry, trailers}. RM-033, E5.
	ToolSignCommit ToolName = "sign_commit"
	// ToolRetireAgent: retire_agent(run_id) → {retired_at}. RM-025.
	ToolRetireAgent ToolName = "retire_agent"
	// ToolDescribeWorkspace: describe_workspace(cwd). RM-126, E11.
	// Deprecated by ADR-0071: bound, refuses every call, removed at the next
	// major release.
	ToolDescribeWorkspace ToolName = "describe_workspace"
	// ToolObserveToolCall: observe_tool_call(run_id, tool, body) → {digest}.
	// Digests and stores the body locally, appends the tool_call. RM-127, E11.
	ToolObserveToolCall ToolName = "observe_tool_call"
	// ToolObserveSession: observe_session(session_id, phase, cwd). RM-128,
	// E11. Deprecated by ADR-0071: bound, refuses every call, removed at the
	// next major release.
	ToolObserveSession ToolName = "observe_session"
)

// toolOrder is the surface in IP §4 order. Binders run in this order, so the
// advertised surface does not depend on which file Go initialises first.
var toolOrder = []ToolName{
	ToolRegisterAgent,
	ToolGetCredential,
	ToolRecordEvent,
	ToolSignCommit,
	ToolRetireAgent,
	ToolDescribeWorkspace,
	ToolObserveToolCall,
	ToolObserveSession,
}

// ToolNames returns the eight tool names of IP §4, in IP §4 order.
func ToolNames() []ToolName { return slices.Clone(toolOrder) }

// adminOrder and agentOrder are #170's caller split, in IP §4 order.
//
// The line falls between tools that CREATE or DESTROY an identity and tools
// that can only act on one that already exists. register_agent mints a run;
// retire_agent ends one. The other three take a run_id as an argument and can
// do nothing without a run some other caller made — so a caller holding a
// run_id it was given may use them, and cannot conjure a run to use them
// against.
//
// That is why the split is drawn here and not around sign_commit alone: the
// leak doc 04's AB-13 and AB-15 describe is a model minting identities for
// itself, and it is closed by taking away the minting rather than the signing.
// sign_commit is additionally the hardest of the five to misuse, because
// staged_ref must equal the repository's own index — git, not the caller,
// decides what it signs.
var (
	adminOrder = []ToolName{
		ToolRegisterAgent, ToolRecordEvent, ToolRetireAgent,
		ToolDescribeWorkspace, ToolObserveToolCall, ToolObserveSession,
	}
	agentOrder = []ToolName{ToolGetCredential, ToolSignCommit}
)

// The three ingestion tools (E11) are admin for the same reason record_event
// is. They are driven by the harness OBSERVING the agent, never by the model
// reporting on itself; a model that could call observe_tool_call could write
// its own activity log, and a reader could not tell an observed call from a
// claimed one. That gap is doc 04 AB-14. describe_workspace and observe_session
// are deprecated (ADR-0071) and refuse every call; they stay on the admin side
// until their names are removed.
//
// record_event moved to the admin side when #171 made the harness record tool
// calls rather than the model reporting them. It is the one tool whose place
// follows from WHO CALLS IT rather than from what it can do: it cannot create
// or destroy an identity, so by the rule above it belongs with the agent — but
// a record the model writes about itself is the thing #171 exists to replace.
//
// Left on the agent side it would be a second, unobserved channel into the
// same event stream, and a reader could not tell an observed call from a
// reported one. doc 04 AB-14 is that gap.

// AdminTools returns the identity lifecycle: the tools that create and destroy
// runs, and therefore the ones a model must not reach (#170).
func AdminTools() []ToolName { return slices.Clone(adminOrder) }

// AgentTools returns the tools that operate on an existing run and are safe to
// expose to the caller doing the work (#170).
func AgentTools() []ToolName { return slices.Clone(agentOrder) }

// Valid reports whether n is one of the eight.
func (n ToolName) Valid() bool { return slices.Contains(toolOrder, n) }

// ServerName identifies Innsegl in liveness and startup output.
const ServerName = "innsegl"
