// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/identity"
)

// Seed replies with the historical wire names and payloads so renaming an
// engine operation cannot silently change the request fingerprint on upgrade.
func TestENG003RegistrationReplaysLegacyWireReply(t *testing.T) {
	idem, _ := newStore(t, WithIdempotencyLease(DefaultIdempotencyLease))
	lg := newRetireLedger()
	ids := newRASPIRE(raTrustDomain)
	literal, err := identity.New(identity.ModeLiteral, "")
	if err != nil {
		t.Fatal(err)
	}
	restore, err := ConfigureRegisterAgent(RegisterAgentConfig{
		Identities: ids, Ledger: lg, Idempotency: idem, ParentID: raParentID, Pseudonyms: literal,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)
	const reply = `{"spiffe_id":"spiffe://innsegl.dev/agent/test/upgrade/run-legacy","run_id":"run-legacy","expires_at":"2026-10-12T12:00:00Z"}`
	in := GatewayRegistration{AgentType: "test", TaskID: "upgrade", IdempotencyKey: "upgrade-registration", Repo: raRepo, Branch: raBranch}
	_, err = idem.Do(t.Context(), Call{
		Tool: "register_agent", Key: in.IdempotencyKey,
		Params: map[string]any{"agent_type": "test", "task_id": "upgrade"},
	}, func(context.Context) (any, error) { return json.RawMessage(reply), nil })
	if err != nil {
		t.Fatal(err)
	}
	got, err := RegisterRunForGateway(t.Context(), in)
	if err != nil {
		t.Fatalf("replay sealed registration reply: %v", err)
	}
	if got.RunID != "run-legacy" || got.SPIFFEID != "spiffe://innsegl.dev/agent/test/upgrade/run-legacy" || got.ExpiresAt != "2026-10-12T12:00:00Z" {
		t.Fatalf("registration replay = %+v, want the historical reply", got)
	}
	if lg.calls() != 0 || ids.entryCount() != 0 {
		t.Fatal("registration retry minted another identity or appended a second event")
	}
}

func TestENG009RecordingReplaysLegacyWireReply(t *testing.T) {
	env := otcSetup(t, nil)
	body := grecBody(`{"command":"true"}`, `"ok"`, false)
	digest := event.Digest(body)
	key := "otc-" + otcRunID + "-" + digest[len("sha256:"):len("sha256:")+32]
	_, err := env.idem.Do(t.Context(), Call{
		Tool: "observe_tool_call", Key: key,
		Params: map[string]any{"run_id": otcRunID, "tool_name": grecTool, "payload_digest": digest},
	}, func(context.Context) (any, error) {
		return json.RawMessage(`{"digest":"` + digest + `","stored":true}`), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := RecordGatewayToolCall(t.Context(), GatewayToolCallInput{RunID: otcRunID, Tool: grecTool, Body: body})
	if err != nil || got.Digest != digest || !got.Stored {
		t.Fatalf("recording replay = %+v, %v, want the historical reply", got, err)
	}
	if calls := env.toolCalls(t); len(calls) != 0 {
		t.Fatalf("recording retry appended %d events", len(calls))
	}
}
