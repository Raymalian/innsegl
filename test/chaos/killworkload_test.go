// SPDX-License-Identifier: Apache-2.0

package chaos

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/mcp"
)

type k9Session struct {
	id     string
	stage  int
	retire bool
}

func (c *k9Campaign) work(ctx context.Context, index int) {
	for step := 1; ctx.Err() == nil; step++ {
		name := fmt.Sprintf("ops003-%d-%d-%d", c.seed, index, step)
		session := k9Session{id: uuid.NewSHA1(uuid.NameSpaceOID, []byte(name)).String(), retire: (step+index)%3 != 0}
		c.saveSession(session)
		if err := c.driveSession(ctx, session); err != nil {
			return
		}
	}
}

func (c *k9Campaign) saveSession(session k9Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions[session.id] = session
}

func (c *k9Campaign) driveSession(ctx context.Context, session k9Session) error {
	callID := "toolu_ops003_" + strings.ReplaceAll(session.id, "-", "")
	workspace, err := json.Marshal(map[string]string{
		"session_id": session.id, "cwd": filepath.Join(c.repos, filepath.FromSlash(k9Repo)),
		"repo": k9Repo, "branch": v2Branch, "task": k9TaskID,
	})
	if err != nil {
		return err
	}
	// The enrolled client attaches the workspace to each model request.
	// Carry it here too so a restart can rebuild the in-memory workspace.
	statement := base64.RawURLEncoding.EncodeToString(workspace)
	result := json.RawMessage(fmt.Sprintf(`{"stream":true,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":%q,"content":"ok"},{"type":"tool_result","tool_use_id":%q,"content":"ok"}]}]}`, callID+"_a", callID+"_b"))
	type request struct {
		route          string
		status         int
		payload        any
		waitForRecords bool
	}
	stages := []request{
		{route: "/v1/messages", status: http.StatusOK, payload: k9GatewayInvocation(callID + "_a " + callID + "_b")},
		{route: "/v1/messages", status: http.StatusOK, payload: result, waitForRecords: true},
	}
	if session.retire {
		stages = append(stages, request{route: "/_gateway/session-end", status: http.StatusNoContent, payload: map[string]string{"session_id": session.id}})
	}
	for _, stage := range stages[session.stage:] {
		if stage.waitForRecords {
			if err := c.deliverToolResults(ctx, session.id, statement, result); err != nil {
				return err
			}
		} else if err := c.callGateway(ctx, session.id, stage.route, statement, stage.status, stage.payload); err != nil {
			return err
		}
		session.stage++
		c.saveSession(session)
	}
	return nil
}

// The live gateway records results asynchronously. Retain this conversation
// history through a crash until both results are durable, before ending the
// session. Each replay carries exactly the same tool IDs and result bytes.
func (c *k9Campaign) deliverToolResults(ctx context.Context, session, statement string, result json.RawMessage) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	backoff := 20 * time.Millisecond
	for ctx.Err() == nil {
		if err := c.callGateway(ctx, session, "/v1/messages", statement, http.StatusOK, result); err != nil {
			return err
		}
		k9Backoff(ctx, &backoff)
		var count int
		err := c.pool.QueryRow(ctx, `
			SELECT count(*) FROM innsegl.events
			 WHERE event_type = 'tool_call' AND run_id = (
				SELECT run_id FROM innsegl.gateway_run_mapping
				 WHERE session_id = $1 AND agent_id = 'main'
				 ORDER BY recorded_at DESC, id DESC LIMIT 1
			 )`, session).Scan(&count)
		if err == nil && count >= 2 {
			return nil
		}
	}
	return ctx.Err()
}

func (c *k9Campaign) callGateway(ctx context.Context, session, route, statement string, want int, payload any) error {
	backoff := 20 * time.Millisecond
	for ctx.Err() == nil {
		c.dispatched.Add(1)
		c.inFlight.Add(1)
		callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		code, body, err := c.gateway.request(callCtx, session, route, statement, payload)
		cancel()
		c.inFlight.Add(-1)
		if err == nil && code == want {
			return nil
		}
		if ctx.Err() != nil {
			break
		}
		if err == nil && ((code >= 400 && code < 500 && code != http.StatusTooManyRequests) || strings.Contains(body, string(mcp.ClassInvariantViolation))) {
			refusal := fmt.Errorf("gateway %s for session %s returned %d: %s", route, session, code, body)
			c.mu.Lock()
			c.invariants++
			if c.firstInvariant == "" {
				c.firstInvariant = refusal.Error()
			}
			c.mu.Unlock()
			return refusal
		}
		c.interrupted.Add(1)
		k9Backoff(ctx, &backoff)
	}
	return ctx.Err()
}

// Replay unfinished requests and wait for the asynchronous recorder and
// session-end sweep before inspecting the resulting ledger and SPIRE entries.
func (c *k9Campaign) settle(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	ids := make([]string, 0, len(c.sessions))
	for id := range c.sessions {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	expected := make(map[string]bool, len(ids))
	retired := make(map[string]bool)
	for _, row := range c.chainState(t).records {
		if row[event.FieldEventType] == event.EventTypeRunRetired {
			retired[k9Str(row, event.FieldRunID)] = true
		}
	}
	for _, id := range ids {
		session := c.sessions[id]
		if err := c.driveSession(ctx, session); err != nil {
			t.Fatalf("settling gateway session %s at stage %d: %v", id, session.stage, err)
		}
		mapping, found, err := c.mappings.BySessionAgent(ctx, id, "main")
		if err != nil || !found {
			t.Fatalf("looking up settled session %s: found=%t, error=%v", id, found, err)
		}
		if _, exists := expected[mapping.RunID]; exists {
			t.Fatalf("more than one gateway session maps to run %s", mapping.RunID)
		}
		expected[mapping.RunID] = session.retire
		if session.retire && !retired[mapping.RunID] {
			// A signal can be in flight when the gateway dies. Replay it
			// without relaying another model request for the ended session.
			payload := map[string]string{"session_id": id}
			if endErr := c.callGateway(ctx, id, "/_gateway/session-end", "", http.StatusNoContent, payload); endErr != nil {
				t.Fatalf("settling the end signal for session %s: %v", id, endErr)
			}
		}
	}

	var pending string
	if !k9WaitFor(65*time.Second, func() bool {
		registrations, records, retirements := map[string]int{}, map[string]int{}, map[string]int{}
		for _, row := range c.chainState(t).records {
			run := k9Str(row, event.FieldRunID)
			switch row[event.FieldEventType] {
			case event.EventTypeRunRegistered:
				registrations[run]++
			case event.EventTypeToolCall:
				records[run]++
			case event.EventTypeRunRetired:
				retirements[run]++
			}
		}
		for run, retire := range expected {
			wantRetired := 0
			if retire {
				wantRetired = 1
			}
			if registrations[run] != 1 || records[run] != 2 || retirements[run] != wantRetired {
				pending = fmt.Sprintf("run %s has %d registrations, %d tool calls, %d retirements (want 1/2/%d)", run, registrations[run], records[run], retirements[run], wantRetired)
				return false
			}
		}
		return true
	}) {
		t.Fatalf("gateway sessions did not converge after replay (%s):\n%s", pending, c.daemon.stderr.String())
	}
	t.Logf("seed %d: settled %d gateway sessions and verified each registration, tool result and intended retirement", c.seed, len(expected))
}
