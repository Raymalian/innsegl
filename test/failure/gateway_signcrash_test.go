// SPDX-License-Identifier: Apache-2.0

//go:build destructive

package failure

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"innsegl.dev/innsegl/internal/commitpath"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/signing"
)

func TestCMT011GatewayRefusesHistoricalSigningAfterSeededCoreKills(t *testing.T) {
	c := requireCrashCampaign(t)
	sig := requireSigStack(t)
	workspace := t.TempDir()
	t.Setenv("INNSEGL_CORE_LOG_DIR", t.TempDir())
	spireAddr, pemDir, parentID := signAdminProxy(t, sig), signAdminPEMs(t, sig), signParentID(t, sig)

	// The model supplies a real tool-use frame. Every shot has its own
	// session, repository and payload, including the uninterrupted control.
	model := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct{ Content string }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Messages) != 1 || !commitpath.IsToolUseID(body.Messages[0].Content) {
			http.Error(w, "invalid signing fixture request", http.StatusBadRequest)
			return
		}
		toolID := body.Messages[0].Content
		w.Header().Set("Content-Type", "text/event-stream")
		const frames = `event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":%q,"name":"Bash","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%q}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_stop
data: {"type":"message_stop"}

`
		if _, err := fmt.Fprintf(w, frames, toolID, `{"command":"git commit -m 'Sign the staged file'"}`); err != nil {
			t.Logf("relaying the fixture commit call: %v", err)
		}
	}))
	t.Cleanup(model.Close)
	modelCA := filepath.Join(t.TempDir(), "model-ca.pem")
	if err := os.WriteFile(modelCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: model.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	start := func(session string) (*daemon, gatewayCrashHTTP) {
		return c.startCrashGateway(t, spireAddr, model.URL, modelCA, session,
			"-parent-id", parentID, "-svid", filepath.Join(pemDir, "svid.pem"),
			"-key", filepath.Join(pemDir, "key.pem"), "-bundle", filepath.Join(pemDir, "bundle.pem"),
			"-oidc-issuer", sigIssuer, "-sign-author-allow-unlinked", "-gitsign", sig.gitsignPath,
			"-fulcio-url", sig.fulcioURL, "-rekor-url", sig.rekorURL)
	}
	shot := func(delay time.Duration, kill bool) time.Duration {
		session := uuid.NewString()
		toolID := "toolu_" + strings.ReplaceAll(session, "-", "")
		repoName, repo := signNewRepo(t, c, workspace)
		sigGitOut(t, repo, "remote", "add", "origin", "https://"+repoName+".git")
		tree := signStage(t, repo, c.name("gateway-sign"))
		core, gatewayHTTP := start(session)
		relay := func(h gatewayCrashHTTP) {
			h.requirePost(t, "/_gateway/session-workspace", http.StatusNoContent, map[string]string{
				"session_id": session, "cwd": repo, "repo": repoName, "branch": "main", "task": crashGatewayTask,
			})
			h.requirePost(t, "/v1/messages", http.StatusOK, map[string]any{
				"stream": true, "messages": []map[string]string{{"role": "user", "content": toolID}},
			})
		}
		relay(gatewayHTTP)
		client := commitpath.Client{BaseURL: gatewayHTTP.url, HTTP: gatewayHTTP.client}
		trailers, err := client.Trailers(t.Context(), commitpath.TrailersRequest{ToolUseID: toolID, Message: "Sign the staged file", Tree: tree})
		if err != nil {
			t.Fatalf("fetch the relayed call's trailers: %v", err)
		}
		var runID string
		for line := range strings.SplitSeq(trailers.Message, "\n") {
			if value, ok := strings.CutPrefix(line, signing.TrailerAgentRun+": "); ok {
				runID = value
			}
		}
		if runID == "" {
			t.Fatal("the relayed call's trailers did not identify a run")
		}
		identity := fmt.Sprintf("%s <%s> %d +0000", sigAuthorFullName, sigAuthorEmailAddr, time.Now().Unix())
		payload := []byte(fmt.Sprintf("tree %s\nauthor %s\ncommitter %s\n\n%s\n", tree, identity, identity, strings.TrimSpace(trailers.Message)))
		req := commitpath.SignRequest{ToolUseID: toolID, Args: []string{"--status-fd=2", "-bsau", sigAuthorFullName}, Payload: payload}
		started := time.Now()
		if kill {
			type attempt struct {
				response commitpath.SignResponse
				err      error
			}
			finished := make(chan attempt, 1)
			go func() {
				response, signErr := client.Sign(t.Context(), req)
				finished <- attempt{response, signErr}
			}()
			time.Sleep(delay)
			core.kill(t)
			c.countKill()
			first := <-finished
			if first.err == nil && len(first.response.Signature) == 0 {
				t.Fatal("successful signing request returned no signature")
			}
			// The killed request may have a COMMIT still being carried out.
			// The baseline is what the chain holds once it has landed.
			c.settled(t)
			beforeRestart := c.chain(t)
			beforeCount := countEventsWithTree(beforeRestart, event.EventTypeCommitRecorded, tree)
			beforeCredentials := countEvents(beforeRestart, event.EventTypeCredentialIssued, runID)
			if beforeCredentials > 1 {
				t.Fatal("the interrupted signing request recorded duplicate credentials")
			}
			if beforeCount > 1 {
				t.Fatal("the first request recorded more than one signature")
			}
			if count := len(sigCommitObjects(t, repo)); count != 0 {
				t.Fatalf("interrupted signer wrote %d client commit objects", count)
			}
			core, gatewayHTTP = start(session)
			// Signing authorizes live relayed calls. The gateway checks this
			// observation against the original session and command on disk.
			relay(gatewayHTTP)
			client = commitpath.Client{BaseURL: gatewayHTTP.url, HTTP: gatewayHTTP.client}
			denied, deniedErr := client.Sign(t.Context(), req)
			if deniedErr == nil || !strings.Contains(deniedErr.Error(), "the core refused (403): no relayed tool call") || len(denied.Signature) != 0 {
				t.Fatalf("restarted gateway authorized a historical signing request: %v", deniedErr)
			}
			afterRestart := c.chain(t)
			if countEvents(afterRestart, event.EventTypeCredentialIssued, runID) != beforeCredentials {
				t.Fatal("the refused historical signing request issued a credential")
			}
			if afterCount := countEventsWithTree(afterRestart, event.EventTypeCommitRecorded, tree); afterCount != beforeCount {
				t.Fatalf("refused retry changed the count of recorded signatures from %d to %d", beforeCount, afterCount)
			}
			core.reap()
			return time.Since(started)
		}
		signed, err := client.Sign(t.Context(), req)
		if err != nil || len(signed.Signature) == 0 {
			t.Fatalf("signing the payload after kill=%t and delay=%s: %v", kill, delay, err)
		}
		took := time.Since(started)
		replayed, err := client.Sign(t.Context(), req)
		if err != nil || !bytes.Equal(signed.Signature, replayed.Signature) || !bytes.Equal(signed.Status, replayed.Status) {
			t.Fatalf("replaying the signed payload: %v", err)
		}
		core.reap()

		records := c.chain(t)
		if got := countEvents(records, event.EventTypeCredentialIssued, runID); got != 2 {
			t.Fatalf("two live signing requests recorded %d credential issuances for %s, want two", got, runID)
		}
		intent, intentFound := signEventByTree(records, event.EventTypeCommitIntent, tree)
		record, recordFound := signEventByTree(records, event.EventTypeCommitRecorded, tree)
		if !intentFound || !recordFound || countEventsWithTree(records, event.EventTypeCommitIntent, tree) != 1 ||
			countEventsWithTree(records, event.EventTypeCommitRecorded, tree) != 1 || record[event.FieldIntentEventID] != intent[event.FieldEventID] {
			t.Fatalf("expected one linked intent and signature for tree %s, got %v and %v", tree, intent, record)
		}
		if sha := gatewaySignedCommit(t, repo, payload, signed.Signature); sha != record[event.FieldCommitSHA] {
			t.Fatalf("Git wrote %s but the ledger recorded %v", sha, record[event.FieldCommitSHA])
		}
		if count := len(sigCommitObjects(t, repo)); count != 1 {
			t.Fatalf("expected one signed Git object, got %d", count)
		}
		return took
	}

	baseline := shot(0, false)
	for _, delay := range c.strata(baseline*5/4, envInt("INNSEGL_CRASH_SIGN_BLIND", crashSignBlindDefault)) {
		shot(delay, true)
		t.Logf("seed %d: historical signing refused after SIGKILL at %s", c.seed, delay)
	}
	c.verifyChain(t)
}

func gatewaySignedCommit(t *testing.T, repo string, payload, signature []byte) string {
	t.Helper()
	header, message, ok := strings.Cut(string(payload), "\n\n")
	if !ok {
		t.Fatal("unsigned Git payload has no message boundary")
	}
	folded := strings.ReplaceAll(strings.TrimRight(string(signature), "\n"), "\n", "\n ")
	cmd := exec.CommandContext(t.Context(), "git", "-C", repo, "hash-object", "-w", "-t", "commit", "--stdin")
	cmd.Env = sigGitEnv(repo)
	cmd.Stdin = strings.NewReader(header + "\ngpgsig " + folded + "\n\n" + message)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("write the signed Git object: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}
