// SPDX-License-Identifier: Apache-2.0

//go:build destructive

package smoke

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/commitpath"
	"innsegl.dev/innsegl/internal/dockertest"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/gateway"
	"innsegl.dev/innsegl/internal/signing"
	"innsegl.dev/innsegl/internal/workspace"
)

const (
	smokeSessionID     = "efd435e8-8be0-424a-a4fb-37f55ee1ad67"
	smokeToolUseID     = "toolu_ops004_commit"
	smokeCommitMessage = "feat(smoke): sign the first gateway commit"
	smokeUpstreamHost  = "host.docker.internal"
	smokeWorkMount     = "/work"
)

type gatewayRun struct {
	runID     string
	spiffeID  string
	commitSHA string
	worktree  string
	trailers  map[string]string
}

// Only model inference is scripted. The tool still runs Git and uses the
// production hook and signer while its tool call is pending at the gateway.
func (s *stack) gatewaySession(t *testing.T) gatewayRun {
	t.Helper()
	repo := filepath.Join(s.workspace, filepath.FromSlash(smokeRepo))
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	s.git(t, repo, "init", "-q", "-b", smokeTaskRef)
	s.git(t, repo, "remote", "add", "origin", "https://"+smokeRepo+".git")
	s.git(t, repo, "config", "user.name", smokeAuthorName)
	s.git(t, repo, "config", "user.email", smokeAuthorEmail)
	s.git(t, repo, "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", "Initial commit")
	if err := os.WriteFile(filepath.Join(repo, "work.txt"), []byte("The first gateway change.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.git(t, repo, "add", "work.txt")
	for name, command := range map[string]string{
		"prepare-commit-msg": "git-hook prepare-commit-msg",
		"innsegl-sign":       "sign",
	} {
		script := "#!/bin/sh\nexec /innsegl/innsegl " + command + ` "$@"` + "\n"
		if err := os.WriteFile(filepath.Join(repo, ".git", "hooks", name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	derived, err := workspace.Derive(t.Context(), repo)
	if err != nil {
		t.Fatalf("deriving the gateway session's workspace: %v", err)
	}
	coreRepo := path.Join(smokeWorkMount, smokeRepo)
	caFile := filepath.Join(s.workspace, "gateway-ca", gateway.CACertFileName)
	client := commitpath.TrustedHTTPClient(func(key string) string {
		if key == commitpath.EnvExtraCACerts {
			return caFile
		}
		return ""
	})
	t.Cleanup(client.CloseIdleConnections)
	s.gatewayPost(t, client, "/_gateway/session-workspace", http.StatusNoContent, map[string]string{
		"session_id": smokeSessionID, "cwd": coreRepo,
		"worktree": derived.Worktree, "repo": derived.Repo, "branch": derived.Branch, "task": derived.Task,
		"head": derived.Head,
	})

	messages := []smokeMessage{{Role: "user", Content: []smokeBlock{{Type: "text", Text: "Commit the staged change."}}}}
	reply := s.gatewayPost(t, client, "/v1/messages", http.StatusOK, map[string]any{"stream": true, "messages": messages})
	if !strings.Contains(reply, smokeToolUseID) || !strings.Contains(reply, "event: content_block_stop") {
		t.Fatalf("the gateway did not relay a complete commit tool call: %s", reply)
	}

	_, err = dockertest.Docker(t.Context(), "exec", "--workdir", coreRepo,
		"--env", commitpath.EnvToolUseID+"="+smokeToolUseID,
		"--env", commitpath.EnvCoreURL+"=https://127.0.0.1:28095",
		"--env", commitpath.EnvExtraCACerts+"=/work/gateway-ca/"+gateway.CACertFileName,
		coreContainer, "git", "-c", "gpg.format=x509", "-c", "gpg.x509.program=.git/hooks/innsegl-sign",
		"commit", "-S", "-m", smokeCommitMessage)
	if err != nil {
		t.Fatalf("signing the relayed Git command: %v", err)
	}
	run := gatewayRun{worktree: repo, commitSHA: s.git(t, repo, "rev-parse", "HEAD"), trailers: map[string]string{}}
	for line := range strings.SplitSeq(s.git(t, repo, "log", "-1", "--format=%(trailers:only,unfold)"), "\n") {
		if key, value, ok := strings.Cut(line, ": "); ok {
			run.trailers[key] = value
		}
	}
	run.runID = run.trailers[signing.TrailerAgentRun]
	run.spiffeID = run.trailers[signing.TrailerAgentIdentity]
	if run.runID == "" || run.spiffeID == "" {
		t.Fatalf("the signed commit carries no run identity: %v", run.trailers)
	}
	t.Logf("OPS-004 gateway signed %s as %s", run.commitSHA, run.spiffeID)

	messages = append(messages, smokeMessage{Role: "assistant", Content: []smokeBlock{smokeCommitTool()}},
		smokeMessage{Role: "user", Content: []smokeBlock{{Type: "tool_result", ToolUseID: smokeToolUseID, Content: run.commitSHA}}})
	s.gatewayPost(t, client, "/v1/messages", http.StatusOK, map[string]any{"stream": true, "messages": messages})
	s.gatewayPost(t, client, "/_gateway/session-end", http.StatusNoContent, map[string]string{"session_id": smokeSessionID})
	return run
}

type smokeMessage struct {
	Role    string       `json:"role"`
	Content []smokeBlock `json:"content"`
}

type smokeBlock struct {
	Type      string            `json:"type"`
	Text      string            `json:"text,omitempty"`
	ID        string            `json:"id,omitempty"`
	Name      string            `json:"name,omitempty"`
	Input     map[string]string `json:"input,omitempty"`
	ToolUseID string            `json:"tool_use_id,omitempty"`
	Content   string            `json:"content,omitempty"`
}

func smokeCommitTool() smokeBlock {
	return smokeBlock{Type: "tool_use", ID: smokeToolUseID, Name: "Bash", Input: map[string]string{
		"command": "git commit -m '" + smokeCommitMessage + "'",
	}}
}

func (s *stack) gatewayPost(t *testing.T, client *http.Client, route string, status int, payload any) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.gatewayURL+route, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Claude-Code-Session-Id", smokeSessionID)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("gateway %s: %v", route, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != status {
		t.Fatalf("gateway %s: got HTTP %d, want %d: %s (%v)", route, resp.StatusCode, status, body, err)
	}
	return string(body)
}

// The core's normal HTTPS client verifies the fixture certificate. Only its
// public root is mounted in the core container.
func startSmokeModel(t *testing.T, dir string) (url, root string, err error) {
	ca, err := gateway.LoadOrCreateCA(gateway.CAConfig{
		KeyDir: t.TempDir(), PublicDir: dir, DNSNames: []string{smokeUpstreamHost},
	})
	if err != nil {
		return "", "", err
	}
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp4", ":0")
	if err != nil {
		return "", "", err
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		if closeErr := listener.Close(); closeErr != nil {
			t.Logf("closing smoke model listener: %v", closeErr)
		}
		return "", "", fmt.Errorf("smoke model listener has address type %T", listener.Addr())
	}
	server := &http.Server{TLSConfig: ca.ServerTLSConfig(), ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(serveSmokeModel),
	}
	served := make(chan error, 1)
	go func() { served <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		if closeErr := server.Close(); closeErr != nil {
			t.Errorf("closing smoke model server: %v", closeErr)
		}
		if serveErr := <-served; serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			t.Errorf("serving smoke model: %v", serveErr)
		}
	})
	return fmt.Sprintf("https://%s:%d", smokeUpstreamHost, addr.Port), filepath.Join(dir, gateway.CACertFileName), nil
}

func serveSmokeModel(w http.ResponseWriter, r *http.Request) {
	var request struct{ Messages []smokeMessage }
	if r.URL.Path != "/v1/messages" || json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Messages) == 0 {
		http.Error(w, "invalid smoke model request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	if len(request.Messages) == 1 {
		tool := smokeCommitTool()
		input, err := json.Marshal(tool.Input)
		if err != nil {
			http.Error(w, "cannot encode smoke model input", http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":%q,\"name\":%q,\"input\":{}}}\n\n", tool.ID, tool.Name)
		fmt.Fprintf(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", string(input))
		fmt.Fprint(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
	}
	fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
}

// git runs git on the host, in the working tree the core shares.
func (s *stack) git(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+filepath.Join(repo, "no-such-gitconfig"),
		"GIT_CEILING_DIRECTORIES=/tmp")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// ---------------------------------------------------------------------------
// SIG-001's ledger half.
// ---------------------------------------------------------------------------

// ledgerEventsForRun reads the chain the core wrote, in chain order.
//
// The route it needs is built for the length of this call and removed again;
// see openLedgerThroughARelay for why it cannot simply exist. Every byte read
// here goes through the shipped `internal/ledger`, so what is asserted about
// the chain is asserted against the reader a deployment uses.
func (s *stack) ledgerEventsForRun(t *testing.T, runID string) []event.Fields {
	t.Helper()
	store, closeStore := s.openLedgerThroughARelay(t)
	defer closeStore()
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	for {
		events, err := store.EventsForRun(ctx, runID)
		if err != nil {
			t.Fatalf("reading run %s from the ledger: %v", runID, err)
		}
		var observed, retired bool
		for _, e := range events {
			switch e[event.FieldEventType] {
			case event.EventTypeToolCall:
				observed = true
			case event.EventTypeRunRetired:
				retired = true
			}
		}
		if observed && retired {
			return events
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for run %s: tool result observed=%t, retired=%t", runID, observed, retired)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// ---------------------------------------------------------------------------
// VER-001's independence property, on first contact.
// ---------------------------------------------------------------------------

// proveLedgerReachableFromItsOwnNetwork is the control half.
//
// Without it, "the verifier could not reach the database" would be satisfied
// by a database that is not running — and OPS-004 would be certifying an
// absence rather than a segmentation.
func (s *stack) proveLedgerReachableFromItsOwnNetwork(t *testing.T) {
	t.Helper()
	if _, err := dockertest.Docker(t.Context(), "run", "--rm", "--network", ledgerNetwork,
		"--entrypoint", "sh", runnerImage,
		"-c", "nc -z -w 5 "+s.ledgerIP+" 5432"); err != nil {
		t.Fatalf("the control probe could not reach the ledger on its own network, so "+
			"the negative probe below would prove nothing: %v", err)
	}
	t.Logf("OPS-004 control: the ledger at %s:5432 IS reachable from %s",
		s.ledgerIP, ledgerNetwork)
}

// verifyWithTheLedgerDetached runs the shipped verifier in a container joined
// to the Sigstore stack's published network and to nothing else.
//
// One container, one invocation: prove there is no route — by address and by
// name — and then verify. Not "the verifier did not connect": there is no
// route to connect over, and the proof of that is in the same transcript, from
// the same container, seconds earlier.
//
// A ledger DSN is deliberately in the environment. If the verifier had any
// database code path at all, this is the one it would use.
func (s *stack) verifyWithTheLedgerDetached(t *testing.T, commitSHA string) string {
	t.Helper()
	script := fmt.Sprintf(`set -e
if nc -z -w 5 %[1]s 5432 2>/dev/null; then echo "FAIL: the ledger is reachable by address"; exit 90; fi
echo "ledger %[1]s:5432 -- %[3]s"
if nc -z -w 5 %[2]s 5432 2>/dev/null; then echo "FAIL: the ledger is reachable by name"; exit 91; fi
echo "ledger %[2]s:5432 -- %[4]s"
exec /innsegl/innsegl verify %[5]s --repo /repo --fulcio-url %[6]s --rekor-url %[7]s
`, s.ledgerIP, ledgerContainer, noRouteByAddress, noRouteByName, commitSHA,
		fulcioInternalURL, rekorInternalURL)

	worktree := filepath.Join(s.workspace, filepath.FromSlash(smokeRepo))
	cmd := exec.CommandContext(t.Context(), "docker", "run", "--rm",
		"--network", publishedNetwork,
		"--volume", worktree+":/repo:ro",
		"--volume", s.binDir+":/innsegl:ro",
		"--env", "GIT_CONFIG_COUNT=1",
		"--env", "GIT_CONFIG_KEY_0=safe.directory",
		"--env", "GIT_CONFIG_VALUE_0=*",
		"--env", "INNSEGL_LEDGER_DSN=postgres://"+ledgerUser+":"+ledgerPassword+
			"@"+s.ledgerIP+":5432/"+ledgerDatabase,
		"--entrypoint", "sh", runnerImage, "-c", script)
	out, err := cmd.CombinedOutput()
	t.Logf("OPS-004, `innsegl verify` inside a container with no route to the ledger:\n%s", out)
	if err != nil {
		t.Fatalf("`innsegl verify` failed with the ledger unreachable: %v", err)
	}
	return string(out)
}
