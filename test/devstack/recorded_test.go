// SPDX-License-Identifier: Apache-2.0

package devstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/api"
	"innsegl.dev/innsegl/internal/client"
	"innsegl.dev/innsegl/internal/commitpath"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/gateway"
	"innsegl.dev/innsegl/internal/signing"
)

// ---------------------------------------------------------------------------
// OPS-236: a session of the enrolled machine is recorded and its commit
// signed, with the client and the core on different code.
//
// Only the model is a stand-in. The request goes through the machine's own
// client service to the dev core's gateway; the commit is the one the
// model's tool call names, rewritten by the pre-tool-use hook and signed by
// the core through `innsegl sign`; the core's own image verifies it; and
// the run's events are read back from the ledger through the dashboard.
// ---------------------------------------------------------------------------

const (
	// modelHost is the name the core dials for the model when its upstream
	// is not set, which a dev stack's is not. Inside the dev stack's own
	// network, and nowhere else, that name answers with the stand-in.
	modelHost = "api.anthropic.com"
	// modelRelay carries the dev prefix, so whatever removes a dev stack by
	// name removes it too.
	modelRelay      = devPrefix + "model-relay"
	modelRelayImage = "alpine/socat:latest"
	coreBundle      = "/etc/ssl/certs/ca-certificates.crt"
	coreBundleKept  = "/tmp/ca-certificates.before-ops236"

	recordedToolUseID = "toolu_ops236_commit"
	recordedMessage   = "The mixed-version change"
	recordedHeader    = "X-Innsegl-Recorded"
	sessionHeader     = "X-Claude-Code-Session-Id"
)

type modelMessage struct {
	Role    string       `json:"role"`
	Content []modelBlock `json:"content"`
}

type modelBlock struct {
	Type      string            `json:"type"`
	Text      string            `json:"text,omitempty"`
	ID        string            `json:"id,omitempty"`
	Name      string            `json:"name,omitempty"`
	Input     map[string]string `json:"input,omitempty"`
	ToolUseID string            `json:"tool_use_id,omitempty"`
	Content   string            `json:"content,omitempty"`
}

func commitTool() modelBlock {
	return modelBlock{Type: "tool_use", ID: recordedToolUseID, Name: "Bash", Input: map[string]string{
		"command": "git commit -m '" + recordedMessage + "'",
	}}
}

// serveModel answers a first message with one tool call, a git commit, and
// anything later with the end of the turn.
func serveModel(w http.ResponseWriter, r *http.Request) {
	var request struct{ Messages []modelMessage }
	if r.URL.Path != "/v1/messages" || json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Messages) == 0 {
		http.Error(w, "not a request the stand-in model answers", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	if len(request.Messages) == 1 {
		tool := commitTool()
		input, err := json.Marshal(tool.Input)
		if err != nil {
			http.Error(w, "encoding the tool call", http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":%q,\"name\":%q,\"input\":{}}}\n\n", tool.ID, tool.Name)
		fmt.Fprintf(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", string(input))
		fmt.Fprint(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
	}
	fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
}

// dockerNow runs docker outside the test's own context, which is over by
// the time a cleanup runs.
func dockerNow(stdin []byte, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("docker %s: %w\n%s", strings.Join(args, " "), err, out)
	}
	return string(out), nil
}

func waitCoreHealthy() error {
	var last string
	for deadline := time.Now().Add(4 * time.Minute); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		out, err := dockerNow(nil, "inspect", "-f", "{{.State.Health.Status}}", devPrefix+"core")
		if last = strings.TrimSpace(out); err == nil && last == "healthy" {
			return nil
		}
	}
	return fmt.Errorf("%score is %q, not healthy, four minutes after its restart", devPrefix, last)
}

// theDevCoreAsksAStandInModel makes the dev core's model a server of this
// test, and puts the core back as it was when the test ends.
//
// The core dials the model by name, over TLS, with the roots of its image;
// a compose stack has no setting for either. So, on the dev stack only: a
// relay on the core's network answers to the model's name and forwards to
// this process, and the stand-in's own authority is added to the roots in
// the dev core's container, which is restarted to read them.
func theDevCoreAsksAStandInModel(t *testing.T) {
	t.Helper()
	core := devPrefix + "core"
	if env := docker(t, "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", core); strings.Contains(env, "INNSEGL_GATEWAY_UPSTREAM=") {
		t.Fatalf("%s names a model of its own; this case gives a dev core the stand-in only when it names none", core)
	}
	ca, err := gateway.LoadOrCreateCA(gateway.CAConfig{KeyDir: t.TempDir(), PublicDir: t.TempDir(), DNSNames: []string{modelHost}})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{TLSConfig: ca.ServerTLSConfig(), ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(serveModel)}
	served := make(chan error, 1)
	go func() { served <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		_ = server.Close()
		if serr := <-served; serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			t.Errorf("the stand-in model: %v", serr)
		}
	})

	var network string
	for n := range strings.FieldsSeq(docker(t, "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}", core)) {
		if strings.Contains(n, "mcp-clients") {
			network = n
		}
	}
	if network == "" {
		t.Fatalf("%s is on no client network", core)
	}
	_, _ = dockerNow(nil, "rm", "--force", modelRelay) //nolint:errcheck // one left by a run that was killed
	t.Cleanup(func() {
		if _, rerr := dockerNow(nil, "rm", "--force", modelRelay); rerr != nil {
			t.Errorf("removing the model relay: %v", rerr)
		}
	})
	docker(t, "run", "--detach", "--name", modelRelay, "--add-host", "host.docker.internal:host-gateway",
		modelRelayImage, "tcp-listen:443,fork,reuseaddr", "tcp-connect:host.docker.internal:"+port)
	docker(t, "network", "connect", "--alias", modelHost, network, modelRelay)

	raw := ca.CACertPEM()
	if _, err = dockerNow(nil, "exec", "--user", "0", core, "cp", coreBundle, coreBundleKept); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, rerr := dockerNow(nil, "exec", "--user", "0", core, "sh", "-c", "cat "+coreBundleKept+" > "+coreBundle+" && rm "+coreBundleKept)
		if rerr == nil {
			_, rerr = dockerNow(nil, "restart", core)
		}
		if rerr == nil {
			rerr = waitCoreHealthy()
		}
		if rerr != nil {
			t.Errorf("putting the dev core's roots back: %v", rerr)
		}
	})
	if _, err = dockerNow(raw, "exec", "--interactive", "--user", "0", core, "sh", "-c", "cat >> "+coreBundle); err != nil {
		t.Fatal(err)
	}
	docker(t, "restart", core)
	if err = waitCoreHealthy(); err != nil {
		t.Fatal(err)
	}
}

// asTheMachine runs one command as the enrolled machine: its home, its
// client service, and no git configuration but the repository's own.
func asTheMachine(t *testing.T, home, listen, dir, stdin, name string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+home, commitpath.EnvCoreURL+"=http://"+listen,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(home, "no-gitconfig"))
	cmd.Stdin = strings.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	return strings.TrimSpace(o.String()), e.String(), err
}

func mustAsTheMachine(t *testing.T, home, listen, dir, stdin, name string, args ...string) string {
	t.Helper()
	out, stderr, err := asTheMachine(t, home, listen, dir, stdin, name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s\n%s", name, strings.Join(args, " "), err, out, stderr)
	}
	return out
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// askTheModel is one model request of the session, sent to the machine's
// client service as a harness sends it. It must come back recorded: an
// answer that did not pass the core's gateway does not carry the header.
func askTheModel(t *testing.T, listen, session string, messages []modelMessage) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"stream": true, "messages": messages})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+listen+"/v1/messages", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(sessionHeader, session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("the model request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the model request: HTTP %d: %s (%v)", resp.StatusCode, body, err)
	}
	if got := resp.Header.Get(recordedHeader); got != "true" {
		t.Fatalf("the model request came back with %s %q, want true: it was not recorded by the core\n%s", recordedHeader, got, body)
	}
	return string(body)
}

// theSessionIsRecordedAndItsCommitSigned is OPS-236's second half.
func theSessionIsRecordedAndItsCommitSigned(t *testing.T, s stack, o *owner, bin, home, listen string) {
	t.Helper()
	theDevCoreAsksAStandInModel(t)

	// A repository nobody holds yet: the machine's organisation takes it on
	// first use. A name of its own per run, so a dev stack that is kept
	// never meets it twice.
	name := "ops236-" + randomHex(t, 4)
	repo := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		return mustAsTheMachine(t, home, listen, repo, "", "git", args...)
	}
	git("init", "-q", "-b", "skew-236")
	git("remote", "add", "origin", "https://git.invalid/devstack/"+name+".git")
	git("config", "user.name", "Innsegl Devstack Agent")
	git("config", "user.email", "devstack-agent@innsegl.invalid")
	git("commit", "-q", "--allow-empty", "-m", "Initial commit")
	if err := os.WriteFile(filepath.Join(repo, "work.txt"), []byte("The mixed-version change.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "work.txt")
	// What `innsegl link` writes, by hand: it installs only a binary the
	// user cannot change (CLI-041), and this build is in a temporary folder.
	hook := "#!/bin/sh\n# innsegl link managed prepare-commit-msg hook\nexec " + bin + ` git-hook prepare-commit-msg "$@"` + "\n"
	if err := os.WriteFile(filepath.Join(repo, ".git", "hooks", "prepare-commit-msg"), []byte(hook), 0o700); err != nil {
		t.Fatal(err)
	}

	// The session says where it works, then asks the model.
	h := randomHex(t, 16)
	session := h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-8" + h[17:20] + "-" + h[20:]
	start, err := json.Marshal(map[string]string{"session_id": session, "cwd": repo, "hook_event_name": "SessionStart"})
	if err != nil {
		t.Fatal(err)
	}
	if _, stderr, herr := asTheMachine(t, home, listen, repo, string(start), bin, "hook", "session"); herr != nil {
		t.Fatalf("the session hook: %v\n%s", herr, stderr)
	}
	messages := []modelMessage{{Role: "user", Content: []modelBlock{{Type: "text", Text: "Commit the staged change."}}}}
	if reply := askTheModel(t, listen, session, messages); !strings.Contains(reply, recordedToolUseID) {
		t.Fatalf("the model's tool call did not come back through the core: %s", reply)
	}

	// The tool call, as the harness runs it: the pre-tool-use hook rewrites
	// the command, and the command it gives back is what runs.
	tool := commitTool()
	pre, err := json.Marshal(map[string]any{"tool_name": tool.Name, "tool_use_id": tool.ID, "cwd": repo, "tool_input": tool.Input})
	if err != nil {
		t.Fatal(err)
	}
	out := mustAsTheMachine(t, home, listen, repo, string(pre), bin, "hook", "pre-tool-use")
	var rewritten struct {
		HookSpecificOutput struct {
			UpdatedInput struct {
				Command string `json:"command"`
			} `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	if err = json.Unmarshal([]byte(out), &rewritten); err != nil || rewritten.HookSpecificOutput.UpdatedInput.Command == "" {
		t.Fatalf("the pre-tool-use hook did not rewrite the commit: %q (%v)", out, err)
	}
	if cout, cerr, runErr := asTheMachine(t, home, listen, repo, "", "sh", "-c", rewritten.HookSpecificOutput.UpdatedInput.Command); runErr != nil {
		t.Fatalf("the agent's commit: %v\n%s\n%s", runErr, cout, cerr)
	}
	sha := git("rev-parse", "HEAD")
	if !strings.Contains(git("cat-file", "commit", sha), "\ngpgsig ") {
		t.Fatalf("commit %s carries no signature", sha)
	}
	trailers := map[string]string{}
	for line := range strings.SplitSeq(git("log", "-1", "--format=%(trailers:only,unfold)"), "\n") {
		if key, value, ok := strings.Cut(line, ": "); ok {
			trailers[key] = value
		}
	}
	run := trailers[signing.TrailerAgentRun]
	if run == "" || trailers[signing.TrailerAgentIdentity] == "" {
		t.Fatalf("the signed commit names no run or identity: %v", trailers)
	}

	// The core's own image verifies it: the certificate, the log's proof,
	// and the identity against the trailers.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	verify := exec.CommandContext(ctx, filepath.Join(root, "scripts", "verify-commit-here.sh"), sha)
	verify.Env = append(os.Environ(), "INNSEGL_STACK_PREFIX="+strings.TrimSuffix(devPrefix, "-"), "INNSEGL_VERIFY_REPO="+repo)
	if vout, verr := verify.CombinedOutput(); verr != nil {
		t.Fatalf("the core's verifier refused commit %s: %v\n%s", sha, verr, vout)
	}
	t.Logf("the client signed %s as %s, and the core's verifier accepts it", sha, trailers[signing.TrailerAgentIdentity])

	// The tool's result goes back, and the session ends.
	messages = append(messages, modelMessage{Role: "assistant", Content: []modelBlock{tool}},
		modelMessage{Role: "user", Content: []modelBlock{{Type: "tool_result", ToolUseID: tool.ID, Content: sha}}})
	askTheModel(t, listen, session, messages)

	// The ledger holds the run: registered from the traffic, the commit
	// intended and recorded.
	want := []string{event.EventTypeRunRegistered, event.EventTypeCommitIntent, event.EventTypeCommitRecorded}
	var seen []string
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(2 * time.Second) {
		var detail api.RunDetail
		a := s.call(t, http.MethodGet, "/api/v1/runs/"+url.PathEscape(run), nil, o.cookie)
		seen = seen[:0]
		if a.status == http.StatusOK && json.Unmarshal(a.body, &detail) == nil {
			for _, e := range detail.Timeline {
				seen = append(seen, e.EventType)
			}
		}
		missing := ""
		for _, w := range want {
			if !strings.Contains(" "+strings.Join(seen, " ")+" ", " "+w+" ") {
				missing = w
			}
		}
		if missing == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s has no %s in the ledger after a minute: HTTP %d, events %v", run, missing, a.status, seen)
		}
	}
	t.Logf("the ledger recorded run %s: %s", run, strings.Join(seen, ", "))
}

// theModelIsNeverTheRealOne points the machine's fallback, where a model
// request goes when the core does not answer (ADR-0068), at an address
// nothing listens on: a request of this test reaches the dev core's
// stand-in or nothing.
func theModelIsNeverTheRealOne(t *testing.T, paths client.Paths) {
	t.Helper()
	cfg, err := client.ReadCoreConfig(paths)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProviderURL = "https://127.0.0.1:1"
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(paths.Core, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
