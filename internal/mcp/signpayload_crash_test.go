// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/commitpath"
	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/ledger"
	"innsegl.dev/innsegl/internal/reconciler"
	"innsegl.dev/innsegl/internal/signing"
)

// CMT-011 covers the signing interruption between Phase B and Phase C
// (ADR-0059). PostgreSQL rejects exactly the commit_recorded append after
// real Sigstore has signed. The shipped Git signer must fail without
// returning a signature or creating a Git object. The reconciler then expires
// the open intent from the same ledger.

// cmt011RunID etc. are this file's own fixture — distinct from
// signpayload_test.go's spRunID and sign_commit_test.go's scRunID so a
// failure here never gets confused with theirs.
const (
	cmt011RunID      = "run-cmt011"
	cmt011AgentType  = "demo"
	cmt011TaskRef    = "RM-243"
	cmt011TaskID     = "rm-243"
	cmt011Repo       = "github.com/innsegl/cmt011"
	cmt011ToolUseID  = "toolu_01cmt011crashwindowabcdefghi"
	cmt011AuthorName = "innsegl cmt011 test"
)

func cmt011SPIFFEID() string {
	return "spiffe://" + scHarnessTrustDomain + "/agent/" + cmt011AgentType + "/" + cmt011TaskID + "/" + cmt011RunID
}

func buildCMT011SignClient(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "innsegl")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "innsegl.dev/innsegl/cmd/innsegl")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building innsegl: %v\n%s", err, out)
	}
	program := filepath.Join(dir, "sign")
	if err := os.WriteFile(program, []byte("#!/bin/sh\nexec \"$INNSEGL_TEST_CLI\" sign \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, program
}

// cmt011CommitObjects lists every commit object a repository's object
// database holds, reachable or not — the identical read repos.go's own
// commitObjects performs for the reconciler, restated here (a different
// package) because this test's whole claim is about what is and is not in
// the database BEFORE the reconciler ever looks at it.
func cmt011CommitObjects(t *testing.T, worktree string) map[string]bool {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", "-C", worktree,
		"cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git cat-file --batch-all-objects: %v", err)
	}
	commits := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		name, kind, ok := strings.Cut(strings.TrimSpace(scanner.Text()), " ")
		if ok && kind == "commit" {
			commits[name] = true
		}
	}
	return commits
}

// TestCMT011RecordingFailureLeavesNoCommitAndExpiresTheIntent is
// CMT-011. It is long for the same reason
// TestREC003AndREC004AgainstARealRekorAndARealSignature is: one measured fact
// per block, and splitting it would separate the evidence from what it
// proves.
//
//nolint:gocyclo // see above
func TestCMT011RecordingFailureLeavesNoCommitAndExpiresTheIntent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	if err := dockerUsable(ctx); err != nil {
		requireStartup(t, err, "CMT-011 measures what a REAL Phase B leaves behind when Phase "+
			"C is refused; a mocked Fulcio proves nothing about I5 (IP §2).")
	}
	stack, stackErr := scStartStack(ctx, credRepoRoot(t))
	if stack != nil {
		t.Cleanup(stack.stop)
	}
	if stackErr != nil {
		requireStartup(t, fmt.Errorf("bringing up the SPIRE and Sigstore stacks: %w", stackErr),
			fmt.Sprintf("CMT-011 goes unproven against a real signature. Start Docker, "+
				"`go install github.com/sigstore/gitsign@%s`, and re-run.", scHarnessGitsignVersion))
	}

	signClientBin, signProgram := buildCMT011SignClient(t)

	// ---- a real repository, one staged file, no parent (a root commit keeps
	//      this case to exactly what it is about) --------------------------
	root := t.TempDir()
	worktree := filepath.Join(root, filepath.FromSlash(cmt011Repo))
	if err := os.MkdirAll(worktree, 0o700); err != nil {
		t.Fatal(err)
	}
	scGit(t, worktree, "init", "-q", "-b", "main")
	scStage(t, worktree, "work.txt", "innsegl CMT-011\n")
	tree := scGit(t, worktree, "write-tree")

	// Keep the failure local to this test's database and to Phase C.
	idem, dsn := newStore(t)
	store, openErr := ledger.Open(ctx, dsn)
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(store.Close)
	if _, err := store.Pool().Exec(ctx, `ALTER TABLE innsegl.events
		ADD CONSTRAINT cmt011_refuse_recorded CHECK (event_type <> 'commit_recorded')`); err != nil {
		t.Fatalf("installing the Phase C refusal: %v", err)
	}
	spiffeID := cmt011SPIFFEID()
	if _, err := store.Append(ctx, event.Fields{
		event.FieldSchemaVersion: event.SchemaVersion, event.FieldEventType: event.EventTypeRunRegistered,
		event.FieldSource: event.SourceMCP, event.FieldRunID: cmt011RunID, event.FieldSpiffeID: spiffeID,
		event.FieldIdempotencyKey: "cmt011-register", event.FieldAgentType: cmt011AgentType,
		event.FieldTaskRef: cmt011TaskRef, event.FieldRepo: cmt011Repo, event.FieldBranch: "main",
	}); err != nil {
		t.Fatalf("recording the run: %v", err)
	}
	runs := cmtRuns{cmt011RunID: {
		RunID: cmt011RunID, AgentType: cmt011AgentType, TaskID: cmt011TaskID,
		SPIFFEID: spiffeID, Repo: cmt011Repo,
	}}
	eventsOfType := func(kind string) []event.Fields {
		t.Helper()
		records, readErr := store.EventsForRun(ctx, cmt011RunID)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return slices.DeleteFunc(records, func(rec event.Fields) bool { return rec[event.FieldEventType] != kind })
	}

	if err := ConfigureGetCredential(CredentialConfig{
		Runs: runs, Entries: scOpenEntries{},
		Minter: scStackMinter{stack: stack, ttl: 5 * time.Minute},
		Ledger: store,
	}); err != nil {
		t.Fatalf("ConfigureGetCredential: %v", err)
	}

	workspace, err := NewWorkspace(root)
	if err != nil {
		t.Fatalf("NewWorkspace: %v", err)
	}
	sigstore, err := NewSigstoreEndpoints(SigstoreConfig{FulcioURL: stack.fulcioURL, RekorURL: stack.rekorURL})
	if err != nil {
		t.Fatalf("NewSigstoreEndpoints: %v", err)
	}
	restoreSC, err := ConfigureSignCommit(SignCommitConfig{
		Runs: runs, Ledger: store, Idempotency: idem, Workspace: workspace, Sigstore: sigstore,
		Credentials: SignCommitThroughGetCredential{},
		Signers: NewGitsignSigners(signing.Config{
			FulcioURL: stack.fulcioURL, RekorURL: stack.rekorURL, Issuer: scHarnessIssuer,
			GitsignPath: stack.gitsignPath, Author: signing.AuthorPolicy{AllowUnlinked: true},
		}),
		AuthorName: cmt011AuthorName, AuthorEmail: scAuthorEmail, Pseudonyms: scLiteral(t),
	})
	if err != nil {
		t.Fatalf("ConfigureSignCommit: %v", err)
	}
	t.Cleanup(restoreSC)

	resolver := &cmtResolver{calls: map[string]commitpath.RelayedCall{}}
	resolver.set(cmt011ToolUseID, commitpath.RelayedCall{
		RunID: cmt011RunID, Tool: "Bash",
		Input:      json.RawMessage(`{"command":"git commit -m x"}`),
		ObservedAt: time.Now(),
	})
	claimFor := func(_ context.Context, runID string) (signing.Claim, error) {
		r, ok := runs[runID]
		if !ok {
			return signing.Claim{}, fmt.Errorf("no run %q", runID)
		}
		return signing.Claim{Identity: r.SPIFFEID, Run: runID, Task: cmt011TaskRef}, nil
	}
	// NO override of cfg.sign: Phase B is signWithSigner, unmodified, running
	// a real signer against the real stack above -- the whole point of this
	// case, and the reason it does not use spWiringSigningWith the way
	// signpayload_test.go's own Phase-C-refusal case does.
	restoreSP, err := ConfigureSignPayload(SignPayloadConfig{Resolver: resolver, ClaimFor: claimFor})
	if err != nil {
		t.Fatalf("ConfigureSignPayload: %v", err)
	}
	t.Cleanup(restoreSP)

	// ---- the core's HTTP surface, wired the way cmd/innsegl/commitsign.go
	//      wires it in production: sign is SignPayloadForGateway, taken as a
	//      plain function value, nothing more --------------------------------
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req commitpath.SignRequest
		if jerr := json.NewDecoder(r.Body).Decode(&req); jerr != nil {
			http.Error(w, `{"error":"decoding the request"}`, http.StatusBadRequest)
			return
		}
		resp, serr := SignPayloadForGateway(r.Context(), req)
		if serr != nil {
			http.Error(w, fmt.Sprintf(`{"error":%q}`, serr.Error()), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if eerr := json.NewEncoder(w).Encode(resp); eerr != nil {
			t.Logf("encoding the sign response: %v", eerr)
		}
	}))
	t.Cleanup(server.Close)

	// ---- the measurement: before/after the real git commit ------------------
	before := cmt011CommitObjects(t, worktree)

	claim, err := claimFor(ctx, cmt011RunID)
	if err != nil {
		t.Fatalf("claimFor: %v", err)
	}
	trailers, err := claim.Trailers()
	if err != nil {
		t.Fatalf("claim.Trailers: %v", err)
	}
	var msg strings.Builder
	msg.WriteString("fix: cmt011 crash window\n\n")
	for _, tr := range trailers {
		msg.WriteString(tr.String())
		msg.WriteString("\n")
	}
	messagePath := filepath.Join(t.TempDir(), "message")
	if werr := os.WriteFile(messagePath, []byte(msg.String()), 0o600); werr != nil {
		t.Fatal(werr)
	}

	cmd := exec.CommandContext(ctx, "git", "-C", worktree,
		"-c", "gpg.format=x509",
		"-c", "gpg.x509.program="+signProgram,
		"-c", "commit.gpgsign=true",
		"commit", "--file", messagePath, "--cleanup=verbatim", "--no-edit")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + worktree,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + filepath.Join(worktree, "no-global-gitconfig"),
		"GIT_TERMINAL_PROMPT=0",
		"INNSEGL_TEST_CLI=" + signClientBin,
		"GIT_AUTHOR_NAME=" + cmt011AuthorName, "GIT_AUTHOR_EMAIL=" + scAuthorEmail,
		"GIT_COMMITTER_NAME=" + cmt011AuthorName, "GIT_COMMITTER_EMAIL=" + scAuthorEmail,
		commitpath.EnvToolUseID + "=" + cmt011ToolUseID,
		commitpath.EnvCoreURL + "=" + server.URL,
	}
	out, commitErr := cmd.CombinedOutput()

	// FACT 1: git exits non-zero.
	if commitErr == nil || !strings.Contains(string(out), "cmt011_refuse_recorded") {
		t.Fatalf("git must fail for the injected Phase C refusal: %v\n%s", commitErr, out)
	}
	t.Logf("git commit failed as CMT-011 requires: %v\n%s", commitErr, out)

	// FACT 2: no new commit object -- the identical object-database read
	// repos.go performs, before and after.
	after := cmt011CommitObjects(t, worktree)
	if len(after) != len(before) {
		t.Fatalf("the object database gained a commit object: before %v, after %v", before, after)
	}
	for sha := range after {
		if !before[sha] {
			t.Fatalf("a new commit object %s exists even though git reported failure", sha)
		}
	}

	// The constraint is checked on the commit_recorded INSERT, after signing.
	// PostgreSQL must retain the original intent and roll back that INSERT.
	intents := eventsOfType(event.EventTypeCommitIntent)
	if len(intents) != 1 {
		t.Fatalf("chain holds %d commit_intent events, want 1: %v", len(intents), intents)
	}
	intent := intents[0]
	if got := scMember[string](t, intent, event.FieldTreeHash); got != tree {
		t.Fatalf("commit_intent.tree_hash = %s, want %s", got, tree)
	}
	if recs := eventsOfType(event.EventTypeCommitRecorded); len(recs) != 0 {
		t.Fatalf("chain holds %d commit_recorded events, want 0 (Phase C was refused): %v", len(recs), recs)
	}

	// FACT 5: the reconciler's OWN existing intent-expiry (ADR-0035) closes
	// the window it was always built to close -- this case invents nothing
	// new in internal/reconciler, only drives it with a clock past the
	// window.
	repos, err := reconciler.NewGitWorkspace(root)
	if err != nil {
		t.Fatalf("NewGitWorkspace: %v", err)
	}
	log, err := reconciler.NewRekorLog(stack.rekorURL, nil)
	if err != nil {
		t.Fatalf("NewRekorLog: %v", err)
	}
	future := time.Now().Add(2 * time.Hour)
	rec, err := reconciler.New(reconciler.Config{
		Ledger: store, Appender: store, Repos: repos, Log: log,
		TrustDomain: scHarnessTrustDomain,
		ExpireAfter: time.Minute,
		Now:         func() time.Time { return future },
		Alert:       func(context.Context, reconciler.Finding) {},
		Observe:     func(reconciler.Result, error) {},
	})
	if err != nil {
		t.Fatalf("reconciler.New: %v", err)
	}
	result, err := rec.Reconcile(ctx)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if result.Expired != 1 {
		t.Fatalf("Result.Expired = %d, want 1: %+v", result.Expired, result.Findings)
	}
	if result.Repaired != 0 {
		t.Fatalf("Result.Repaired = %d, want 0 -- there is no signed commit object anywhere "+
			"to repair from (FACT 2)", result.Repaired)
	}
	expired := eventsOfType(event.EventTypeCommitIntentExpired)
	if len(expired) != 1 {
		t.Fatalf("chain holds %d commit_intent_expired events, want 1: %v", len(expired), expired)
	}
	if got := scMember[string](t, expired[0], event.FieldIntentEventID); got != scMember[string](t, intent, event.FieldEventID) {
		t.Fatalf("commit_intent_expired names intent %s, want the run's own %s",
			got, scMember[string](t, intent, event.FieldEventID))
	}
	if again, err := rec.Reconcile(ctx); err != nil || again.Expired != 0 || again.Repaired != 0 {
		t.Fatalf("a second reconciliation changed the settled intent: %+v (%v)", again, err)
	}
	t.Logf("CMT-011: git exited non-zero, no commit object was created, commit_intent %s "+
		"expired as %s", scMember[string](t, intent, event.FieldEventID),
		scMember[string](t, expired[0], event.FieldEventID))
}
