// SPDX-License-Identifier: Apache-2.0

package chaos

import (
	"context"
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

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"

	"innsegl.dev/innsegl/internal/commitpath"
	"innsegl.dev/innsegl/internal/identity"
	"innsegl.dev/innsegl/internal/ledger"
	"innsegl.dev/innsegl/internal/mcp"
	"innsegl.dev/innsegl/internal/rundir"
	"innsegl.dev/innsegl/internal/signing"
	"innsegl.dev/innsegl/internal/spire"
)

type prtSPIRESource struct {
	*x509svid.SVID
	*x509bundle.Bundle
}

func (w *prtWorld) configureEngine(t *testing.T, parent string) {
	t.Helper()
	ctx := t.Context()
	store, err := ledger.Open(ctx, w.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	pool, err := pgxpool.New(ctx, w.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	idem := mcp.NewIdempotencyStore(pool, mcp.WithIdempotencyLease(prtIdempotencyLease))
	runs, err := rundir.New(rundir.Config{Events: store})
	if err != nil {
		t.Fatal(err)
	}
	observer, err := rundir.New(rundir.Config{Events: w.store})
	if err != nil {
		t.Fatal(err)
	}
	w.observer = observer
	svid, err := x509svid.Load(filepath.Join(w.pemDir, "svid.pem"), filepath.Join(w.pemDir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	td := spiffeid.RequireTrustDomainFromString(prtTrustDomain)
	bundle, err := x509bundle.Load(td, filepath.Join(w.pemDir, "bundle.pem"))
	if err != nil {
		t.Fatal(err)
	}
	source := prtSPIRESource{svid, bundle}
	address := w.gate(prtSPIRE).addr()
	admin, err := spire.Dial(ctx, spire.Config{Address: address, TrustDomain: prtTrustDomain, ServerID: prtServerID, Source: source})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { prtDropped(admin.Close()) })
	tlsConfig := tlsconfig.MTLSClientConfig(source, source, tlsconfig.AuthorizeID(spiffeid.RequireFromString(prtServerID)))
	mint, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { prtDropped(mint.Close()) })
	w.probeEngineSPIRE = func(ctx context.Context) bool {
		mint.Connect()
		_, probeErr := admin.AttestedNodes(ctx)
		return probeErr == nil && mint.GetState() == connectivity.Ready
	}

	pseudonyms, err := identity.New(identity.ModeLiteral, "")
	if err != nil {
		t.Fatal(err)
	}
	prtInstall(t, mcp.ConfigureRegisterAgent, mcp.RegisterAgentConfig{
		Identities: admin, Runs: runs, Ledger: store, Idempotency: idem, ParentID: parent, Pseudonyms: pseudonyms,
	})
	if configErr := mcp.ConfigureGetCredential(mcp.CredentialConfig{Runs: runs, Entries: admin, Minter: mcp.NewSPIREMinter(mint), Ledger: store}); configErr != nil {
		t.Fatal(configErr)
	}
	prtInstall(t, mcp.ConfigureRetireAgent, mcp.RetireAgentConfig{Runs: runs, Entries: admin, Ledger: store})
	prtInstall(t, mcp.ConfigureObserveToolCall, mcp.ObserveToolCallConfig{
		Runs: runs, Ledger: store, Idempotency: idem, BodyDir: t.TempDir(),
	})
	fulcio, rekor := w.gate(prtFulcio).url(), w.gate(prtRekor).url()
	sigstore, err := mcp.NewSigstoreEndpoints(mcp.SigstoreConfig{FulcioURL: fulcio, RekorURL: rekor})
	if err != nil {
		t.Fatal(err)
	}
	prtInstall(t, mcp.ConfigureCommitSigner, mcp.SignCommitConfig{
		Runs: runs, Ledger: store, Idempotency: idem, Sigstore: sigstore, Pseudonyms: pseudonyms,
		Credentials: mcp.SignCommitThroughGetCredential{},
		Signers: mcp.NewGitsignSigners(signing.Config{
			FulcioURL: fulcio, RekorURL: rekor, Issuer: prtIssuer, GitsignPath: w.gitsignPath,
			Author: signing.AuthorPolicy{AllowUnlinked: true},
		}),
	})
	prtInstall(t, mcp.ConfigureCommitClaim, mcp.CommitClaimConfig{Runs: runs, Pseudonyms: pseudonyms})
	prtInstall(t, mcp.ConfigureSignPayload, mcp.SignPayloadConfig{
		Resolver: prtPendingCommit{}, ClaimFor: mcp.CommitClaimForRun,
	})
	w.signProgram = filepath.Join(t.TempDir(), "sign")
	if err := os.WriteFile(w.signProgram, []byte("#!/bin/sh\nexec \"$INNSEGL_TEST_CLI\" sign \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func prtInstall[T any](t *testing.T, install func(T) (func(), error), config T) {
	t.Helper()
	restore, err := install(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)
}

type prtPendingCommit struct {
	id   string
	call commitpath.RelayedCall
}

func (p prtPendingCommit) LookupPending(id string) (commitpath.RelayedCall, bool) {
	return p.call, p.id != "" && id == p.id
}

func prtEngineResult(op string, start time.Time, err error) prtOutcome {
	if err == nil {
		return prtOutcome{op: op, ok: true, took: time.Since(start)}
	}
	e := mcp.Classify(err)
	return prtOutcome{op: op, fail: prtOperationError{Class: string(e.Class), Retryable: e.Retryable, Message: e.Message}, took: time.Since(start)}
}

func (w *prtWorld) register(ctx context.Context, repo, key string) (mcp.GatewayRegisteredRun, prtOutcome) {
	start := time.Now()
	run, err := mcp.RegisterRunForGateway(ctx, mcp.GatewayRegistration{
		AgentType: prtAgentType, TaskID: prtTaskID, Repo: repo, Branch: v2Branch, IdempotencyKey: key,
	})
	return run, prtEngineResult(prtOpRegister, start, err)
}

func (w *prtWorld) sign(ctx context.Context, runID, message string) prtOutcome {
	start := time.Now()
	transportFailure := func(err error) prtOutcome {
		return prtOutcome{op: prtOpSign, transport: err, took: time.Since(start)}
	}
	run, found, err := w.observer.CredentialRun(ctx, runID)
	if err != nil {
		return transportFailure(fmt.Errorf("reading fixture run %s: %w", runID, err))
	}
	if !found {
		return transportFailure(fmt.Errorf("fixture run %s was not found", runID))
	}
	message, err = signing.PlaceTrailers(signing.Claim{Identity: run.SPIFFEID, Run: runID, Task: prtTaskID}, message)
	if err != nil {
		return transportFailure(err)
	}
	id := fmt.Sprintf("toolu_ops001_%d", prtSeq.Add(1))
	pending := prtPendingCommit{id: id, call: commitpath.RelayedCall{
		RunID: runID, WorkingDirectory: w.repoDir(), Tool: "Bash", Input: json.RawMessage(`{"command":"git commit"}`), ObservedAt: time.Now(),
	}}
	// Git receives the production signer's bytes and writes the object. The
	// fixture supplies the already-relayed command and calls the engine at
	// the same entry point as the gateway's commit-sign handler.
	answered := make(chan error, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != commitpath.SignPath {
			http.NotFound(rw, r)
			return
		}
		var req commitpath.SignRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			http.Error(rw, decodeErr.Error(), http.StatusBadRequest)
			return
		}
		reply, signErr := mcp.SignPayloadForGateway(commitpath.WithResolver(r.Context(), pending), req)
		answered <- signErr
		if signErr != nil {
			http.Error(rw, signErr.Error(), http.StatusServiceUnavailable)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		prtDropped(json.NewEncoder(rw).Encode(reply))
	}))
	defer server.Close()
	ca, err := os.CreateTemp(w.workDir, "commit-ca-*.pem")
	if err != nil {
		return transportFailure(err)
	}
	defer func() { prtDropped(os.Remove(ca.Name())) }()
	pemErr := pem.Encode(ca, &pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := ca.Close(); err != nil {
		return transportFailure(err)
	}
	if pemErr != nil {
		return transportFailure(pemErr)
	}
	repo := w.repoDir()
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "-c", "gpg.format=x509", "-c", "gpg.x509.program="+w.signProgram,
		"-c", "user.name="+prtAuthorName, "-c", "user.email="+prtAuthorEmail, "commit", "-S", "-m", message)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + repo, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + filepath.Join(repo, ".no-global-gitconfig"),
		"INNSEGL_TEST_CLI=" + w.binary, commitpath.EnvToolUseID + "=" + id, commitpath.EnvCoreURL + "=" + server.URL, commitpath.EnvExtraCACerts + "=" + ca.Name(),
	}
	out, gitErr := cmd.CombinedOutput()
	select {
	case engineErr := <-answered:
		if engineErr != nil && gitErr == nil {
			return transportFailure(fmt.Errorf("Git committed despite engine refusal: %w", engineErr))
		}
		if engineErr == nil && gitErr != nil {
			return transportFailure(fmt.Errorf("Git rejected the engine's signature: %w (%s)", gitErr, strings.TrimSpace(string(out))))
		}
		return prtEngineResult(prtOpSign, start, engineErr)
	default:
		if gitErr != nil {
			return transportFailure(fmt.Errorf("Git never reached the signing engine: %w (%s)", gitErr, strings.TrimSpace(string(out))))
		}
		return transportFailure(fmt.Errorf("Git committed without reaching the signing engine: %s", strings.TrimSpace(string(out))))
	}
}
