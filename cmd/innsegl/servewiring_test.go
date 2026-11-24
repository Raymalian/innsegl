// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"innsegl.dev/innsegl/internal/identity"
	"innsegl.dev/innsegl/internal/mcp"
	"innsegl.dev/innsegl/internal/spire"
)

// The parts of the wiring that can be decided without a Postgres and a SPIRE:
// the trust-bundle reader, the privilege verdict, the credential-source choice
// and the option validation.
//
// The wiring ITSELF — which dependency is handed to which tool, and in what
// order — is not asserted here and cannot be. Both orders of ADR-0025's
// wrapper compile and both produce a working tool, so the only test that can
// tell them apart is one that calls the served tool until it is refused:
// test/failure/serve_test.go, against the shipped binary.

func TestParsePEMCertificatesReadsEveryCertificateAndRefusesRubbish(t *testing.T) {
	// A trust bundle is a CHAIN: a reader that stopped at the first block
	// would silently drop an intermediate and then fail to verify a peer for a
	// reason nobody could see.
	leafPEM, _, caPEM := testSVIDPEM(t)
	two := leafPEM + caPEM

	certs, err := parsePEMCertificates([]byte(two))
	if err != nil {
		t.Fatalf("parsePEMCertificates: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("read %d certificates from a two-certificate bundle", len(certs))
	}

	for _, tc := range []struct{ name, body string }{
		{"empty", ""},
		{"no PEM at all", "this is not a certificate"},
		{"a PEM block that is not a certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parsePEMCertificates([]byte(tc.body)); err == nil {
				t.Fatal("accepted; a trust bundle that parses to nothing authorizes nothing " +
					"and must not be read as an empty one")
			}
		})
	}
}

func TestLoadFileSourceRefusesEachUnusablePiece(t *testing.T) {
	dir := t.TempDir()
	leafPEM, keyPEM, caPEM := testSVIDPEM(t)
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	bundle := write("bundle.pem", caPEM)
	missing := filepath.Join(dir, "nothing.pem")

	for _, tc := range []struct {
		name string
		o    serveOptions
		want string
	}{
		{"no SVID file", serveOptions{
			svidFile: missing, keyFile: missing, bundleFile: bundle, trustDomain: "innsegl.dev",
		}, "load the admin SVID"},
		{"unusable trust domain", serveOptions{
			svidFile: write("svid.pem", leafPEM), keyFile: write("key.pem", keyPEM),
			bundleFile: bundle, trustDomain: "not a trust domain",
		}, "trust domain"},
		{"no trust bundle", serveOptions{
			svidFile: write("svid2.pem", leafPEM), keyFile: write("key2.pem", keyPEM),
			bundleFile: missing, trustDomain: "innsegl.dev",
		}, "read the trust bundle"},
		{"a trust bundle that is not certificates", serveOptions{
			svidFile: write("svid3.pem", leafPEM), keyFile: write("key3.pem", keyPEM),
			bundleFile: write("junk.pem", "nothing here"), trustDomain: "innsegl.dev",
		}, "parse the trust bundle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadFileSource(tc.o)
			if err == nil {
				t.Fatal("accepted; a credential this process cannot use is not a credential")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not name %q", err, tc.want)
			}
		})
	}
}

func TestOpenCredentialSourceNamesWhichSourceItUsed(t *testing.T) {
	// The choice is operator-visible: "this process holds a file" and "this
	// process is an attested workload" are different assurance claims, and
	// doc 05 §1 is written about the second.
	dir := t.TempDir()
	leafPEM, keyPEM, caPEM := testSVIDPEM(t)
	svid := filepath.Join(dir, "svid.pem")
	key := filepath.Join(dir, "key.pem")
	bundle := filepath.Join(dir, "bundle.pem")
	for path, body := range map[string]string{svid: leafPEM, key: keyPEM, bundle: caPEM} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	_, closeSource, how, err := openCredentialSource(t.Context(), serveOptions{
		svidFile: svid, keyFile: key, bundleFile: bundle, trustDomain: "innsegl.dev",
	})
	if err != nil {
		t.Fatalf("openCredentialSource from files: %v", err)
	}
	defer closeSource()
	if !strings.HasPrefix(how, "files:") {
		t.Errorf("the file source reports itself as %q", how)
	}
}

func TestDialSVIDAPIRefusesAnUnusableServerID(t *testing.T) {
	_, err := dialSVIDAPI(serveOptions{
		spireAddress: "127.0.0.1:8081", serverID: "not a spiffe id",
	}, fileSource{})
	if err == nil {
		t.Fatal("accepted; a connection that authorizes nothing in particular authorizes anything")
	}
	if !strings.Contains(err.Error(), "SPIRE server id") {
		t.Errorf("error %q does not name the setting", err)
	}
}

func TestChainPrivilegesVerdict(t *testing.T) {
	for _, tc := range []struct {
		name       string
		p          chainPrivileges
		appendOnly bool
		granted    string
	}{
		{"the role doc 05 §1 describes",
			chainPrivileges{role: "innsegl_mcp", canInsert: true}, true, "INSERT"},
		{"cannot append",
			chainPrivileges{role: "reader"}, false, ""},
		{"the table owner",
			chainPrivileges{role: "innsegl", canInsert: true, canUpdate: true, canDelete: true, canTrunc: true},
			false, "INSERT,UPDATE,DELETE,TRUNCATE"},
		{"can delete but not update",
			chainPrivileges{role: "half", canInsert: true, canDelete: true}, false, "INSERT,DELETE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.p.appendOnly(); got != tc.appendOnly {
				t.Errorf("appendOnly() = %v, want %v", got, tc.appendOnly)
			}
			if got := strings.Join(tc.p.granted(), ","); got != tc.granted {
				t.Errorf("granted() = %q, want %q", got, tc.granted)
			}
		})
	}
}

func TestSplitOriginsIgnoresPaddingAndEmptyEntries(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"   ", nil},
		{"https://a.example", []string{"https://a.example"}},
		{" https://a.example , https://b.example ", []string{"https://a.example", "https://b.example"}},
		{"https://a.example,,", []string{"https://a.example"}},
	} {
		got := splitOrigins(tc.in)
		if len(got) != len(tc.want) {
			t.Fatalf("splitOrigins(%q) = %v, want %v", tc.in, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("splitOrigins(%q)[%d] = %q, want %q", tc.in, i, got[i], tc.want[i])
			}
		}
	}
}

// TestValidateRefusesEveryUnusableCombination covers the settings whose
// refusal is not a plain "missing" — the ones an operator can set to something
// that looks configured and is not.
func TestValidateRefusesEveryUnusableCombination(t *testing.T) {
	base := serveOptions{
		dsn: "postgres://x", spireAddress: "h:1", trustDomain: "innsegl.dev",
		parentID: "spiffe://innsegl.dev/spire/agent/x", fulcioURL: "http://f", rekorURL: "http://r",
		listen: "127.0.0.1:0", healthListen: "127.0.0.1:0",
		rateCalls: 1, rateWindow: 60_000_000_000,
		identityMode: string(identity.ModePseudonymous), identitySecret: testIdentitySecret,
	}
	if problem := base.validate(); problem != "" {
		t.Fatalf("the complete configuration was refused: %s", problem)
	}

	for _, tc := range []struct {
		name  string
		patch func(*serveOptions)
		want  string
	}{
		{"no listen address", func(o *serveOptions) { o.lifecycleOnAgentListener = true; o.listen = "" }, "-listen"},
		{"no health address", func(o *serveOptions) { o.healthListen = "" }, "-health-listen"},
		{"a negative rate limit", func(o *serveOptions) { o.rateCalls = -1 }, "-register-rate-calls"},
		{"a limit over no time", func(o *serveOptions) { o.rateWindow = 0 }, "-register-rate-window"},
		{"a negative lease", func(o *serveOptions) { o.lease = -1 }, "-idempotency-lease"},
		{"a negative writer lease", func(o *serveOptions) { o.writerLeaseTTL = -1 }, "-writer-lease-ttl"},
		{"a negative shutdown bound", func(o *serveOptions) { o.shutdownTimeout = -1 }, "-shutdown-timeout"},
		{"a credential with no key", func(o *serveOptions) { o.svidFile = "svid.pem" }, "-svid, -key and -bundle"},
		{"a credential with no bundle", func(o *serveOptions) {
			o.svidFile, o.keyFile = "svid.pem", "key.pem"
		}, "-svid, -key and -bundle"},
		// RM-079 (#116). All three look configured and are not.
		{"pseudonymous identity with no secret", func(o *serveOptions) {
			o.identitySecret = ""
		}, "-identity-mode / -identity-secret"},
		{"pseudonymous identity with a short secret", func(o *serveOptions) {
			o.identitySecret = "short"
		}, "-identity-mode / -identity-secret"},
		{"an identity mode that is neither", func(o *serveOptions) {
			o.identityMode = "anonymous"
		}, "-identity-mode / -identity-secret"},
		{"a secret in literal mode", func(o *serveOptions) {
			o.identityMode = string(identity.ModeLiteral)
		}, "-identity-mode / -identity-secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := base
			tc.patch(&o)
			problem := o.validate()
			if problem == "" {
				t.Fatal("accepted")
			}
			if !strings.Contains(problem, tc.want) {
				t.Errorf("refusal %q does not name %q", problem, tc.want)
			}
		})
	}

	// Literal identity, chosen deliberately and with no secret, is accepted.
	lit := base
	lit.identityMode, lit.identitySecret = string(identity.ModeLiteral), ""
	if problem := lit.validate(); problem != "" {
		t.Errorf("identity mode %s with no secret was refused: %s", identity.ModeLiteral, problem)
	}

	// All three together is the one credential the file source needs.
	o := base
	o.svidFile, o.keyFile, o.bundleFile = "svid.pem", "key.pem", "bundle.pem"
	if problem := o.validate(); problem != "" {
		t.Errorf("all three credential files together were refused: %s", problem)
	}
}

func TestEnvIntFallsBackOnAnythingUnreadable(t *testing.T) {
	const name = "INNSEGL_TEST_ENV_INT"
	for _, tc := range []struct {
		set  string
		want int
	}{
		{"", 7}, {"not a number", 7}, {"12", 12}, {"-3", -3},
	} {
		t.Setenv(name, tc.set)
		if got := envInt(name, 7); got != tc.want {
			t.Errorf("envInt(%q=%q) = %d, want %d", name, tc.set, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// MCP-058 — a bound tool nothing configured is refused at START-UP.
// ---------------------------------------------------------------------------

// TestMCP058ABoundToolNothingConfiguredIsRefusedAtStartUp.
//
// # The defect this is the guard for
//
// Three tools (#205, #206, #207) reached the shipped surface, were advertised
// on `tools/list`, were accepted by the transport — and answered
// INVARIANT_VIOLATION to every input, because nothing in this file ever called
// their Configure function. That is worse than an absent tool: `MissingTools()`
// reports it as present, so every report an operator can read says the surface
// is complete. Nobody noticed for three tools and two waves.
//
// The fix is not "wire those three". It is that the NEXT one cannot happen: a
// tool on a served surface that this process made no decision about stops the
// process, by name, before a listener opens.
//
// # Why the record is a by-product and not a list
//
// A hand-written list of tool names to check would be the same bug one layer
// up — a second place that has to be kept in step with the first, and that
// goes stale in exactly the way the tool surface just did. So `install` takes a
// Configure call's OWN two return values, which means a tool counts as
// configured precisely when its configuration was installed, and `withhold`
// records the opposite decision at the one place the deployment's opt-in is
// read. A tool nobody wrote either line for is in neither set, which is the
// state this refuses.
func TestMCP058ABoundToolNothingConfiguredIsRefusedAtStartUp(t *testing.T) {
	surface := "the MCP transport"

	t.Run("a wiring that decided nothing refuses every advertised tool by name", func(t *testing.T) {
		w := newToolWiring(newServeLog(io.Discard))

		undecided := w.undecided(mcp.ToolNames())
		if len(undecided) != len(mcp.ToolNames()) {
			t.Fatalf("undecided = %v, want all %d IP §4 tools", undecided, len(mcp.ToolNames()))
		}

		err := w.requireDecided(surface, mcp.ToolNames())
		if err == nil {
			t.Fatal("a wiring that configured nothing started a server advertising eight tools")
		}
		for _, name := range mcp.ToolNames() {
			if !strings.Contains(err.Error(), string(name)) {
				t.Errorf("the refusal does not name %s; an operator cannot act on it:\n%s", name, err)
			}
		}
		if !strings.Contains(err.Error(), surface) {
			t.Errorf("the refusal does not say which surface advertises them:\n%s", err)
		}
	})

	t.Run("a configured tool is decided", func(t *testing.T) {
		w := newToolWiring(newServeLog(io.Discard))
		restored := 0
		restore, err := w.install(mcp.ToolRecordEvent)(func() { restored++ }, nil)
		if err != nil {
			t.Fatalf("install: %v", err)
		}
		// The caller's own unwind still gets the Configure call's restore func,
		// unchanged: the record is a by-product of installing and never a
		// substitute for releasing what was installed.
		restore()
		if restored != 1 {
			t.Errorf("the restore func was not passed through: ran %d times, want 1", restored)
		}
		if got := w.undecided([]mcp.ToolName{mcp.ToolRecordEvent}); len(got) != 0 {
			t.Errorf("undecided = %v after configuring record_event", got)
		}
		if err := w.requireDecided(surface, []mcp.ToolName{mcp.ToolRecordEvent}); err != nil {
			t.Errorf("a surface of one configured tool was refused: %v", err)
		}
	})

	// ADR-0071: a deprecated tool has nothing to configure. It stays bound
	// and refuses every call, which is decided by the tool itself, and the
	// start-up log says so.
	t.Run("a deprecated tool is decided, and says so every start", func(t *testing.T) {
		var log bytes.Buffer
		w := newToolWiring(newServeLog(&log))
		deprecated := []mcp.ToolName{mcp.ToolDescribeWorkspace, mcp.ToolObserveSession}
		for _, name := range deprecated {
			w.deprecate(name)
		}
		if err := w.requireDecided(surface, deprecated); err != nil {
			t.Errorf("a deprecated tool stopped the server: %v", err)
		}
		for _, name := range deprecated {
			if !strings.Contains(log.String(), string(name)+" is deprecated") ||
				!strings.Contains(log.String(), "ADR-0071") {
				t.Errorf("deprecating %s was silent:\n%s", name, log.String())
			}
		}
	})

	t.Run("a configuration that FAILED is not a decision", func(t *testing.T) {
		w := newToolWiring(newServeLog(io.Discard))
		boom := errors.New("no body volume")
		if _, err := w.install(mcp.ToolObserveToolCall)(nil, boom); !errors.Is(err, boom) {
			t.Fatalf("install returned %v, want the Configure call's own error", err)
		}
		// A Configure call that refused installed nothing, so the tool is in
		// the state this whole case exists to refuse — not in the state a
		// bookkeeping bug would put it in.
		if got := w.undecided([]mcp.ToolName{mcp.ToolObserveToolCall}); len(got) != 1 {
			t.Fatalf("undecided = %v after a FAILED ConfigureObserveToolCall; a refused "+
				"configuration must not count as one", got)
		}
	})

	t.Run("a deliberately unconfigured tool is decided, and says so every start", func(t *testing.T) {
		var log bytes.Buffer
		w := newToolWiring(newServeLog(&log))
		w.withhold(mcp.ToolSignCommit, "-workspace is unset, so no commit can be signed")

		if got := w.undecided([]mcp.ToolName{mcp.ToolSignCommit}); len(got) != 0 {
			t.Errorf("undecided = %v; an operator who left a tool unconfigured decided that", got)
		}
		if err := w.requireDecided(surface, []mcp.ToolName{mcp.ToolSignCommit}); err != nil {
			t.Errorf("a deliberately unconfigured tool stopped the server: %v", err)
		}
		// ADR-0025's shape: turning a control off is an operator decision that
		// appears in the log every time the process starts.
		line := log.String()
		if !strings.Contains(line, string(mcp.ToolSignCommit)) || !strings.Contains(line, "NOT CONFIGURED") {
			t.Errorf("withholding a tool was silent:\n%s", line)
		}
	})

	t.Run("one undecided tool among seven decided ones is still a refusal", func(t *testing.T) {
		w := newToolWiring(newServeLog(io.Discard))
		for _, name := range mcp.ToolNames() {
			if name == mcp.ToolObserveSession {
				continue
			}
			if _, err := w.install(name)(func() {}, nil); err != nil {
				t.Fatalf("install %s: %v", name, err)
			}
		}
		err := w.requireDecided(surface, mcp.ToolNames())
		if err == nil {
			t.Fatal("a server advertising one unwired tool started")
		}
		if !strings.Contains(err.Error(), string(mcp.ToolObserveSession)) {
			t.Errorf("the refusal does not name the one tool at fault:\n%s", err)
		}
		for _, name := range mcp.ToolNames() {
			if name == mcp.ToolObserveSession {
				continue
			}
			if strings.Contains(err.Error(), string(name)) {
				t.Errorf("the refusal names %s, which IS wired:\n%s", name, err)
			}
		}
	})

	t.Run("a tool this surface does not advertise is not its problem", func(t *testing.T) {
		// #170 splits the surface across two listeners. Each is checked
		// against what IT advertises, or a deployment that moved the identity
		// lifecycle to its own listener would be refused for tools the other
		// one serves.
		w := newToolWiring(newServeLog(io.Discard))
		for _, name := range mcp.AgentTools() {
			if _, err := w.install(name)(func() {}, nil); err != nil {
				t.Fatalf("install %s: %v", name, err)
			}
		}
		if err := w.requireDecided(surface, mcp.AgentTools()); err != nil {
			t.Errorf("the agent-side listener was refused for tools it does not serve: %v", err)
		}
	})
}

// TestNoRestoreAdaptsAConfigureCallThatReturnsOnlyAnError.
//
// `ConfigureGetCredential` is the one of the eight that returns no restore
// func — it is the one tool that installs no package state a later
// configuration would have to put back. The adapter exists so the wiring has
// ONE way of recording a decision rather than two, and so the odd one out
// cannot be the one somebody forgets.
func TestNoRestoreAdaptsAConfigureCallThatReturnsOnlyAnError(t *testing.T) {
	restore, err := noRestore(nil)
	if err != nil {
		t.Fatalf("noRestore(nil) = %v", err)
	}
	if restore == nil {
		t.Fatal("noRestore returned a nil restore func; the unwind list would panic on it")
	}
	restore() // must be safe to call: the unwind list runs every closer it holds.

	boom := errors.New("no run directory")
	if _, err := noRestore(boom); !errors.Is(err, boom) {
		t.Errorf("noRestore(err) = %v, want the error it was given", err)
	}
}

// fakeRunSelectorMigrator answers MigrateRunSelectors from what the case set.
type fakeRunSelectorMigrator struct {
	migration spire.RunSelectorMigration
	err       error
	calls     int
	asked     []spire.Selector
}

func (f *fakeRunSelectorMigrator) MigrateRunSelectors(
	_ context.Context, want func(spire.RunRef) []spire.Selector,
) (spire.RunSelectorMigration, error) {
	f.calls++
	f.asked = want(spire.RunRef{AgentType: "a", TaskID: "t", RunID: "run-1"})
	return f.migration, f.err
}

// TestStartupRewritesLegacyRunSelectors — ADR-0053's migration step, as the
// server runs it: once, with the selector function register_agent registers
// with, logged either way, and never a reason to stop serving. A failed
// rewrite leaves the entries as they were before this change, which is no
// weaker than not running it; refusing to start would take signing down with
// it. So it is loud, and it does not stop the server.
func TestStartupRewritesLegacyRunSelectors(t *testing.T) {
	t.Run("a rewrite is logged with the runs it moved", func(t *testing.T) {
		var log bytes.Buffer
		f := &fakeRunSelectorMigrator{migration: spire.RunSelectorMigration{
			Rewritten: []string{"run-a", "run-b"}, Unchanged: 3,
		}}
		migrateRunSelectors(context.Background(), f, mcp.DefaultRegisterAgentSelectors, newServeLog(&log))

		if f.calls != 1 {
			t.Fatalf("MigrateRunSelectors called %d times, want 1", f.calls)
		}
		if len(f.asked) != 1 || f.asked[0] != spire.RunSelector("run-1") {
			t.Errorf("the rewrite targeted %v, not register_agent's own selectors", f.asked)
		}
		out := log.String()
		for _, want := range []string{"run-a", "run-b", "rewritten=2", "ADR-0053"} {
			if !strings.Contains(out, want) {
				t.Errorf("log does not carry %q:\n%s", want, out)
			}
		}
	})

	t.Run("a failure is loud and does not stop the server", func(t *testing.T) {
		var log bytes.Buffer
		f := &fakeRunSelectorMigrator{
			migration: spire.RunSelectorMigration{Rewritten: []string{"run-a"}},
			err:       errors.New("SPIRE unreachable"),
		}
		migrateRunSelectors(context.Background(), f, mcp.DefaultRegisterAgentSelectors, newServeLog(&log))

		out := log.String()
		for _, want := range []string{"level=ERROR", "SPIRE unreachable", "label", "run-a"} {
			if !strings.Contains(out, want) {
				t.Errorf("failure log does not carry %q:\n%s", want, out)
			}
		}
	})
}

// ADR-0079: the commit path's adoption evidence is the body volume and the
// ledger's own candidates, on a core with and without a workspace alike; with
// no body volume there is nothing to prove against and adoption is off.
func TestADR0079AdoptionEvidenceIsWiredWhereThereAreBodies(t *testing.T) {
	if got := newLedgerAdoption(serveOptions{}, nil, nil); got != nil {
		t.Errorf("no body volume = %#v, want no adoption", got)
	}
	got := newLedgerAdoption(serveOptions{observeBodyDir: "/bodies", abandonAfter: 3}, nil, nil)
	a, ok := got.(mcp.LedgerAdoption)
	if !ok {
		t.Fatalf("adoption = %T, want mcp.LedgerAdoption", got)
	}
	if a.Bodies != "/bodies" || a.AbandonAfter != 3 || a.Candidates == nil || a.Events == nil {
		t.Errorf("adoption = %+v, want the body volume, the horizon and the ledger as candidates and events", a)
	}
	if _, ok := got.(mcp.CommitPathAdoption); !ok {
		t.Error("the shipped adoption does not serve the commit path")
	}
}
