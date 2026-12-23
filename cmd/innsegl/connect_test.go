// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/client"
	"innsegl.dev/innsegl/internal/client/clienttest"
)

const connectTestBin = "/opt/innsegl/bin/innsegl"

// connectGolden is the whole managed settings file connect writes into an
// empty target: the route and the hooks, nothing that locks the machine
// down (RM-312).
const connectGolden = `{
  "env": {
    "INNSEGL_CORE_URL": "http://127.0.0.1:28195",
    "HTTPS_PROXY": "http://127.0.0.1:28195",
    "https_proxy": "http://127.0.0.1:28195",
    "HTTP_PROXY": "http://127.0.0.1:28195",
    "http_proxy": "http://127.0.0.1:28195",
    "NO_PROXY": "127.0.0.1,localhost,::1",
    "no_proxy": "127.0.0.1,localhost,::1",
    "NODE_EXTRA_CA_CERTS": "<home>/.innsegl/client/proxy-ca.pem",
    "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
    "OTEL_LOGS_EXPORTER": "otlp",
    "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
    "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:28195",
    "CLAUDE_CODE_USE_BEDROCK": "0",
    "CLAUDE_CODE_USE_VERTEX": "0",
    "CLAUDE_CODE_USE_FOUNDRY": "0"
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/opt/innsegl/bin/innsegl hook pre-tool-use"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/opt/innsegl/bin/innsegl hook post-tool-use"
          }
        ]
      }
    ],
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/opt/innsegl/bin/innsegl hook session"
          }
        ]
      }
    ],
    "UserPromptSubmit": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/opt/innsegl/bin/innsegl hook session"
          }
        ]
      }
    ],
    "SubagentStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/opt/innsegl/bin/innsegl hook session"
          }
        ]
      }
    ],
    "CwdChanged": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/opt/innsegl/bin/innsegl hook session"
          }
        ]
      }
    ],
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/opt/innsegl/bin/innsegl hook session"
          }
        ]
      }
    ],
    "SubagentStop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/opt/innsegl/bin/innsegl hook session"
          }
        ]
      }
    ]
  },
  "attribution": {
    "commit": ""
  }
}
`

type connectFixture struct {
	core     *clienttest.Core
	home     string
	settings string
	caFile   string
	calls    [][]string
	deps     connectDeps
	// asked counts the times disconnect asked for the person (CLI-045).
	asked int
}

func newConnectFixture(t *testing.T) *connectFixture {
	return newConnectFixtureWithRecoveryRoutes(t, true)
}

func newConnectFixtureWithoutRecoveryRoutes(t *testing.T) *connectFixture {
	return newConnectFixtureWithRecoveryRoutes(t, false)
}

func newConnectFixtureWithRecoveryRoutes(t *testing.T, recoveryRoutes bool) *connectFixture {
	t.Helper()
	core, err := clienttest.New()
	if err != nil {
		t.Fatal(err)
	}
	if recoveryRoutes {
		core.InstallRecoveryRoutes()
	}
	t.Cleanup(core.Close)
	// A short home, so the client socket under it can be bound (#600).
	f := &connectFixture{core: core, home: shortTempDir(t)}
	f.settings = filepath.Join(t.TempDir(), "managed-settings.json")
	f.caFile = filepath.Join(t.TempDir(), "core-ca.pem")
	if err := os.WriteFile(f.caFile, core.CAPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	f.deps = connectDeps{
		home:    f.home,
		binPath: func() (string, error) { return connectTestBin, nil },
		// connectTestBin stands for an installed copy no user can change
		// (#599); connectrelease_test.go tests the changeable kind.
		writable: func(string) string { return "" },
		goos:     "darwin",
		uid:      501,
		run: func(name string, args ...string) error {
			f.calls = append(f.calls, append([]string{name}, args...))
			return nil
		},
		now:      func() time.Time { return time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC) },
		hostname: func() (string, error) { return "dev-laptop", nil },
		// A harness that loads whatever it is given, unless a test says not.
		loadHarness: func(_ string, _ bool, debugFile string, ca string) error {
			return os.WriteFile(debugFile, []byte("[DEBUG] extraCertsPath="+ca+"\n"), 0o600)
		},
		// The CLI socket is the one under this test's own home: nothing
		// listens there, so --disconnect falls back to the fake core
		// directly; a test that wants a service starts one.
		// A person who confirms, unless a test says not (CLI-045).
		presence: func(string) error {
			f.asked++
			return nil
		},
	}
	return f
}

// connectServed enrols f with its own client service on a loopback port,
// as `innsegl connect --listen <addr> --no-service` and then the service
// would, with its CLI socket where the service puts it, and answers that
// service. wrap, when set, stands in front of the real handlers.
func (f *connectFixture) connectServed(t *testing.T, wrap func(http.Handler) http.Handler) *httptest.Server {
	t.Helper()
	svc := httptest.NewUnstartedServer(nil)
	if code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--no-service", "--listen", svc.Listener.Addr().String()); code != exitOK {
		t.Fatalf("connect: %s", stderr)
	}
	paths := client.ClientPaths(f.home)
	s, err := client.NewServer(paths, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	h, sh := s.Handler(), s.SocketHandler()
	if wrap != nil {
		h, sh = wrap(h), wrap(sh)
	}
	svc.Config.Handler = h
	svc.Start()
	t.Cleanup(svc.Close)
	serveClientSocket(t, client.SocketPath(paths), sh)
	return svc
}

func (f *connectFixture) connect(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := runConnect(context.Background(), args, &stdout, &stderr, f.deps)
	return code, stdout.String(), stderr.String()
}

func TestCLI015ReplaceStagesAndVerifiesBeforeSwitchingAndArchivesOldOutbox(t *testing.T) {
	f := newConnectFixture(t)
	if code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--no-service"); code != exitOK {
		t.Fatalf("initial connect: %s", stderr)
	}
	paths := client.ClientPaths(f.home)
	oldCore := readFile(t, paths.Core)
	oldCert := readFile(t, paths.Cert)
	if err := os.MkdirAll(paths.Outbox, 0o700); err != nil {
		t.Fatal(err)
	}
	outboxItem := filepath.Join(paths.Outbox, "pending.json")
	if err := os.WriteFile(outboxItem, []byte("pending"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Revoked, []byte("legacy refusal marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f.core.SetStatusRefused(true)
	f.core.ResetEnrolmentToken()
	code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--no-service", "--replace")
	if code == exitOK || !strings.Contains(stderr, "certificate") {
		t.Fatalf("replacement with refused candidate = %d: %s", code, stderr)
	}
	if got := readFile(t, paths.Core); !bytes.Equal(got, oldCore) {
		t.Fatal("a refused candidate replaced core.json")
	}
	if got := readFile(t, paths.Cert); !bytes.Equal(got, oldCert) {
		t.Fatal("a refused candidate replaced cert.pem")
	}
	if got := readFile(t, outboxItem); string(got) != "pending" {
		t.Fatalf("outbox item = %q, want preserved", got)
	}

	f.core.SetStatusRefused(false)
	f.core.ResetEnrolmentToken()
	code, stdout, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--no-service", "--replace")
	if code != exitOK {
		t.Fatalf("replacement = %d\n%s\n%s", code, stdout, stderr)
	}
	newCore := readFile(t, paths.Core)
	if bytes.Equal(newCore, oldCore) {
		t.Fatal("successful replacement kept the old core.json")
	}
	archives, err := filepath.Glob(filepath.Join(paths.Dir, "outbox-recovery-*"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("outbox recovery archives = %v, %v; want exactly one", archives, err)
	}
	if got := readFile(t, filepath.Join(archives[0], filepath.Base(outboxItem))); string(got) != "pending" {
		t.Fatalf("archived outbox item = %q, want preserved", got)
	}
	if _, err := os.Stat(paths.Outbox); !os.IsNotExist(err) {
		t.Fatalf("old outbox remained active under replacement identity: %v", err)
	}
	if !strings.Contains(stdout, "will not be replayed under the replacement identity") {
		t.Fatalf("replacement did not explain archived outbox handling: %s", stdout)
	}
	if _, err := os.Stat(paths.Revoked); !os.IsNotExist(err) {
		t.Fatalf("legacy refusal marker still exists: %v", err)
	}
}

func TestCLI015ReplaceWriteFailureKeepsOldEnrollmentOutboxAndDoesNotRevokeIt(t *testing.T) {
	f := newConnectFixture(t)
	if code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--no-service"); code != exitOK {
		t.Fatalf("initial connect: %s", stderr)
	}
	paths := client.ClientPaths(f.home)
	oldCore := readFile(t, paths.Core)
	oldCert := readFile(t, paths.Cert)
	if err := os.MkdirAll(paths.Outbox, 0o700); err != nil {
		t.Fatal(err)
	}
	item := filepath.Join(paths.Outbox, "00000000000000000001.exchange")
	if err := os.WriteFile(item, []byte("old signed entry"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.core.ResetEnrolmentToken()
	f.deps.writeEnrolment = func(client.Paths, *client.Enrolment, string) error {
		return errors.New("simulated disk failure")
	}
	code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--no-service", "--replace")
	if code == exitOK || !strings.Contains(stderr, "simulated disk failure") {
		t.Fatalf("replacement = %d: %s", code, stderr)
	}
	if got := readFile(t, paths.Core); !bytes.Equal(got, oldCore) {
		t.Fatal("write failure changed core.json")
	}
	if got := readFile(t, paths.Cert); !bytes.Equal(got, oldCert) {
		t.Fatal("write failure changed cert.pem")
	}
	if got := readFile(t, item); string(got) != "old signed entry" {
		t.Fatalf("write failure changed pending outbox record: %q", got)
	}
	for _, call := range f.core.Calls() {
		if strings.Contains(call, client.DisconnectPath) {
			t.Fatalf("prior installation was revoked before credential commit: %v", f.core.Calls())
		}
	}
}

func TestCLI045DisconnectPreflightsManagedSettingsBeforeChangingAnything(t *testing.T) {
	f := newConnectFixture(t)
	if code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--no-service"); code != exitOK {
		t.Fatalf("initial connect: %s", stderr)
	}
	paths := client.ClientPaths(f.home)
	settingsBefore := readFile(t, f.settings)
	coreCallsBefore := len(f.core.Calls())
	f.deps.settingsWritable = func(_ string, _ client.SettingsConfig, install bool) error {
		if install {
			t.Fatal("disconnect requested an install preflight")
		}
		return &client.NotWritableError{Path: f.settings, Staged: "/tmp/staged-settings", Command: "sudo install staged-settings"}
	}
	code, _, stderr := f.connect("--disconnect", "--managed-settings", f.settings, "--no-service")
	if code == exitOK || !strings.Contains(stderr, "sudo install staged-settings") {
		t.Fatalf("disconnect = %d: %s", code, stderr)
	}
	if got := readFile(t, f.settings); !bytes.Equal(got, settingsBefore) {
		t.Fatal("disconnect changed managed settings before the administrator installed the staged file")
	}
	if _, err := os.Stat(paths.Core); err != nil {
		t.Fatalf("disconnect removed core.json after the settings preflight failed: %v", err)
	}
	if got := len(f.core.Calls()); got != coreCallsBefore {
		t.Fatalf("disconnect contacted the core before settings were writable: calls %d -> %d", coreCallsBefore, got)
	}
}

// assertNothingWritten checks that a refused connect left no client state,
// no managed settings and no service behind.
func (f *connectFixture) assertNothingWritten(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(f.home, ".innsegl", "client")); !os.IsNotExist(err) {
		t.Error("~/.innsegl/client was created")
	}
	if _, err := os.Stat(f.settings); !os.IsNotExist(err) {
		t.Error("managed settings were written")
	}
	if len(f.calls) != 0 {
		t.Errorf("service commands ran: %v", f.calls)
	}
	if _, err := os.Stat(filepath.Join(f.home, "Library")); !os.IsNotExist(err) {
		t.Error("a LaunchAgent was written")
	}
}

func TestCLI015ConnectEnrolsWritesFilesSettingsAndService(t *testing.T) {
	f := newConnectFixture(t)
	repo := t.TempDir()
	if out, err := exec.CommandContext(context.Background(), "git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	code, stdout, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, repo)
	if code != exitOK {
		t.Fatalf("connect = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}

	dir := filepath.Join(f.home, ".innsegl", "client")
	// RM-357: the machine key is the Secure Enclave's handle (key.se) on a
	// Mac, a file (key.pem) elsewhere; one or the other, never both.
	keyFile := "key.pem"
	if _, err := os.Stat(filepath.Join(dir, "key.se")); err == nil {
		keyFile = "key.se"
		if _, err := os.Stat(filepath.Join(dir, "key.pem")); err == nil {
			t.Error("both key.se and key.pem were written")
		}
	}
	if !strings.Contains(stdout, "the machine key is") {
		t.Errorf("connect does not say where the machine key is:\n%s", stdout)
	}
	for name, mode := range map[string]os.FileMode{
		// #597 (CLI-040): every file the client keeps is private to its user.
		keyFile: 0o600, "cert.pem": 0o600, "bundle.pem": 0o600, "gateway-ca.pem": 0o600, "core.json": 0o600,
	} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if st.Mode().Perm() != mode {
			t.Errorf("%s mode %o, want %o", name, st.Mode().Perm(), mode)
		}
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("client dir mode: %v %v", st, err)
	}
	ca := readFile(t, filepath.Join(dir, "gateway-ca.pem"))
	if !bytes.Equal(ca, f.core.CAPEM) {
		t.Error("gateway-ca.pem is not the core's CA")
	}
	cfg, err := client.ReadCoreConfig(client.ClientPaths(f.home))
	if err != nil || cfg.CoreURL != f.core.URL() || cfg.InstallationID != f.core.EnrolledID() {
		t.Errorf("core.json = %+v, %v", cfg, err)
	}
	if !reflect.DeepEqual(f.core.Names(), []string{"dev-laptop"}) {
		t.Errorf("enrolled names = %v, want the hostname", f.core.Names())
	}

	got := readFile(t, f.settings)
	want := strings.ReplaceAll(connectGolden, "<home>", f.home)
	if string(got) != want {
		t.Fatalf("managed settings differ\n--- got\n%s\n--- want\n%s", got, want)
	}

	plist := filepath.Join(f.home, "Library", "LaunchAgents", "dev.innsegl.client.plist")
	text, err := os.ReadFile(plist)
	if err != nil || !strings.Contains(string(text), "<string>"+connectTestBin+"</string>") {
		t.Fatalf("plist: %v\n%s", err, text)
	}
	wantCalls := [][]string{
		{"launchctl", "bootout", "gui/501/dev.innsegl.client"},
		{"launchctl", "bootstrap", "gui/501", plist},
	}
	if !reflect.DeepEqual(f.calls, wantCalls) {
		t.Errorf("service calls = %v, want %v", f.calls, wantCalls)
	}

	hook := filepath.Join(repo, ".git", "hooks", "prepare-commit-msg")
	if text, err := os.ReadFile(hook); err != nil || !strings.Contains(string(text), linkHookMarker) {
		t.Errorf("the repository was not linked: %v", err)
	}

	// A second connect refuses rather than enrol over the first.
	code, _, stderr = f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile, "--managed-settings", f.settings)
	if code == exitOK || !strings.Contains(stderr, "already connected") {
		t.Fatalf("second connect = %d: %s", code, stderr)
	}
}

func TestCLI015ConnectByFingerprint(t *testing.T) {
	f := newConnectFixture(t)
	code, stdout, stderr := f.connect(f.core.URL(), "--token", clienttest.Token,
		"--ca-fingerprint", f.core.Fingerprint(), "--name", "ci-runner", "--managed-settings", f.settings, "--no-service")
	if code != exitOK {
		t.Fatalf("connect = %d\n%s\n%s", code, stdout, stderr)
	}
	ca := readFile(t, filepath.Join(f.home, ".innsegl", "client", "gateway-ca.pem"))
	if !bytes.Equal(ca, f.core.CAPEM) {
		t.Error("the fetched CA is not the core's")
	}
	if !reflect.DeepEqual(f.core.Names(), []string{"ci-runner"}) {
		t.Errorf("names = %v", f.core.Names())
	}
	if len(f.calls) != 0 {
		t.Errorf("--no-service ran service commands: %v", f.calls)
	}
}

func TestCLI015ConnectRefusesWithoutATrustAnchor(t *testing.T) {
	f := newConnectFixture(t)
	code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--managed-settings", f.settings)
	if code != exitUsage || !strings.Contains(stderr, "--ca") || !strings.Contains(stderr, "--ca-fingerprint") {
		t.Fatalf("connect = %d: %s", code, stderr)
	}
	if n, _ := f.core.Counts(); n != 0 {
		t.Fatal("the token was sent without a trust anchor")
	}
	f.assertNothingWritten(t)
}

func TestCLI015ConnectRefusesAFingerprintMismatch(t *testing.T) {
	f := newConnectFixture(t)
	code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token,
		"--ca-fingerprint", "sha256:"+strings.Repeat("00", 32), "--managed-settings", f.settings)
	if code == exitOK || !strings.Contains(stderr, "fingerprint") {
		t.Fatalf("connect = %d: %s", code, stderr)
	}
	if n, _ := f.core.Counts(); n != 0 {
		t.Fatal("the token was sent to a core whose CA did not match")
	}
	f.assertNothingWritten(t)
}

func TestCLI015ConnectEnrol401WritesNothing(t *testing.T) {
	f := newConnectFixture(t)
	bad := "ie_ffffffffffffffff_" + strings.Repeat("f", 64)
	code, _, stderr := f.connect(f.core.URL(), "--token", bad, "--ca", f.caFile, "--managed-settings", f.settings)
	if code == exitOK || !strings.Contains(stderr, "refused the enrolment token") {
		t.Fatalf("connect = %d: %s", code, stderr)
	}
	f.assertNothingWritten(t)
}

func TestCLI015ConnectReportsAnOutageAsRetryableAndWritesNothing(t *testing.T) {
	f := newConnectFixture(t)
	f.core.SetUnavailable(true)
	code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile, "--managed-settings", f.settings)
	if code == exitOK || !strings.Contains(stderr, "tried again") || !strings.Contains(stderr, "Nothing was written") {
		t.Fatalf("connect = %d: %s", code, stderr)
	}
	f.assertNothingWritten(t)
}

func TestCLI015ConnectRefusesAMalformedToken(t *testing.T) {
	f := newConnectFixture(t)
	code, _, stderr := f.connect(f.core.URL(), "--token", "not-a-token", "--ca", f.caFile, "--managed-settings", f.settings)
	if code != exitUsage || !strings.Contains(stderr, "token") {
		t.Fatalf("connect = %d: %s", code, stderr)
	}
	f.assertNothingWritten(t)
}

func TestCLI015ConnectRefusesANonLoopbackListen(t *testing.T) {
	f := newConnectFixture(t)
	code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--listen", "0.0.0.0:28195")
	if code != exitUsage || !strings.Contains(stderr, "loopback") {
		t.Fatalf("connect = %d: %s", code, stderr)
	}
	f.assertNothingWritten(t)
}

func TestCLI015ConnectStopsBeforeEnrolmentWhenSettingsAreNotWritable(t *testing.T) {
	f := newConnectFixture(t)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.settings = filepath.Join(blocker, "managed-settings.json")
	code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile, "--managed-settings", f.settings)
	if code == exitOK || !strings.Contains(stderr, "sudo sh -c ") || !strings.Contains(stderr, "install -m 0644") {
		t.Fatalf("connect = %d: %s", code, stderr)
	}
	if n, _ := f.core.Counts(); n != 0 {
		t.Fatal("the token was spent although the settings could not be written")
	}
	if _, err := os.Stat(filepath.Join(f.home, ".innsegl", "client")); !os.IsNotExist(err) {
		t.Error("client state was written")
	}
}

func TestENF009ConnectPauseResumeDisconnect(t *testing.T) {
	f := newConnectFixture(t)
	operator := "{\n  \"model\": \"opus\",\n  \"env\": {\n    \"MY_VAR\": \"kept\"\n  }\n}\n"
	if err := os.WriteFile(f.settings, []byte(operator), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile, "--managed-settings", f.settings); code != exitOK {
		t.Fatalf("connect: %s", stderr)
	}
	installed := readFile(t, f.settings)

	if code, _, stderr := f.connect("--pause", "--managed-settings", f.settings); code != exitOK {
		t.Fatalf("pause: %s", stderr)
	}
	if paused := readFile(t, f.settings+".paused"); !bytes.Equal(paused, installed) {
		t.Fatal("pause changed the bytes")
	}
	if code, _, stderr := f.connect("--resume", "--managed-settings", f.settings); code != exitOK {
		t.Fatalf("resume: %s", stderr)
	}
	if resumed := readFile(t, f.settings); !bytes.Equal(resumed, installed) {
		t.Fatal("resume did not restore the same bytes")
	}

	f.calls = nil
	if code, _, stderr := f.connect("--disconnect", "--managed-settings", f.settings); code != exitOK {
		t.Fatalf("disconnect: %s", stderr)
	}
	if got := readFile(t, f.settings); string(got) != operator {
		t.Fatalf("disconnect left\n%s\nwant the operator's own file\n%s", got, operator)
	}
	if _, err := os.Stat(filepath.Join(f.home, ".innsegl", "client")); !os.IsNotExist(err) {
		t.Error("~/.innsegl/client survived disconnect")
	}
	if _, err := os.Stat(filepath.Join(f.home, "Library", "LaunchAgents", "dev.innsegl.client.plist")); !os.IsNotExist(err) {
		t.Error("the LaunchAgent survived disconnect")
	}
	if !reflect.DeepEqual(f.calls, [][]string{{"launchctl", "bootout", "gui/501/dev.innsegl.client"}}) {
		t.Errorf("disconnect service calls = %v", f.calls)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// #490: --disconnect revokes the installation on the core, over the
// machine's own certificate, before it deletes the key.
func TestConnectDisconnectRevokesTheInstallationOnTheCore(t *testing.T) {
	f := newConnectFixtureWithoutRecoveryRoutes(t)
	f.core.Mux.HandleFunc(coreStatusPath, func(w http.ResponseWriter, _ *http.Request) {
		writeCoreJSON(w, http.StatusOK, coreStatus{Version: "clienttest"})
	})
	revoked := make(chan string, 1)
	f.core.Mux.HandleFunc(coreDisconnectPath, func(w http.ResponseWriter, r *http.Request) {
		name := ""
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			name = r.TLS.PeerCertificates[0].URIs[0].String()
		}
		revoked <- name
		w.WriteHeader(http.StatusNoContent)
	})
	if code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile, "--managed-settings", f.settings); code != exitOK {
		t.Fatalf("connect: %s", stderr)
	}
	code, stdout, stderr := f.connect("--disconnect", "--managed-settings", f.settings)
	if code != exitOK {
		t.Fatalf("disconnect: %s", stderr)
	}
	select {
	case name := <-revoked:
		if name == "" {
			t.Fatal("the core was asked to revoke without the machine's certificate")
		}
	default:
		t.Fatal("disconnect did not revoke the installation on the core")
	}
	if !strings.Contains(stdout, "revoked on the core") {
		t.Errorf("stdout does not say the installation was revoked:\n%s", stdout)
	}
}

// CLI-020 (PROPOSED for doc 07) — the CLI's calls to the core go through the
// client service on its CLI socket, not by dialling the core: --disconnect's
// revocation arrives at the core over the service's connection, under the
// pass-through route.
func TestCLI020DisconnectRevokesThroughTheClientService(t *testing.T) {
	f := newConnectFixtureWithoutRecoveryRoutes(t)
	f.core.InstallStatusRoute()
	revoked := make(chan struct{}, 1)
	f.core.Mux.HandleFunc(coreDisconnectPath, func(w http.ResponseWriter, _ *http.Request) {
		revoked <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	})
	var passed []string
	f.connectServed(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			passed = append(passed, r.Method+" "+r.URL.Path)
			h.ServeHTTP(w, r)
		})
	})
	if code, stdout, stderr := f.connect("--disconnect", "--managed-settings", f.settings); code != exitOK ||
		!strings.Contains(stdout, "revoked on the core") {
		t.Fatalf("disconnect: exit %d\n%s%s", code, stdout, stderr)
	}
	if len(revoked) != 1 || len(passed) != 1 || passed[0] != "POST "+client.CorePassPrefix+coreDisconnectPath {
		t.Fatalf("revocations %d; through the service: %v", len(revoked), passed)
	}
}

// When the core cannot be reached, --disconnect still removes this machine's
// files, and says the installation is still active and where to revoke it.
func TestConnectDisconnectSaysSoWhenTheCoreCannotRevoke(t *testing.T) {
	f := newConnectFixture(t)
	if code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile, "--managed-settings", f.settings); code != exitOK {
		t.Fatalf("connect: %s", stderr)
	}
	f.core.Stop()
	code, _, stderr := f.connect("--disconnect", "--managed-settings", f.settings)
	if code != exitOK {
		t.Fatalf("disconnect: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(f.home, ".innsegl", "client")); !os.IsNotExist(err) {
		t.Error("~/.innsegl/client survived disconnect")
	}
	if !strings.Contains(stderr, "still active on the core") || !strings.Contains(stderr, "Account page") {
		t.Errorf("stderr does not say the installation is still active and where to revoke it:\n%s", stderr)
	}
}

// EGR-001. --egress-control, moved from install.sh: with --hardened, the sandbox's
// network is locked to the hosts in the file (one per line, # comments and
// blank lines ignored). Without --hardened it is refused.
func TestEGR001ConnectEgressControlLocksTheSandboxNetwork(t *testing.T) {
	f := newConnectFixture(t)
	list := filepath.Join(t.TempDir(), "allow.txt")
	if err := os.WriteFile(list, []byte("# build hosts\nproxy.golang.org\n\nregistry.npmjs.org\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--egress-control", list); code == exitOK {
		t.Fatal("--egress-control without --hardened was accepted")
	}
	if code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile,
		"--managed-settings", f.settings, "--hardened", "--egress-control", list); code != exitOK {
		t.Fatalf("connect: %s", stderr)
	}
	got := string(readFile(t, f.settings))
	for _, want := range []string{`"strictAllowlist": true`, `"proxy.golang.org"`, `"registry.npmjs.org"`} {
		if !strings.Contains(got, want) {
			t.Errorf("managed settings lack %s:\n%s", want, got)
		}
	}
}

// ENF-006, moved from install.sh: after writing the managed settings,
// connect asks Claude Code to load them. It drops a whole file, silently,
// when one value has the wrong type, so a file it did not load is a failed
// connect that names the file. No Claude Code installed: it says the check
// could not run.
func TestENF006ConnectChecksTheHarnessLoadedTheSettings(t *testing.T) {
	t.Run("loaded", func(t *testing.T) {
		f := newConnectFixture(t)
		code, stdout, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile, "--managed-settings", f.settings)
		if code != exitOK || !strings.Contains(stdout, "Claude Code loaded "+f.settings) {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
	})
	t.Run("discarded", func(t *testing.T) {
		f := newConnectFixture(t)
		f.deps.loadHarness = func(_ string, _ bool, debugFile string, _ string) error {
			return os.WriteFile(debugFile, []byte("[DEBUG] settings: invalid value\n"), 0o600)
		}
		code, _, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile, "--managed-settings", f.settings)
		if code == exitOK || !strings.Contains(stderr, "did NOT load "+f.settings) {
			t.Fatalf("exit %d, stderr:\n%s", code, stderr)
		}
	})
	t.Run("no harness", func(t *testing.T) {
		f := newConnectFixture(t)
		f.deps.loadHarness = func(string, bool, string, string) error { return errNoHarness }
		code, stdout, stderr := f.connect(f.core.URL(), "--token", clienttest.Token, "--ca", f.caFile, "--managed-settings", f.settings)
		if code != exitOK || !strings.Contains(stdout, "could not be checked") {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
	})
}
