// SPDX-License-Identifier: Apache-2.0

package custody

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// ---------------------------------------------------------------------------
// OPS-161 (PROPOSED) — `make update` is not "up to date" while a service it
// keeps is not running (#533).
//
// MEASURED on a live core: after `make ca-custody-reset` removed the store's
// containers, `make update` found the same commit and .env and a running core,
// printed "already up to date", and left the CA key store and its custodian
// down. With custody on, those two are part of what update keeps running.
// ---------------------------------------------------------------------------

// fakeDocker answers `ps` with the stack's base services and `inspect` as
// running for every container named in running.
func fakeDocker(t *testing.T, running ...string) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in\n" +
		"  ps) printf 'innsegl-spire-server\\ninnsegl-sigstore-rekor\\n' ;;\n" +
		"  inspect) for c in " + strings.Join(running, " ") + "; do\n" +
		"    [ \"$c\" = \"$4\" ] || continue\n" +
		"    case \"$3\" in '{{.State.Running}}') echo true ;; *) echo 'running restarting=false' ;; esac\n" +
		"    exit 0\n" +
		"  done; exit 1 ;;\n" +
		"  exec) case \"$3\" in printenv) echo https://ca.invalid ;; innsegl) echo \"called $4\" ;; esac ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runUpdate(t *testing.T, env, deployed, dockerDir string) string {
	t.Helper()
	return runUpdateWithSteps(t, env, deployed, dockerDir, t.TempDir())
}

// runUpdateWithSteps is runUpdate with the directory of the steps' records
// named, so a test can say which long-running containers the last update saw.
func runUpdateWithSteps(t *testing.T, env, deployed, dockerDir, steps string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "make", "-s", "--no-print-directory", "update",
		"COMPOSE_ENV_FILE="+env, "DEPLOYED_FILE="+deployed, "UPDATE_STEPS_DIR="+steps, "MAKE=true")
	cmd.Dir = deploytest.RepoRoot(t)
	base := deploytest.StackEnv(t.TempDir(), "live")
	var e []string
	for _, kv := range base {
		if strings.HasPrefix(kv, "PATH=") {
			kv = "PATH=" + dockerDir + string(os.PathListSeparator) + strings.TrimPrefix(kv, "PATH=")
		}
		e = append(e, kv)
	}
	cmd.Env = e
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make update: %v\n%s", err, out)
	}
	return string(out)
}

func TestOPS161UpdateIsNotUpToDateWhileTheCustodianIsDown(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skipf("make is not on PATH: %v", err)
	}
	dir := t.TempDir()
	env := filepath.Join(dir, ".env")
	if err := os.WriteFile(env, []byte("INNSEGL_CA_CUSTODY=on\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deployed := filepath.Join(dir, "deployed")
	if err := os.WriteFile(deployed, []byte(deploytest.UpdateMarker(t, env)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	all := fakeDocker(t, "innsegl-core", "innsegl-ca-store", "innsegl-ca-custodian")
	if out := runUpdate(t, env, deployed, all); !strings.Contains(out, "already up to date") {
		t.Fatalf("control: everything running and the same state should be up to date:\n%s", out)
	}
	down := fakeDocker(t, "innsegl-core", "innsegl-ca-store")
	if out := runUpdate(t, env, deployed, down); strings.Contains(out, "already up to date") {
		t.Fatalf("the custodian is down and update called it up to date:\n%s", out)
	}
}

// OPS-229 (PROPOSED for doc 07's TC-OPS).
//
// MEASURED in an in-place rehearsal 2026-12-20: with one SPIRE container
// removed and the commit and .env the deployed ones, `make update` printed
// "already up to date" and started nothing. It asked about the core, and
// with custody on about two more, by name. Every step records the
// long-running containers it left running; the update asks about each of
// those.
func TestOPS229UpdateIsNotUpToDateWhileAContainerAStepLeftRunningIsGone(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skipf("make is not on PATH: %v", err)
	}
	dir := t.TempDir()
	env := filepath.Join(dir, ".env")
	if err := os.WriteFile(env, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deployed := filepath.Join(dir, "deployed")
	if err := os.WriteFile(deployed, []byte(deploytest.UpdateMarker(t, env)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	steps := filepath.Join(dir, "steps")
	if err := os.MkdirAll(steps, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"spire.running.now": "spire-agent id-agent\nspire-oidc id-oidc\n",
		"log.running.now":   "rekor id-rekor\n",
	} {
		if err := os.WriteFile(filepath.Join(steps, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	all := fakeDocker(t, "innsegl-core", "id-agent", "id-oidc", "id-rekor")
	if out := runUpdateWithSteps(t, env, deployed, all, steps); !strings.Contains(out, "already up to date") {
		t.Fatalf("control: every recorded container is running and the state is the same:\n%s", out)
	}
	gone := fakeDocker(t, "innsegl-core", "id-agent", "id-rekor")
	out := runUpdateWithSteps(t, env, deployed, gone, steps)
	if strings.Contains(out, "already up to date") {
		t.Fatalf("a container the SPIRE step left running is gone and update called it up to date:\n%s", out)
	}
	if !strings.Contains(out, "spire-oidc") {
		t.Errorf("the update does not name the service that is not running:\n%s", out)
	}
}
