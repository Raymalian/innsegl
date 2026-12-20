// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// renderTarget is `make -n` of one target with the gate and the shared
// prerequisites left out, on a host whose compose .env is envBody.
func renderTarget(t *testing.T, target, envBody string, settings ...string) string {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skipf("make is not on PATH: %v", err)
	}
	env := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(env, []byte(envBody), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"-n", "--no-print-directory", "-o", "deploy-gate", "-o", "innsegl-trust-volumes",
		"COMPOSE_ENV_FILE=" + env}, settings...)
	cmd := exec.CommandContext(t.Context(), "make", append(args, target)...) // #nosec G204 -- fixed arguments
	cmd.Dir = deploytest.RepoRoot(t)
	cmd.Env = deploytest.StackEnv(t.TempDir(), "")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n %s: %v\n%s", target, err, out)
	}
	return string(out)
}

// OPS-227 (PROPOSED for doc 07's TC-OPS; issue #753).
//
// MEASURED 2026-12-20 on a host with CA key custody: the log step printed,
// twice an update, "Found orphan containers (innsegl-ca-custodian, ...)".
// It gave compose the Sigstore file without the custody overlay, so the
// custody services were containers of the project that no file it was given
// defined. The CA step, after it, passes both files.
//
// With custody on, the log step and its state name the files the CA step
// names. With it off, they name the Sigstore file alone.
func TestOPS227TheLogStepNamesTheCustodyOverlayWhenCustodyIsOn(t *testing.T) {
	const overlay = "-f deploy/compose/sigstore.keycustody.yml"
	for _, target := range []string{"rekor-log-up", "rekor-log-state"} {
		on := renderTarget(t, target, "INNSEGL_CA_CUSTODY=on\n")
		if !strings.Contains(on, overlay) {
			t.Errorf("%s with custody on does not name the custody overlay:\n%s", target, on)
		}
		off := renderTarget(t, target, "")
		if strings.Contains(off, overlay) {
			t.Errorf("%s with custody off names the custody overlay:\n%s", target, off)
		}
	}
}

// OPS-230 (PROPOSED for doc 07's TC-OPS).
//
// An update printed each step's whole compose command, a line of some 900
// characters of settings, before running it. The step's own output says what
// happened. The commands are printed with VERBOSE=1.
func TestOPS230AnUpdateDoesNotPrintItsStepsCommandsUnlessAsked(t *testing.T) {
	const marker = "RUN-A-STEP"
	// The command that runs a step, as against the one that asks its state.
	step := regexp.MustCompile(marker + `( -s)? --no-print-directory INNSEGL_UPDATE_SHARED_DONE=1`)
	count := func(settings ...string) (silent, loud int) {
		out := renderTarget(t, "update", "", append([]string{"UPDATE_SUBMAKE=" + marker}, settings...)...)
		for _, m := range step.FindAllStringSubmatch(out, -1) {
			if m[1] != "" {
				silent++
			} else {
				loud++
			}
		}
		if silent+loud != 4 {
			t.Fatalf("found %d step commands in the rendered update, want 4:\n%s", silent+loud, out)
		}
		return silent, loud
	}
	if _, loud := count(); loud != 0 {
		t.Errorf("%d of the four steps are run without -s", loud)
	}
	if silent, _ := count("VERBOSE=1"); silent != 0 {
		t.Errorf("VERBOSE=1 still silences %d of the four steps", silent)
	}
}
