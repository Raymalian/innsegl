// SPDX-License-Identifier: Apache-2.0

package lifecycle_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// OPS-224 (PROPOSED for doc 07's TC-OPS; ADR-0092).
//
// MEASURED on a deployment host 2026-12-20: an update whose commits changed
// the Makefile's deploy targets and four scripts no step runs ran all four
// steps, because every step counted the whole Makefile and the whole
// scripts directory as its inputs.
//
// A step's inputs from the Makefile and from scripts/ are now what the step
// runs: its own recipe as make renders it, the scripts that recipe names,
// and the scripts those name. `scripts/compose-up.py recipe <target>` prints
// that as one value. It needs make and no container runtime.

func recipeFixture(t *testing.T) (dir string, value func() string, valueErr func() (string, error)) {
	t.Helper()
	root := deploytest.RepoRoot(t)
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := deploytest.ReadFile(t, filepath.Join(root, "scripts", "compose-up.py"))
	if err := os.WriteFile(filepath.Join(dir, "scripts", "compose-up.py"), []byte(src), 0o755); err != nil {
		t.Fatal(err)
	}
	valueErr = func() (string, error) {
		cmd := exec.CommandContext(t.Context(), filepath.Join(dir, "scripts", "compose-up.py"), "recipe", "step-up")
		cmd.Dir = dir
		// The fixture's make must not inherit this test run's own make state.
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "MAKE") && !strings.HasPrefix(kv, "MFLAGS") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		out, err := cmd.Output()
		return strings.TrimSpace(string(out)), err
	}
	value = func() string {
		t.Helper()
		v, err := valueErr()
		if err != nil {
			t.Fatalf("compose-up.py recipe: %v", err)
		}
		if len(v) < 32 || strings.ContainsAny(v, " \n") {
			t.Fatalf("recipe printed %q, want one fingerprint", v)
		}
		return v
	}
	return dir, value, valueErr
}

const recipeMakefile = `deploy-gate:
	@scripts/gate.sh GATEWORD

shared:
ifndef INNSEGL_UPDATE_SHARED_DONE
	@scripts/shared.sh
endif

step-up: deploy-gate shared
	@scripts/run.sh STEPWORD
	$(MAKE) --no-print-directory helper

helper:
	@echo HELPERWORD

other-up:
	@scripts/other.sh OTHERWORD
`

func TestOPS224AStepsRecipeValueChangesOnlyWithWhatTheStepRuns(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("skipping OPS-224: no make on PATH")
	}
	dir, value, valueErr := recipeFixture(t)
	write := func(rel, content string) {
		t.Helper()
		deploytest.WriteFile(t, filepath.Join(dir, rel), content)
		if strings.HasSuffix(rel, ".sh") {
			if err := os.Chmod(filepath.Join(dir, rel), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("Makefile", recipeMakefile)
	write("scripts/run.sh", "#!/bin/sh\n. scripts/lib.sh\n\"$(dirname \"$0\")/sibling.sh\"\n# tested by scripts/run-selftest.sh\n")
	write("scripts/lib.sh", "lib=1\n")
	write("scripts/sibling.sh", "#!/bin/sh\necho sibling\n")
	write("scripts/run-selftest.sh", "#!/bin/sh\necho test 1\n")
	write("scripts/gate.sh", "#!/bin/sh\necho gate 1\n")
	write("scripts/shared.sh", "#!/bin/sh\necho shared 1\n")
	write("scripts/other.sh", "#!/bin/sh\necho other 1\n")

	base := value()
	if again := value(); again != base {
		t.Fatalf("two readings of an unchanged checkout differ: %s, %s", base, again)
	}

	same := func(what, rel, content string) {
		t.Helper()
		before := deploytest.ReadFile(t, filepath.Join(dir, rel))
		write(rel, content)
		if got := value(); got != base {
			t.Errorf("%s changed the step's value; the step does not run it", what)
		}
		write(rel, before)
	}
	differs := func(what, rel, content string) {
		t.Helper()
		before := deploytest.ReadFile(t, filepath.Join(dir, rel))
		write(rel, content)
		if got := value(); got == base {
			t.Errorf("%s left the step's value as it was; the step would be skipped on it", what)
		}
		write(rel, before)
		if got := value(); got != base {
			t.Fatalf("putting %s back did not put the value back", rel)
		}
	}

	// What the step does not run.
	same("another target's recipe", "Makefile", strings.Replace(recipeMakefile, "OTHERWORD", "CHANGED", 1))
	same("a script only another target runs", "scripts/other.sh", "#!/bin/sh\necho other 2\n")
	same("a self-test a script names in a comment", "scripts/run-selftest.sh", "#!/bin/sh\necho test 2\n")
	same("the deployment gate's recipe", "Makefile", strings.Replace(recipeMakefile, "GATEWORD", "CHANGED", 1))
	same("the deployment gate's script", "scripts/gate.sh", "#!/bin/sh\necho gate 2\n")
	same("the shared work the update does once, before the steps", "scripts/shared.sh", "#!/bin/sh\necho shared 2\n")
	write("scripts/new.sh", "#!/bin/sh\n")
	if got := value(); got != base {
		t.Error("a new file in scripts/ that nothing names changed the step's value")
	}

	// What it runs.
	differs("the step's own recipe", "Makefile", strings.Replace(recipeMakefile, "STEPWORD", "CHANGED", 1))
	differs("the recipe of a target the step runs through make", "Makefile", strings.Replace(recipeMakefile, "HELPERWORD", "CHANGED", 1))
	differs("a script the recipe names", "scripts/run.sh", "#!/bin/sh\n. scripts/lib.sh\n\"$(dirname \"$0\")/sibling.sh\"\necho more\n")
	differs("a script that script names by path", "scripts/lib.sh", "lib=2\n")
	differs("a script that script names beside itself", "scripts/sibling.sh", "#!/bin/sh\necho sibling 2\n")

	// A recipe that cannot be rendered has no value: the step runs.
	write("Makefile", "step-up:\n\t@echo ok\n$(error broken)\n")
	if v, err := valueErr(); err == nil {
		t.Errorf("a Makefile that does not parse still gave the value %q", v)
	}
}

// The Makefile hands each step's state its own `up` target, and no longer
// declares the whole Makefile and scripts directory for every step.
func TestOPS224EachStepsStateNamesItsOwnRecipe(t *testing.T) {
	mk := deploytest.ReadFile(t, filepath.Join(deploytest.RepoRoot(t), "Makefile"))
	for _, line := range strings.Split(mk, "\n") {
		if rest, ok := strings.CutPrefix(line, "UPDATE_STEP_READS :="); ok {
			for _, p := range strings.Fields(rest) {
				if p == "Makefile" || p == "scripts" {
					t.Errorf("UPDATE_STEP_READS still names %s for every step", p)
				}
			}
		}
	}
	for state, up := range map[string]string{
		"spire-services-state": "spire-services-up",
		"rekor-log-state":      "rekor-log-up",
		"fulcio-ca-state":      "fulcio-file-ca-up",
		"innsegl-here-state":   "innsegl-here-services",
	} {
		recipe := deploytest.MakeRecipe(t, mk+"\n\n", state)
		if !strings.Contains(recipe, "$(call UPDATE_STATE,"+up+")") {
			t.Errorf("%s does not ask for the state with %s's recipe", state, up)
		}
	}
}
