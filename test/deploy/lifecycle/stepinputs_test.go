// SPDX-License-Identifier: Apache-2.0

package lifecycle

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
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		deploytest.WriteFile(t, filepath.Join(dir, rel), content)
		if strings.HasSuffix(rel, ".sh") {
			if err := os.Chmod(filepath.Join(dir, rel), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("Makefile", recipeMakefile)
	write("scripts/run.sh", "#!/bin/sh\n. scripts/lib.sh\n\"$(dirname \"$0\")/sibling.sh\"\n# tested by scripts/run-selftest.sh; see deploy/compose/README.md\n  # like scripts/other.sh and other.sh, which this does not run\n")
	write("deploy/compose/README.md", "a page\n")
	write("scripts/lib.sh", "lib=1\nsettings=deploy/compose/.env\n")
	write("deploy/compose/.env", "A=1\n")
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
	same("a script only another target runs, which a comment names", "scripts/other.sh", "#!/bin/sh\necho other 2\n")
	same("a self-test a script names in a comment", "scripts/run-selftest.sh", "#!/bin/sh\necho test 2\n")
	same("a page a script names in a comment", "deploy/compose/README.md", "another page\n")
	// #770: a script that names the settings file reads a setting from it,
	// and a setting is an input where it lands, not as the file's bytes.
	same("the settings file a script of the step names", "deploy/compose/.env", "A=1\nB=2\n")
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
	differs("a script the recipe names", "scripts/run.sh", "#!/bin/sh\n. scripts/lib.sh\n\"$(dirname \"$0\")/sibling.sh\"\necho more\n# deploy/compose/README.md\n")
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

// OPS-225 (PROPOSED for doc 07's TC-OPS; ADR-0092 decisions 6 and 7).
//
// The state is kept one input a line, so an update says which input changed.
// And a step that ran makes the steps after it run only when it replaced a
// long-running container: a step whose containers are the ones that were
// there before changed nothing a later step stands on.
func TestOPS225AnUpdateNamesTheChangedInputAndFollowsOnlyAReplacedContainer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "steps")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const fp2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	put := func(name, content string) {
		t.Helper()
		deploytest.WriteFile(t, filepath.Join(dir, name), content)
	}
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(dir, name))
		return err == nil
	}

	// A finished run keeps its inputs, one a line.
	put("log.now", "aaa file deploy/compose/a.conf\nbbb script scripts/one.sh\nccc image innsegl:local\n")
	if out, rc := runStep(t, "record", dir, "log", fp, "settled"); rc != 0 {
		t.Fatalf("record: exit %d\n%s", rc, out)
	}
	if !exists("log.inputs") || exists("log.now") {
		t.Fatal("record did not keep the inputs of the run it recorded")
	}

	// The next update names what changed, and only that.
	put("log.now", "aaa file deploy/compose/a.conf\nXXX script scripts/one.sh\nccc image innsegl:local\nddd script scripts/new.sh\n")
	out, rc := runStep(t, "unchanged", dir, "log", fp2, "settled")
	if rc == 0 {
		t.Fatalf("a changed step was skipped:\n%s", out)
	}
	for _, want := range []string{"scripts/one.sh", "scripts/new.sh"} {
		if !strings.Contains(out, want) {
			t.Errorf("the update does not name the changed input %s:\n%s", want, out)
		}
	}
	for _, never := range []string{"a.conf", "innsegl:local"} {
		if strings.Contains(out, never) {
			t.Errorf("the update names %s, which did not change:\n%s", never, out)
		}
	}
	// With no kept inputs it still runs, and says the general thing.
	if err := os.Remove(filepath.Join(dir, "log.inputs")); err != nil {
		t.Fatal(err)
	}
	if out, rc := runStep(t, "unchanged", dir, "log", fp2, "settled"); rc == 0 || !strings.Contains(out, "changed") {
		t.Errorf("exit %d without kept inputs:\n%s", rc, out)
	}

	// `forget` keeps the containers that were there before the step ran;
	// `replaced` compares them with the ones there after.
	put("log.running.now", "rekor 111\ntrillian 222\n")
	if _, rc := runStep(t, "forget", dir, "log"); rc != 0 {
		t.Fatal("forget failed")
	}
	if !exists("log.running.before") {
		t.Fatal("forget did not keep the containers that were there before the step")
	}
	put("log.running.now", "rekor 111\ntrillian 222\n")
	if out, rc := runStep(t, "replaced", dir, "log"); rc == 0 {
		t.Errorf("the same containers were reported as replaced:\n%s", out)
	}
	put("log.running.now", "rekor 999\ntrillian 222\n")
	if _, rc := runStep(t, "replaced", dir, "log"); rc != 0 {
		t.Error("a replaced container was not reported")
	}
	// Not knowing is not the same as nothing replaced.
	if err := os.Remove(filepath.Join(dir, "log.running.before")); err != nil {
		t.Fatal(err)
	}
	if _, rc := runStep(t, "replaced", dir, "log"); rc != 0 {
		t.Error("with no record of the containers before, the step was reported as having replaced nothing")
	}
	if _, rc := runStep(t, "replaced", dir, "spire"); rc != 0 {
		t.Error("a step with no record at all was reported as having replaced nothing")
	}

	// The wrapper asks, and passes the two files on.
	mk := deploytest.ReadFile(t, filepath.Join(deploytest.RepoRoot(t), "Makefile"))
	for _, want := range []string{
		"INNSEGL_STATE_DETAIL=",
		"INNSEGL_STATE_RUNNING=",
		"scripts/update-step.sh replaced '$(UPDATE_STEPS_DIR)' $(1)",
	} {
		if !strings.Contains(mk, want) {
			t.Errorf("the Makefile's step wrapper has no %q", want)
		}
	}
	if strings.Contains(mk, "ran=1; scripts/update-step.sh forget") {
		t.Error("a step that runs still makes every later step run, whether or not it replaced anything")
	}
}

// OPS-226 (PROPOSED for doc 07's TC-OPS; ADR-0092 decision 8).
//
// MEASURED in an in-place rehearsal 2026-12-20: innsegl-backup mounted the
// whole scripts and runbooks directories and ran one file of each, so an
// edit to any script or any runbook page was a changed start-read input of
// the backup service. Every such update recreated it and ran the innsegl
// step.
//
// A service mounts the files of this checkout it reads, not the directory
// they are in.
func TestOPS226NoServiceMountsAWholeDirectoryOfScriptsOrRunbooks(t *testing.T) {
	root := deploytest.RepoRoot(t)
	files, err := filepath.Glob(filepath.Join(root, "deploy", "compose", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no compose files: %v", err)
	}
	for _, f := range files {
		for i, line := range strings.Split(deploytest.ReadFile(t, f), "\n") {
			entry := strings.TrimSpace(line)
			if !strings.HasPrefix(entry, "- ") {
				continue
			}
			source := strings.SplitN(strings.TrimPrefix(entry, "- "), ":", 2)[0]
			if source == "../../scripts" || source == "../../runbooks" || source == "../.." {
				t.Errorf("%s:%d mounts all of %s; mount the files the service reads", filepath.Base(f), i+1, source)
			}
		}
	}
	yml := deploytest.ReadFile(t, filepath.Join(root, "deploy", "compose", "innsegl.yml"))
	for _, want := range []string{
		"- ../../scripts/backup-ledger.sh:/innsegl/scripts/backup-ledger.sh:ro",
		"- ../../runbooks/verify-rebuilt-index.sh:/innsegl/runbooks/verify-rebuilt-index.sh:ro",
	} {
		if !strings.Contains(yml, want) {
			t.Errorf("innsegl-backup does not mount %q", want)
		}
	}
}
