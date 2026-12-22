// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"innsegl.dev/innsegl/internal/dockertest"
	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// ---------------------------------------------------------------------------
// OPS-216 to OPS-219 (PROPOSED for doc 07's TC-OPS) — an update runs a step
// only when what that step reads has changed (ADR-0088).
//
// MEASURED on a deployment host 2026-12-19: an update in which no long-running
// service was recreated still started eight one-shot containers again, ran the
// image step twice and the trust-volume check three times.
//
//	OPS-216: `scripts/compose-up.py ... state` names a step's inputs in one
//	  value. It is the same until something the step reads changes: its
//	  rendered definition, a path it declares, a path of the checkout a
//	  service mounts, an image it runs, a volume a service reads at start. It says `unsettled` when a long-running service
//	  is not running or not healthy.
//	OPS-217: `scripts/update-step.sh` skips only on an equal recorded value
//	  and a settled step, and records nothing it could not skip on later.
//	OPS-218: the update does the shared work once, and wraps each step.
//	OPS-219: the paths the Makefile declares for every step are there, and
//	  each step's state target is the step's own compose command.
// ---------------------------------------------------------------------------

func stepState(t *testing.T, env []string, file string, args ...string) (fingerprint, settled string) {
	t.Helper()
	root := deploytest.RepoRoot(t)
	full := append([]string{"-f", file, "state"}, args...)
	cmd := exec.CommandContext(t.Context(), filepath.Join(root, "scripts", "compose-up.py"), full...)
	cmd.Env = append(os.Environ(), env...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("compose-up.py state: %v\n%s", err, stderr.String())
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) != 2 {
		t.Fatalf("state printed %q, want `<fingerprint> settled|unsettled`", out)
	}
	if len(fields[0]) < 32 {
		t.Fatalf("the fingerprint %q is too short to be one", fields[0])
	}
	return fields[0], fields[1]
}

func TestOPS216AStepsStateChangesOnlyWithWhatItReads(t *testing.T) {
	ctx := t.Context()
	if err := dockertest.Usable(ctx); err != nil {
		skip, failure := dockertest.StartupOutcome(err)
		if failure != "" {
			t.Fatal(failure)
		}
		t.Skipf("skipping OPS-216: %s", skip)
	}
	root := deploytest.RepoRoot(t)
	dir := t.TempDir()
	project := deploytest.UniqueName(t, "ops216")
	image := project + "-image:test"
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	docker("pull", "-q", opsInputsImage)
	docker("tag", opsInputsImage, image)
	t.Cleanup(func() {
		if out, err := exec.CommandContext(context.Background(), "docker", "rmi", "-f", image).CombinedOutput(); err != nil {
			t.Logf("removing %s: %v\n%s", image, err, out)
		}
	})

	// A directory inside this checkout that the one-shot mounts, as
	// innsegl-db-init mounts migrations/. It is under .innsegl/, which git
	// ignores.
	mounted, err := os.MkdirTemp(filepath.Join(root, ".innsegl"), "ops216-")
	if err != nil {
		if mkErr := os.MkdirAll(filepath.Join(root, ".innsegl"), 0o700); mkErr != nil {
			t.Fatal(mkErr)
		}
		if mounted, err = os.MkdirTemp(filepath.Join(root, ".innsegl"), "ops216-"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(mounted); err != nil {
			t.Logf("removing %s: %v", mounted, err)
		}
	})
	deploytest.WriteFile(t, filepath.Join(mounted, "0001.sql"), "one\n")

	// writer renders a volume the reader reads at start. sick has a health
	// check the test controls. other is long-running and outside `reader`'s
	// closure.
	compose := fmt.Sprintf(`name: %[1]s
services:
  writer:
    image: %[2]s
    restart: "no"
    network_mode: none
    command: ["sh", "-c", "printf '%%s' \"$$CONTENT\" > /out/key"]
    environment:
      CONTENT: ${CONTENT:-one}
    volumes:
      - rendered:/out
      - %[4]s:/mounted:ro
  reader:
    image: %[2]s
    restart: unless-stopped
    network_mode: none
    depends_on:
      writer:
        condition: service_completed_successfully
    command: ["sleep", "3600"]
    labels:
      dev.innsegl.inputs: ${INNSEGL_INPUTS_READER:-}
      dev.innsegl.note: ${NOTE:-none}
    volumes:
      - rendered:/in:ro
  sick:
    image: %[2]s
    restart: unless-stopped
    network_mode: none
    command: ["sleep", "3600"]
    healthcheck:
      test: ["CMD", "test", "-f", "/well"]
      interval: 1s
      retries: 1
      start_period: 0s
  other:
    image: %[3]s
    restart: unless-stopped
    network_mode: none
    command: ["sleep", "3600"]
volumes:
  rendered: {}
`, project, image, opsInputsImage, mounted)
	file := filepath.Join(dir, "compose.yml")
	deploytest.WriteFile(t, file, compose)
	reads := filepath.Join(dir, "reads")
	if err := os.MkdirAll(reads, 0o700); err != nil {
		t.Fatal(err)
	}
	deploytest.WriteFile(t, filepath.Join(reads, "tool.sh"), "one\n")
	t.Cleanup(func() {
		if out, err := exec.CommandContext(context.Background(), "docker", "compose", "-f", file, "down", "-v", "--remove-orphans").CombinedOutput(); err != nil {
			t.Logf("removing the test project %s: %v\n%s", project, err, out)
		}
	})
	up := func(services ...string) {
		t.Helper()
		args := append([]string{"-f", file, "up", "-d", "--no-build"}, services...)
		cmd := exec.CommandContext(ctx, filepath.Join(root, "scripts", "compose-up.py"), args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("compose-up.py up: %v\n%s", err, out)
		}
	}
	state := func(env ...string) (string, string) {
		t.Helper()
		return stepState(t, env, file, "--reads", reads, "reader")
	}

	up("reader")
	base, settled := state()
	if settled != "settled" {
		t.Fatalf("the reader runs and the step says %q", settled)
	}
	if again, _ := state(); again != base {
		t.Fatalf("nothing changed and the fingerprint moved: %s then %s", base, again)
	}

	// The rendered definition.
	if got, _ := state("NOTE=changed"); got == base {
		t.Error("a setting that changes the reader's definition left the fingerprint as it was")
	}
	// A setting no service of the step reads.
	if got, _ := state("UNRELATED=1"); got != base {
		t.Error("a setting the step does not read moved the fingerprint")
	}
	// The settings file under a declared path is not an input by its bytes
	// (#770): a setting reaches a step through the definition compose
	// renders, which the two cases above are about. Hashed as a file, one new
	// line in it ran every step, and a reordered line ran them again.
	deploytest.WriteFile(t, filepath.Join(reads, ".env"), "NOTE=none\n")
	if got, _ := state(); got != base {
		t.Error("a settings file under a declared path moved the fingerprint by being there")
	}
	deploytest.WriteFile(t, filepath.Join(reads, ".env"), "UNRELATED=1\nNOTE=none\n")
	if got, _ := state(); got != base {
		t.Error("a line added to the settings file, which no service of the step reads, moved the fingerprint")
	}
	// A declared path.
	deploytest.WriteFile(t, filepath.Join(reads, "tool.sh"), "two\n")
	if got, _ := state(); got == base {
		t.Error("a changed file under a declared path left the fingerprint as it was")
	}
	deploytest.WriteFile(t, filepath.Join(reads, "tool.sh"), "one\n")
	if got, _ := state(); got != base {
		t.Fatal("putting the declared file back did not put the fingerprint back")
	}
	// A page beside the configuration is not an input (ADR-0092).
	deploytest.WriteFile(t, filepath.Join(reads, "README.md"), "a page\n")
	if got, _ := state(); got != base {
		t.Error("a Markdown file under a declared path moved the fingerprint")
	}
	// A path of this checkout that a one-shot of the step mounts.
	deploytest.WriteFile(t, filepath.Join(mounted, "0002.sql"), "two\n")
	if got, _ := state(); got == base {
		t.Error("a new file under a mounted checkout path left the fingerprint as it was — a migration would not be applied")
	}
	if err := os.Remove(filepath.Join(mounted, "0002.sql")); err != nil {
		t.Fatal(err)
	}
	if got, _ := state(); got != base {
		t.Fatal("removing the new file did not put the fingerprint back")
	}
	// A volume the reader reads at start, rewritten behind the update's back.
	docker("run", "--rm", "--network", "none", "-v", project+"_rendered:/out", opsInputsImage,
		"sh", "-c", "printf two > /out/key")
	if got, _ := state(); got == base {
		t.Error("a rewritten start-read volume left the fingerprint as it was")
	}
	docker("run", "--rm", "--network", "none", "-v", project+"_rendered:/out", opsInputsImage,
		"sh", "-c", "printf one > /out/key")
	if got, _ := state(); got != base {
		t.Fatal("putting the volume back did not put the fingerprint back")
	}
	// The image a service runs: the same name, another image.
	other := filepath.Join(dir, "Dockerfile")
	deploytest.WriteFile(t, other, "FROM "+opsInputsImage+"\nLABEL dev.innsegl.test=ops216\n")
	docker("build", "-q", "-t", image, "-f", other, dir)
	if got, _ := state(); got == base {
		t.Error("the image name now points at another image and the fingerprint is as it was")
	}
	docker("tag", opsInputsImage, image)

	// Settled is about the step's own long-running services.
	if _, s := stepState(t, nil, file, "--reads", reads, "reader", "other"); s != "unsettled" {
		t.Errorf("`other` was never started and the step says %q", s)
	}
	// Plain compose: compose-up.py would wait for `sick` to turn healthy.
	docker("compose", "-f", file, "up", "-d", "--no-build", "sick")
	if _, s := stepState(t, nil, file, "--reads", reads, "sick"); s != "unsettled" {
		t.Errorf("`sick` fails its health check and the step says %q", s)
	}
	docker("compose", "-f", file, "exec", "-T", "sick", "touch", "/well")
	healthy := false
	for i := 0; i < 40 && !healthy; i++ {
		_, s := stepState(t, nil, file, "--reads", reads, "sick")
		healthy = s == "settled"
		if !healthy {
			if err := exec.CommandContext(ctx, "sleep", "0.5").Run(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !healthy {
		t.Error("`sick` passes its health check now and the step never said settled")
	}
	docker("compose", "-f", file, "stop", "reader")
	if _, s := state(); s != "unsettled" {
		t.Errorf("the reader is stopped and the step says %q", s)
	}
}

func runStep(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), filepath.Join(deploytest.RepoRoot(t), "scripts", "update-step.sh"), args...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode()
	}
	t.Fatalf("running update-step.sh: %v", err)
	return "", -1
}

func TestOPS217AStepIsSkippedOnlyWhenItsRecordedStateIsTheSameAndItIsSettled(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "steps")
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const fp2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	// Exit 0 means: skip. Anything else means: run.
	if out, rc := runStep(t, "unchanged", dir, "log", fp, "settled"); rc == 0 {
		t.Fatalf("a step with no record was skipped:\n%s", out)
	}
	if out, rc := runStep(t, "record", dir, "log", fp, "settled"); rc != 0 {
		t.Fatalf("recording a settled step: exit %d\n%s", rc, out)
	}
	out, rc := runStep(t, "unchanged", dir, "log", fp, "settled")
	if rc != 0 {
		t.Fatalf("the same state, settled, was not skipped: exit %d\n%s", rc, out)
	}
	if !strings.Contains(out, "log") || !strings.Contains(out, "unchanged") {
		t.Errorf("a skip does not say which step, or why:\n%s", out)
	}
	if out, rc := runStep(t, "unchanged", dir, "log", fp2, "settled"); rc == 0 {
		t.Errorf("a changed fingerprint was skipped:\n%s", out)
	}
	if out, rc := runStep(t, "unchanged", dir, "log", fp, "unsettled"); rc == 0 {
		t.Errorf("a step with a service down was skipped:\n%s", out)
	}
	if out, rc := runStep(t, "unchanged", dir, "spire", fp, "settled"); rc == 0 {
		t.Errorf("another step's record was used for this one:\n%s", out)
	}

	// What must never be recorded: a state the next update could not trust.
	for _, bad := range [][]string{
		{"record", dir, "ca", fp, "unsettled"},
		{"record", dir, "ca", "", "settled"},
		{"record", dir, "ca", "short", "settled"},
		{"record", dir, "ca", fp, ""},
		{"record", dir, "../ca", fp, "settled"},
	} {
		if out, rc := runStep(t, bad...); rc == 0 {
			t.Errorf("update-step.sh %v recorded: exit 0\n%s", bad[1:], out)
		}
	}
	if _, rc := runStep(t, "unchanged", dir, "ca", fp, "settled"); rc == 0 {
		t.Error("a refused record is being skipped on")
	}

	// `forget` is what a failed step, or FULL=1, leaves behind: no record.
	if out, rc := runStep(t, "forget", dir, "log"); rc != 0 {
		t.Fatalf("forget: exit %d\n%s", rc, out)
	}
	if _, rc := runStep(t, "unchanged", dir, "log", fp, "settled"); rc == 0 {
		t.Error("a forgotten step was skipped")
	}
}

func TestOPS218TheUpdateDoesTheSharedWorkOnceAndWrapsEachStep(t *testing.T) {
	root := deploytest.RepoRoot(t)
	mk := deploytest.ReadFile(t, filepath.Join(root, "Makefile"))
	recipe := deploytest.MakeRecipe(t, mk, "update")

	shared := strings.Index(recipe, "innsegl-trust-volumes innsegl-images")
	if shared < 0 {
		t.Fatal("the update does not run the trust-volume check and the image step itself, once, before the steps")
	}
	for _, target := range []string{"spire-services-up", "rekor-log-up", "fulcio-file-ca-up", "innsegl-here-services"} {
		at := strings.Index(recipe, target)
		if at < 0 {
			t.Errorf("the update no longer names %s", target)
			continue
		}
		if at < shared {
			t.Errorf("%s runs before the shared work", target)
		}
		if !strings.Contains(recipe, "$(call UPDATE_STEP,") {
			t.Fatalf("the update does not run its steps through UPDATE_STEP")
		}
	}
	if n := strings.Count(recipe, "$(call UPDATE_STEP,"); n != 4 {
		t.Errorf("the update wraps %d step(s), want 4", n)
	}
	if !strings.Contains(recipe, "update-signing.sh") && !strings.Contains(recipe, "$(UPDATE_SIGNING)") {
		t.Error("the signing probe is gone from the update")
	}

	// Images already built from this checkout's inputs are not built again,
	// and a bundle left from another commit does not stay for ever.
	images := deploytest.MakeRecipe(t, mk, "innsegl-images")
	current, find := strings.Index(images, "image-bundle.sh current"), strings.Index(images, "image-bundle.sh find")
	if current < 0 || find < 0 || current > find {
		t.Error("the image step does not ask whether the images are already this checkout's before it loads or builds")
	}
	marker, prune := strings.Index(recipe, "$(DEPLOYED_FILE)'"), strings.Index(recipe, "image-bundle.sh prune")
	if prune < 0 || strings.LastIndex(recipe, "$(DEPLOYED_FILE)'") > prune || marker < 0 {
		t.Error("the update does not remove other commits' bundles, or does it before it has succeeded")
	}

	// With the shared work done, a step does not do it again.
	for _, target := range []string{"innsegl-here-services", "rekor-log-up", "fulcio-file-ca-up"} {
		alone := deploytest.MakeDryRun(t, "", target)
		if !strings.Contains(alone, "trust-volumes.sh ensure") {
			t.Fatalf("`make %s` on its own no longer ensures the trust volumes:\n%s", target, alone)
		}
		within := makeDryRunWith(t, []string{"INNSEGL_UPDATE_SHARED_DONE=1"}, target)
		if strings.Contains(within, "trust-volumes.sh ensure") {
			t.Errorf("inside an update, %s checks the trust volumes again", target)
		}
		if strings.Contains(within, "image-bundle.sh") {
			t.Errorf("inside an update, %s runs the image step again", target)
		}
	}
	alone := deploytest.MakeDryRun(t, "", "innsegl-here-services")
	if !strings.Contains(alone, "image-bundle.sh") {
		t.Fatalf("`make innsegl-here-services` on its own no longer runs the image step:\n%s", alone)
	}
}

func makeDryRunWith(t *testing.T, vars []string, targets ...string) string {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skipf("make is not on PATH: %v", err)
	}
	args := append([]string{"-n", "--no-print-directory"}, targets...)
	args = append(args, vars...)
	cmd := exec.CommandContext(t.Context(), "make", args...)
	cmd.Dir = deploytest.RepoRoot(t)
	cmd.Env = deploytest.StackEnv(t.TempDir(), "")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n %v %v: %v\n%s", targets, vars, err, out)
	}
	return string(out)
}

func TestOPS219TheStepsDeclareWhatIsThereAndAskTheirOwnComposeCommand(t *testing.T) {
	root := deploytest.RepoRoot(t)
	mk := deploytest.ReadFile(t, filepath.Join(root, "Makefile"))
	var declared []string
	for _, line := range strings.Split(mk, "\n") {
		if rest, ok := strings.CutPrefix(line, "UPDATE_STEP_READS :="); ok {
			declared = strings.Fields(rest)
		}
	}
	if len(declared) == 0 {
		t.Fatal("the Makefile does not declare UPDATE_STEP_READS, the paths every update step reads")
	}
	for _, d := range declared {
		if _, err := os.Stat(filepath.Join(root, d)); err != nil {
			t.Errorf("UPDATE_STEP_READS names %s, which is not there: %v", d, err)
		}
	}
	// A state target that rendered another definition than its step's `up`
	// would let the step be skipped on a change it never saw. Each pair is
	// one Makefile variable, used twice.
	for _, pair := range []struct{ up, state, command string }{
		{"spire-services-up", "spire-services-state", "$(COMPOSE_UP) $(SPIRE_FILES)"},
		{"rekor-log-up", "rekor-log-state", "$(REKOR_LOG_COMPOSE)"},
		{"innsegl-here-services", "innsegl-here-state", "$(INNSEGL_HERE_COMPOSE)"},
	} {
		up := deploytest.MakeRecipe(t, mk, pair.up)
		state := deploytest.MakeRecipe(t, mk+"\n\n", pair.state)
		if !strings.Contains(up, pair.command+" up ") {
			t.Errorf("%s does not run `%s up`", pair.up, pair.command)
		}
		if !strings.Contains(state, pair.command+" $(call UPDATE_STATE,"+pair.up+")") {
			t.Errorf("%s does not run `%s $(call UPDATE_STATE,%s)`: it must be the step's own command and recipe", pair.state, pair.command, pair.up)
		}
	}
	if !strings.Contains(deploytest.MakeRecipe(t, mk, "fulcio-ca-state"), "$(call UPDATE_STATE,fulcio-file-ca-up)") {
		t.Error("fulcio-ca-state does not ask for the state")
	}
}
