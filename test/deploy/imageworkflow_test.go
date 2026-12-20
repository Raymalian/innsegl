// SPDX-License-Identifier: Apache-2.0

package deploy_test

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// workflowJob returns the text of one job of a workflow: from its `  name:`
// line to the next job, or the end.
func workflowJob(t *testing.T, wf, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?ms)^  ` + regexp.QuoteMeta(name) + `:\n(.*?)(?:^  [a-z][a-z0-9-]*:\n|\z)`).FindStringSubmatch(wf)
	if m == nil {
		t.Fatalf("the workflow has no job %q", name)
	}
	return m[1]
}

// OPS-220 (PROPOSED for doc 07's TC-OPS; ADR-0087 decisions 1 and 3).
//
// The image workflow runs after a merge only, and the permission to sign is
// held by one job that runs none of the project's code.
func TestOPS220TheImageWorkflowRunsAfterAMergeAndOnlyItsSignJobCanSign(t *testing.T) {
	root := deploytest.RepoRoot(t)
	wf := deploytest.ReadFile(t, filepath.Join(root, ".github", "workflows", "images.yml"))

	on := regexp.MustCompile(`(?ms)^on:\n(.*?)^[a-z]`).FindStringSubmatch(wf)
	if on == nil {
		t.Fatal("images.yml has no `on:` block")
	}
	if !regexp.MustCompile(`(?m)^  push:\n    branches: \[main\]$`).MatchString(on[1]) {
		t.Error("images.yml does not run on a push to main only")
	}
	for _, trigger := range []string{"pull_request", "pull_request_target", "schedule", "workflow_run"} {
		if regexp.MustCompile(`(?m)^  ` + trigger + `:`).MatchString(on[1]) {
			t.Errorf("images.yml runs on %s; it must add nothing to a pull request's checks", trigger)
		}
	}
	if !regexp.MustCompile(`(?m)^permissions: \{\}$`).MatchString(wf) {
		t.Error("images.yml does not start from no permissions")
	}

	build, sign := workflowJob(t, wf, "build"), workflowJob(t, wf, "sign")
	if strings.Contains(build, "id-token") {
		t.Error("the build job, which runs the project's code, can ask for a signing identity")
	}
	if !regexp.MustCompile(`(?m)^      id-token: write$`).MatchString(sign) {
		t.Error("the sign job has no id-token permission")
	}
	if strings.Contains(sign, "actions/checkout") || strings.Contains(sign, "./scripts/") || strings.Contains(sign, "make ") {
		t.Error("the sign job checks out or runs the project's code while it can sign")
	}
	for _, job := range []string{build, sign} {
		if !strings.Contains(job, "if: github.ref == 'refs/heads/main'") {
			t.Error("a job of images.yml can run for a ref other than main")
		}
	}
	// What the sign job signs is a digest of one of this repository's three
	// images, and nothing else the build job could hand it.
	if !strings.Contains(sign, `@sha256:[0-9a-f]{64}$`) || !strings.Contains(sign, "--oidc-provider github-actions") {
		t.Error("the sign job does not hold what it signs to a digest, or does not name its identity provider")
	}

	for _, m := range regexp.MustCompile(`(?m)^\s+(?:- )?uses: (\S+)`).FindAllStringSubmatch(wf, -1) {
		if strings.HasPrefix(m[1], "./") {
			continue
		}
		if !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(m[1]) {
			t.Errorf("images.yml uses %s, which is not pinned to a commit", m[1])
		}
	}

	ci := deploytest.ReadFile(t, filepath.Join(root, ".github", "workflows", "ci.yml"))
	if strings.Contains(ci, "image-registry.sh publish") || strings.Contains(ci, "image-publish") {
		t.Error("ci.yml publishes images; that belongs to images.yml alone")
	}
}

// OPS-221 (PROPOSED for doc 07's TC-OPS; ADR-0087 decision 7).
//
// One pin for the verifying tool. The two workflows that sign hold their own
// copy, because their signing jobs check nothing out; each copy must equal
// scripts/cosign.pin.
func TestOPS221EveryCopyOfTheVerifierPinEqualsThePinFile(t *testing.T) {
	root := deploytest.RepoRoot(t)
	pin := deploytest.ReadFile(t, filepath.Join(root, "scripts", "cosign.pin"))
	value := func(key string) string {
		m := regexp.MustCompile(`(?m)^` + key + `=(\S+)$`).FindStringSubmatch(pin)
		if m == nil {
			t.Fatalf("scripts/cosign.pin has no %s", key)
		}
		return m[1]
	}
	version, amd64 := value("COSIGN_VERSION"), value("COSIGN_SHA256_linux_amd64")
	for _, key := range []string{"COSIGN_SHA256_linux_arm64", "COSIGN_SHA256_darwin_arm64"} {
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(value(key)) {
			t.Errorf("%s is not a sha256", key)
		}
	}
	for _, name := range []string{"release.yml", "images.yml"} {
		wf := deploytest.ReadFile(t, filepath.Join(root, ".github", "workflows", name))
		if !strings.Contains(wf, `COSIGN_VERSION: "`+version+`"`) {
			t.Errorf("%s does not pin the verifier at %s, the version in scripts/cosign.pin", name, version)
		}
		if !strings.Contains(wf, `COSIGN_LINUX_AMD64_SHA256: "`+amd64+`"`) {
			t.Errorf("%s does not hold the linux/amd64 checksum in scripts/cosign.pin", name)
		}
	}
}

// OPS-222 (PROPOSED for doc 07's TC-OPS; ADR-0087 decision 4, ADR-0090
// decision 2).
//
// A host has one source of images. One that named a registry takes the
// published images and nothing else: it does not look for a bundle, and it
// builds only when the operator asks for a build by name. The registry is
// read from the host's settings file.
func TestOPS222AHostThatNamedARegistryHasNoOtherSourceOfImages(t *testing.T) {
	mk := deploytest.ReadFile(t, filepath.Join(deploytest.RepoRoot(t), "Makefile"))
	images := deploytest.MakeRecipe(t, mk, "innsegl-images")

	order := []string{
		"scripts/image-bundle.sh current",
		"scripts/image-registry.sh source",
		"scripts/cosign-install.sh",
		"scripts/image-registry.sh fetch",
		"scripts/image-bundle.sh find",
		"scripts/image-bundle.sh load",
		"$(INNSEGL_COMPOSE) build",
	}
	at := -1
	for _, want := range order {
		i := strings.Index(images, want)
		if i < 0 {
			t.Fatalf("innsegl-images does not run %q", want)
		}
		if i < at {
			t.Errorf("innsegl-images runs %q out of order", want)
		}
		at = i
	}
	registry := regexp.MustCompile(`(?s)registry\)(.*?);;`).FindStringSubmatch(images)
	if registry == nil {
		t.Fatal("innsegl-images has no registry branch")
	}
	for _, never := range []string{"build", "|| true", "image-bundle.sh find", "image-bundle.sh load"} {
		if strings.Contains(registry[1], never) {
			t.Errorf("the registry branch has %q; a registry host has no other source: %s", never, registry[1])
		}
	}
	if !strings.Contains(registry[1], "COSIGN='$(COSIGN_BIN)'") {
		t.Error("the registry branch does not verify with the cosign installed from the pin")
	}
	if !regexp.MustCompile(`(?m)^INNSEGL_IMAGE_REGISTRY \?= \$\(shell sed -n 's/\^INNSEGL_IMAGE_REGISTRY=//p' '\$\(COMPOSE_ENV_FILE\)'`).MatchString(mk) {
		t.Error("INNSEGL_IMAGE_REGISTRY is not read from the host's settings file")
	}
	if strings.Contains(mk, "INNSEGL_IMAGE_SIGNER='") || strings.Contains(mk, "INNSEGL_IMAGE_ISSUER='") {
		t.Error("the Makefile passes a signer or issuer; a host verifies against the fixed ones only")
	}
}

// OPS-223 (PROPOSED for doc 07's TC-OPS; ADR-0090 decision 1).
//
// One gate. Every target whose recipe starts a container passes through
// deploy-gate first, so no way of starting the stack is left that does not
// ask whether the commit is approved. A target that only reads state is not
// one of them.
func TestOPS223EveryTargetThatStartsAContainerPassesTheDeployGate(t *testing.T) {
	mk := deploytest.ReadFile(t, filepath.Join(deploytest.RepoRoot(t), "Makefile"))
	gate := deploytest.MakeRecipe(t, mk, "deploy-gate")
	if !strings.Contains(gate, "scripts/deploy-approval.sh check HEAD") {
		t.Fatal("deploy-gate does not ask whether HEAD is approved")
	}
	if strings.Contains(gate, "|| true") || strings.Contains(gate, "ifdef") || strings.Contains(gate, "ifndef") {
		t.Error("deploy-gate can be passed without an answer")
	}

	header := regexp.MustCompile(`^([a-z][a-z0-9-]*):([^=].*)?$`)
	starts := regexp.MustCompile(`up -d|compose-up\.py|\$\(\w*COMPOSE_UP\)|\$\(\w*_COMPOSE\) +up|docker run`)
	var name, prereqs string
	var body []string
	checked := 0
	flush := func() {
		if name == "" {
			return
		}
		recipe := strings.Join(body, "\n")
		if !starts.MatchString(recipe) || strings.HasSuffix(name, "-state") || strings.Contains(recipe, " state ") && !strings.Contains(recipe, "up -d") {
			return
		}
		// Targets that start nothing on a deployment: test and build helpers,
		// and innsegl-verify-commit, which only reads a commit with the
		// image that is already running.
		switch name {
		case "innsegl-verify-commit", "smoke", "smoke-down", "test", "test-clean", "cover", "lint", "image-bundle", "image-publish", "build", "build-binary":
			return
		}
		checked++
		if !regexp.MustCompile(`(^|\s)deploy-gate(\s|$)`).MatchString(prereqs) {
			t.Errorf("%s starts a container and does not pass deploy-gate first (prerequisites: %q)", name, prereqs)
		}
	}
	for _, line := range strings.Split(mk, "\n") {
		if m := header.FindStringSubmatch(line); m != nil && !strings.HasPrefix(line, "\t") {
			flush()
			name, prereqs, body = m[1], m[2], nil
			continue
		}
		if strings.HasPrefix(line, "\t") {
			body = append(body, line)
		}
	}
	flush()
	if checked < 10 {
		t.Fatalf("only %d targets were found that start a container; the Makefile has more, so this test no longer reads it", checked)
	}
	for _, target := range []string{"start", "update", "innsegl-up-here"} {
		if !regexp.MustCompile(`(?m)^` + target + `:.*\bdeploy-gate\b`).MatchString(mk) {
			t.Errorf("%s does not pass deploy-gate", target)
		}
	}
}
