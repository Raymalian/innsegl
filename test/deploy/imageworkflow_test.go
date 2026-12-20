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

// OPS-222 (PROPOSED for doc 07's TC-OPS; ADR-0087 decisions 4 and 5).
//
// Where a host's images come from, in order: they are already this
// checkout's; a bundle; the registry when the host named one; a build only
// when no registry is named or the operator asked for one by name. The
// registry branch never builds, and the registry is read from the host's
// settings file.
func TestOPS222AHostThatNamedARegistryNeverBuildsUnlessAsked(t *testing.T) {
	mk := deploytest.ReadFile(t, filepath.Join(deploytest.RepoRoot(t), "Makefile"))
	images := deploytest.MakeRecipe(t, mk, "innsegl-images")

	order := []string{
		"scripts/image-bundle.sh current",
		"scripts/image-bundle.sh find",
		"scripts/image-bundle.sh load",
		"scripts/image-registry.sh source",
		"scripts/cosign-install.sh",
		"scripts/image-registry.sh fetch",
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
	if strings.Contains(registry[1], "build") || strings.Contains(registry[1], "|| true") {
		t.Errorf("the registry branch builds, or goes on after a failure: %s", registry[1])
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
