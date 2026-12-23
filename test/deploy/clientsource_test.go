// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// CLI-062 (PROPOSED for doc 07's TC-CLI): a workstation's build is stamped
// with the commit the core's image is stamped with, the last one that
// changed the runtime's sources, so the two can be compared. Without it a
// client at a merge commit and a core built from the commit before it would
// always look different.
func TestCLI062TheClientBuildCarriesTheImagesCommit(t *testing.T) {
	root := deploytest.RepoRoot(t)
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), args[0], args[1:]...)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	build := run("make", "-n", "build-binary")
	m := regexp.MustCompile(`internal/version\.source=([0-9a-f]{12})(-dirty)?\b`).FindStringSubmatch(build)
	if m == nil {
		t.Fatalf("`make build-binary` stamps no source commit:\n%s", build)
	}
	// The same value the images are built with.
	image := run("make", "-n", "-p", "build-binary")
	want := regexp.MustCompile(`(?m)^GO_IMAGE_COMMIT := ([0-9a-f]{12})`).FindStringSubmatch(image)
	if want == nil {
		t.Fatal("the Makefile defines no GO_IMAGE_COMMIT")
	}
	if m[1] != want[1] {
		t.Errorf("the client is stamped with %s, the images with %s", m[1], want[1])
	}
}
