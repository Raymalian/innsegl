// SPDX-License-Identifier: Apache-2.0

package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestStringIdentifiesTheBinaryAndItsBuild(t *testing.T) {
	got := String()

	for _, want := range []string{"innsegl", Version(), runtime.GOOS, runtime.GOARCH} {
		if !strings.Contains(got, want) {
			t.Errorf("String() = %q, want it to contain %q", got, want)
		}
	}
	if strings.Contains(got, "\n") {
		t.Errorf("String() = %q, want a single line", got)
	}
}

func TestVersionDefaultsToDevInAnUnstampedBuild(t *testing.T) {
	if Version() != "dev" {
		t.Errorf("Version() = %q, want %q when no -ldflags stamp is applied", Version(), "dev")
	}
}

// CLI-062: Source is what a client and a core are compared by. Unstamped,
// it is the commit, which is "unknown" in an unstamped build.
func TestCLI062SourceFallsBackToTheCommit(t *testing.T) {
	for _, c := range []struct{ source, commit, want string }{
		{"", "unknown", "unknown"},
		{"", "684ae3cd1f1e", "684ae3cd1f1e"},
		{"4d75b88a0c11", "65e78e6aaaaa", "4d75b88a0c11"},
	} {
		if got := sourceOf(c.source, c.commit); got != c.want {
			t.Errorf("sourceOf(%q, %q) = %q, want %q", c.source, c.commit, got, c.want)
		}
	}
}
