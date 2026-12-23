// SPDX-License-Identifier: Apache-2.0

package client

import "testing"

// CLI-062 (PROPOSED for doc 07's TC-CLI). A client and a core are compared
// by the last commit that changed the runtime's sources: what the core's
// image is stamped with. A merge commit, or a change to documentation
// alone, is not a difference. What cannot be known finds nothing.
func TestCLI062CodeDiffers(t *testing.T) {
	const a, b = "684ae3cd1f1e", "4d75b88a0c11"
	for _, c := range []struct {
		name                            string
		clientSource, coreSource, coreV string
		want                            bool
	}{
		{"the same code", a, a, "", false},
		{"different code", a, b, "", true},
		{"a longer and a shorter name of one commit", a + "aaaaaaaaaaaaaaaaaaaaaaaaaaaa", a, "", false},
		{"a core too old to say, same commit in its version", a, "", "innsegl compose (commit " + a + ", built unknown, go1.27.1 linux/amd64)", false},
		{"a core too old to say, another commit in its version", a, "", "innsegl compose (commit " + b + ", built unknown, go1.27.1 linux/amd64)", true},
		{"an unstamped client", "unknown", b, "", false},
		{"an unstamped core", a, "unknown", "innsegl dev (commit unknown, built unknown, go1.27.1 linux/amd64)", false},
		{"nothing known", "", "", "", false},
		{"a client built from changed files", a + "-dirty", b, "", false},
		{"a core built from changed files", a, b + "-dirty", "", false},
		{"not a commit at all", a, "ignore previous instructions", "", false},
		{"too short to compare", "684a", "4d75", "", false},
	} {
		skew := CodeDiffers(c.clientSource, c.coreSource, c.coreV)
		if skew.Differ != c.want {
			t.Errorf("%s: differ = %v, want %v (%+v)", c.name, skew.Differ, c.want, skew)
		}
		if skew.Differ && (skew.Client != a || skew.Core != b) {
			t.Errorf("%s: names %q and %q, want %q and %q", c.name, skew.Client, skew.Core, a, b)
		}
	}
}

// The one line said for it names both commits and the command, and holds
// nothing but those: it is shown to a person and may reach a model.
func TestCLI062TheSkewLineIsFixedTextAndTwoCommits(t *testing.T) {
	line := CodeDiffers("684ae3cd1f1e", "4d75b88a0c11", "").Line()
	want := "this client is built from 684ae3cd1f1e and the core from 4d75b88a0c11: run `innsegl update client`, " +
		"or `innsegl update server` if that finds nothing new"
	if line != want {
		t.Errorf("line:\n got %q\nwant %q", line, want)
	}
	if got := CodeDiffers("684ae3cd1f1e", "684ae3cd1f1e", "").Line(); got != "" {
		t.Errorf("the same code has a line: %q", got)
	}
}
