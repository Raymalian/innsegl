// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CLI-063 (PROPOSED for doc 07) — the core reads the commit the deployment
// was last updated to from the marker `make update` writes
// ("<commit> env:<checksum>"). No marker configured, no marker file, or a
// marker that does not begin with a commit: nothing is reported.
func TestCLI063TheCoreReadsTheDeployedCommit(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "deployed-commit")
	if got := coreDeployedCommit(""); got != "" {
		t.Errorf("no marker configured: %q, want nothing", got)
	}
	if got := coreDeployedCommit(marker); got != "" {
		t.Errorf("no marker file: %q, want nothing", got)
	}
	for content, want := range map[string]string{
		"6746079ca581 env:1701999819\n":       "6746079ca581",
		"6746079ca581-dirty env:1701999819\n": "6746079ca581-dirty",
		"6746079ca581\n":                      "6746079ca581",
		"":                                    "",
		"not a commit env:1\n":                "",
		"<script>alert(1)</script>\n":         "",
		strings.Repeat("a", 41) + " env:1\n":  "",
	} {
		if err := os.WriteFile(marker, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := coreDeployedCommit(marker); got != want {
			t.Errorf("marker %q read as %q, want %q", content, got, want)
		}
	}
}

// CLI-063 — status names the commit the deployment is at apart from the
// commit the core's program was built from, so an update that changed
// nothing in the program does not read as an update that did not happen.
func TestCLI063StatusSaysWhichCommitTheDeploymentIsAt(t *testing.T) {
	deps := statusFixture(t, `[{"name":"ledger","up":true}]`, true, `,"deployed":"6746079ca581"`)
	var out, errOut bytes.Buffer
	if code := runStatus(t.Context(), nil, &out, &errOut, deps); code != exitOK {
		t.Fatalf("exit %d; stderr:\n%s", code, errOut.String())
	}
	var line string
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, "deployment") {
			line = l
		}
	}
	if !strings.Contains(line, "at commit 6746079ca581") {
		t.Errorf("no deployment line naming the commit:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "program v0.4.0") {
		t.Errorf("the core line does not say its commit is the program's:\n%s", out.String())
	}
}

// CLI-063 — a core that reports no deployed commit is shown as not
// reporting one, never as a guess.
func TestCLI063StatusSaysWhenTheCoreDoesNotReportItsDeployment(t *testing.T) {
	deps := statusFixture(t, `[{"name":"ledger","up":true}]`, true)
	var out, errOut bytes.Buffer
	if code := runStatus(t.Context(), nil, &out, &errOut, deps); code != exitOK {
		t.Fatalf("exit %d; stderr:\n%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "not reported by this core") {
		t.Errorf("status does not say the deployment is not reported:\n%s", out.String())
	}
}
