// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

// CLI-062 (PROPOSED for doc 07's TC-CLI): `innsegl status` says when the
// client service and the core are built from different code. One WARN line
// with both commits and the command. A finding, not an outage.
func statusSkewOutput(t *testing.T, clientSource, coreExtra string) string {
	t.Helper()
	deps := statusFixtureLocal(t, `[{"name":"ledger","up":true}]`, true,
		`{"core_reachable":true,"revoked":false,"certificate_expires_at":"2026-10-04T00:00:00Z","source":"`+clientSource+`"}`,
		coreExtra)
	var out, errOut bytes.Buffer
	if code := runStatus(t.Context(), nil, &out, &errOut, deps); code != exitOK {
		t.Fatalf("exit %d; a version difference is a finding, not an outage\n%s", code, errOut.String())
	}
	return out.String()
}

func TestCLI062StatusWarnsWhenClientAndCoreDiffer(t *testing.T) {
	out := statusSkewOutput(t, "684ae3cd1f1e", `,"source":"4d75b88a0c11"`)
	var line string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "versions") {
			line = l
		}
	}
	for _, want := range []string{"WARN", "684ae3cd1f1e", "4d75b88a0c11", "innsegl update client", "innsegl update server"} {
		if !strings.Contains(line, want) {
			t.Errorf("the versions line lacks %q: %q\n%s", want, line, out)
		}
	}
}

func TestCLI062StatusIsQuietWhenTheyMatchOrCannotBeKnown(t *testing.T) {
	for name, c := range map[string][2]string{
		"the same code":           {"684ae3cd1f1e", `,"source":"684ae3cd1f1e"`},
		"an unstamped client":     {"unknown", `,"source":"4d75b88a0c11"`},
		"a client that says none": {"", `,"source":"4d75b88a0c11"`},
		// The fixture core's version is "v0.4.0": no commit to read.
		"a core too old to say": {"684ae3cd1f1e", ``},
	} {
		if out := statusSkewOutput(t, c[0], c[1]); strings.Contains(out, "versions") {
			t.Errorf("%s: a versions line was printed:\n%s", name, out)
		}
	}
}
