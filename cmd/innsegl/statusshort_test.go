// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/client"
)

// CLI-055 (PROPOSED for doc 07). MEASURED on an operator's machine
// 2026-12-22: `innsegl status` printed eleven mirror lines, each one a
// branch followed by the same 330 characters of advice, and an unrouted line
// of the same kind. The answer to "is anything down" was under them.
//
// Without -v the findings are one short line per repository, with the count
// and the branch names, and one last line saying how to read them in full.
// With -v each finding is printed whole, as before.

func statusWithFindings(t *testing.T) statusDeps {
	t.Helper()
	deps := statusFixtureLocal(t, `[{"name":"ledger","up":true}]`, true,
		`{"core_reachable":true,"revoked":false,"certificate_expires_at":"2026-10-04T00:00:00Z",`+
			`"unrouted_sessions":[{"session_id":"s-unrouted","repo":"github.com/acme/app",`+
			`"first_seen":"2026-10-11T05:00:00Z","last_activity":"2026-10-11T05:01:00Z"}]}`)
	paths := client.ClientPaths(deps.home)
	since := time.Date(2026, 10, 11, 6, 0, 0, 0, time.UTC)
	for _, e := range []client.MirrorBehind{
		{Repo: "github.com/acme/app", Branch: "fix/one"},
		{Repo: "github.com/acme/app", Branch: "fix/two"},
		{Repo: "github.com/acme/app", Branch: "feat/three"},
		{Repo: "github.com/acme/lib", Branch: "main"},
	} {
		e.Reason, e.Since, e.Local = "not a fast-forward of the mirror's copy", since, "0123456789abcdef"
		if _, err := client.RecordMirrorBehind(paths, e); err != nil {
			t.Fatal(err)
		}
	}
	return deps
}

func TestCLI055StatusPrintsFindingsShort(t *testing.T) {
	deps := statusWithFindings(t)
	var out, errOut bytes.Buffer
	if code := runStatus(t.Context(), nil, &out, &errOut, deps); code != exitOK {
		t.Fatalf("exit %d; findings are warnings, not an outage\n%s", code, errOut.String())
	}
	var mirror, unrouted []string
	for _, line := range strings.Split(out.String(), "\n") {
		if (strings.HasPrefix(line, "mirror") || strings.HasPrefix(line, "unrouted")) && len(line) > 120 {
			t.Errorf("a finding's line is %d characters long, more than 120:\n%s", len(line), line)
		}
		switch {
		case strings.HasPrefix(line, "mirror"):
			mirror = append(mirror, line)
		case strings.HasPrefix(line, "unrouted"):
			unrouted = append(unrouted, line)
		}
	}
	if len(mirror) != 2 {
		t.Fatalf("want one mirror line per repository, 2, got %d:\n%s", len(mirror), out.String())
	}
	for _, want := range []string{"WARN", "github.com/acme/app", "3 branches behind", "feat/three", "fix/one", "fix/two"} {
		if !strings.Contains(mirror[0], want) {
			t.Errorf("the first mirror line lacks %q: %s", want, mirror[0])
		}
	}
	for _, want := range []string{"WARN", "github.com/acme/lib", "1 branch behind", "main"} {
		if !strings.Contains(mirror[1], want) {
			t.Errorf("the second mirror line lacks %q: %s", want, mirror[1])
		}
	}
	if len(unrouted) != 1 {
		t.Fatalf("want one unrouted line, got %d:\n%s", len(unrouted), out.String())
	}
	for _, want := range []string{"WARN", "s-unrouted", "github.com/acme/app", "2026-10-11T05:01:00Z", "not recorded"} {
		if !strings.Contains(unrouted[0], want) {
			t.Errorf("the unrouted line lacks %q: %s", want, unrouted[0])
		}
	}
	for _, gone := range []string{"The mirror keeps no rewrites", "Start it again after"} {
		if strings.Contains(out.String(), gone) {
			t.Errorf("the short status still prints the advice %q", gone)
		}
	}
	if !strings.Contains(out.String(), "innsegl status -v") {
		t.Errorf("the short status does not say how to read the findings in full:\n%s", out.String())
	}
}

// Many branches in one repository still make one line of bounded length.
func TestCLI055ALongListOfBranchesIsCut(t *testing.T) {
	deps := statusFixtureLocal(t, `[{"name":"ledger","up":true}]`, true,
		`{"core_reachable":true,"revoked":false,"certificate_expires_at":"2026-10-04T00:00:00Z"}`)
	paths := client.ClientPaths(deps.home)
	for i := 0; i < 12; i++ {
		e := client.MirrorBehind{Repo: "github.com/acme/app", Branch: "fix/a-branch-with-a-long-name-" + string(rune('a'+i)),
			Reason: "not a fast-forward of the mirror's copy", Since: time.Date(2026, 10, 11, 6, 0, 0, 0, time.UTC)}
		if _, err := client.RecordMirrorBehind(paths, e); err != nil {
			t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	if code := runStatus(t.Context(), nil, &out, &errOut, deps); code != exitOK {
		t.Fatalf("exit %d\n%s", code, errOut.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if !strings.HasPrefix(line, "mirror") {
			continue
		}
		if len(line) > 120 || !strings.Contains(line, "12 branches behind") || !strings.Contains(line, "more") {
			t.Errorf("twelve branches are not one bounded line that says how many more: (%d) %s", len(line), line)
		}
	}
}

func TestCLI055StatusVerbosePrintsFindingsWhole(t *testing.T) {
	deps := statusWithFindings(t)
	var out, errOut bytes.Buffer
	if code := runStatus(t.Context(), []string{"-v"}, &out, &errOut, deps); code != exitOK {
		t.Fatalf("exit %d\n%s", code, errOut.String())
	}
	if n := strings.Count(out.String(), "\nmirror"); n != 4 {
		t.Errorf("-v prints %d mirror lines, want one per branch, 4:\n%s", n, out.String())
	}
	for _, want := range []string{"The mirror keeps no rewrites", "not a fast-forward", "2026-10-11T06:00:00Z",
		"Start it again after `innsegl connect`", "s-unrouted"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("-v lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "innsegl status -v") {
		t.Error("-v still points at -v")
	}
}

// With nothing found there is no pointer to -v.
func TestCLI055NoFindingsNoPointer(t *testing.T) {
	deps := statusFixtureLocal(t, `[{"name":"ledger","up":true}]`, true,
		`{"core_reachable":true,"revoked":false,"certificate_expires_at":"2026-10-04T00:00:00Z"}`)
	var out, errOut bytes.Buffer
	if code := runStatus(t.Context(), nil, &out, &errOut, deps); code != exitOK {
		t.Fatalf("exit %d\n%s", code, errOut.String())
	}
	if strings.Contains(out.String(), "status -v") {
		t.Errorf("a status with no findings points at -v:\n%s", out.String())
	}
}
