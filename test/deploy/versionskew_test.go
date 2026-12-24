// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// OPS-236 (PROPOSED for doc 07's TC-OPS): a client and a core are updated
// by separate commands, so every change is run as the new client against
// the previous core and the previous client against the new core
// (scripts/version-skew.sh), on a development stack of its own.

func versionSkewScript(t *testing.T) (path, text string) {
	t.Helper()
	path = filepath.Join(deploytest.RepoRoot(t), "scripts", "version-skew.sh")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the script: %v", err)
	}
	return path, string(raw)
}

func TestOPS236TheScriptRefusesWhatItCannotRun(t *testing.T) {
	path, _ := versionSkewScript(t)
	for name, args := range map[string][]string{
		"no previous commit":     {},
		"two arguments":          {"HEAD", "HEAD"},
		"something not a commit": {"not-a-commit-anywhere"},
	} {
		cmd := exec.CommandContext(t.Context(), path, args...)
		cmd.Dir = deploytest.RepoRoot(t)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 {
			t.Errorf("%s: err %v, want exit 2\n%s", name, err, out)
		}
		if !strings.Contains(string(out), "version-skew:") {
			t.Errorf("%s: it does not say why:\n%s", name, out)
		}
	}
}

// It only ever starts a DEVELOPMENT stack, under a home of its own, and
// refuses to run over one that is already up: it never reaches a live core
// and never removes a stack it did not start.
func TestOPS236TheScriptOnlyTouchesItsOwnDevStack(t *testing.T) {
	_, text := versionSkewScript(t)
	for _, want := range []string{
		"INNSEGL_STACK=dev",
		`HOME="$home"`,
		`home="$work/home"`,
		"a development stack is already up",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	// Every make and every go test goes through the one wrapper that sets
	// the dev marker and the throwaway home.
	for i, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") || strings.Contains(trim, "in_dev ") || strings.HasPrefix(trim, "in_dev()") {
			continue
		}
		if regexp.MustCompile(`(^|[;&|(]\s*)(make|go test)\s`).MatchString(trim) {
			t.Errorf("line %d runs outside the dev wrapper: %s", i+1, trim)
		}
	}
	// What it removes at the end is named by the dev prefix alone.
	for _, m := range regexp.MustCompile(`docker (?:ps|volume ls|network ls)[^\n]*`).FindAllString(text, -1) {
		if !strings.Contains(m, "innsegl-dev") {
			t.Errorf("a listing that is not limited to the dev stack: %s", m)
		}
	}
}

// CI runs it, with the history it needs to find the previous commit.
func TestOPS236CIRunsBothDirections(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(deploytest.RepoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	ci := string(raw)
	at := strings.Index(ci, "\n  version-skew:\n")
	if at < 0 {
		t.Fatal("ci.yml has no version-skew job")
	}
	job := ci[at+1:]
	if next := regexp.MustCompile(`\n  [a-z0-9-]+:\n`).FindStringIndex(job[1:]); next != nil {
		job = job[:next[0]+1]
	}
	for _, want := range []string{"fetch-depth: 0", "scripts/version-skew.sh", "github.event.pull_request.base.sha"} {
		if !strings.Contains(job, want) {
			t.Errorf("the version-skew job lacks %q", want)
		}
	}
}

// The run is of a whole session: the client's model request recorded by the
// core, and its commit signed and verified. The dev-stack case does it, and
// the script says so for each order.
func TestOPS236TheRunRecordsARequestAndSignsACommit(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(deploytest.RepoRoot(t), "test", "devstack", "unlock_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "theSessionIsRecordedAndItsCommitSigned(t, ") {
		t.Error("the dev-stack case the script runs has no recorded request and signed commit")
	}
	_, script := versionSkewScript(t)
	for _, want := range []string{"the client signed", "the ledger recorded"} {
		if !strings.Contains(script, want) {
			t.Errorf("the script does not report %q from the client's run", want)
		}
	}
}

// A round's services write files as their own user into the round's home,
// which the user running the script may not be able to remove (measured on
// a CI runner: "rm: cannot remove .../log/run-...: Permission denied", and
// the second round never started). Each round has a home of its own, and
// nothing between the rounds depends on removing one.
func TestOPS236EachRoundHasItsOwnHome(t *testing.T) {
	_, script := versionSkewScript(t)
	if strings.Contains(script, `rm -rf "${work:?}/home"`) {
		t.Error("the script removes one round's home before the next: a file a service wrote stops the run")
	}
	if !strings.Contains(script, `HOME="$home"`) || !strings.Contains(script, `home="$work/home.$label"`) {
		t.Error("the script does not give each round a home of its own")
	}
}

// #792: the machine's home in the dev-stack case is short, so the client
// service's socket fits a socket address on macOS.
func TestOPS209TheMachinesHomeIsShort(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(deploytest.RepoRoot(t), "test", "devstack", "unlock_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "home := t.TempDir()") {
		t.Error("the machine's home is under t.TempDir(): with the test's name in it the socket path is too long on macOS")
	}
}
