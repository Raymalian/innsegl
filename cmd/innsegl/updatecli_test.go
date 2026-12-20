// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// `innsegl update client|server` is the one command that updates a
// workstation client or the deployment host (ADR-0091). It runs the
// checkout's own update steps and adds no authority of its own, so these
// tests fake the runner and check which steps run, in which order, and that
// a failed step stops the rest.

type updateCall struct {
	dir  string
	argv []string
}

type updateFixture struct {
	deps    updateDeps
	calls   []updateCall
	failOn  string
	home    string
	chkout  string
	outside string
}

func newUpdateFixture(t *testing.T) *updateFixture {
	t.Helper()
	root := t.TempDir()
	f := &updateFixture{
		home:    filepath.Join(root, "home"),
		chkout:  filepath.Join(root, "checkout"),
		outside: filepath.Join(root, "elsewhere"),
	}
	for _, d := range []string{f.home, f.outside, filepath.Join(f.chkout, "scripts"), filepath.Join(f.chkout, "cmd", "innsegl", "deep")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range updateCheckoutMarkers {
		if err := os.WriteFile(filepath.Join(f.chkout, s), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.deps = updateDeps{
		home: f.home,
		cwd:  f.chkout,
		run: func(_ context.Context, dir string, argv []string, _ io.Reader, _, _ io.Writer) error {
			f.calls = append(f.calls, updateCall{dir, argv})
			if f.failOn != "" && strings.Contains(strings.Join(argv, " "), f.failOn) {
				return errors.New("exit status 1")
			}
			return nil
		},
	}
	return f
}

func (f *updateFixture) run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	f.calls = nil
	code := runUpdate(context.Background(), args, strings.NewReader(""), &stdout, &stderr, f.deps)
	return code, stdout.String(), stderr.String()
}

func (f *updateFixture) want(t *testing.T, calls ...[]string) {
	t.Helper()
	var got [][]string
	for _, c := range f.calls {
		if c.dir != f.chkout {
			t.Errorf("%v ran in %q, want the checkout %q", c.argv, c.dir, f.chkout)
		}
		got = append(got, c.argv)
	}
	if !reflect.DeepEqual(got, calls) {
		t.Errorf("ran %v, want %v", got, calls)
	}
}

func TestUpdateClientPullsToAnApprovedCommitThenBuildsAndInstalls(t *testing.T) {
	f := newUpdateFixture(t)
	code, _, stderr := f.run("client")
	if code != exitOK {
		t.Fatalf("exit %d, want %d: %s", code, exitOK, stderr)
	}
	f.want(t,
		[]string{filepath.Join(f.chkout, "scripts", "client-pull.sh")},
		[]string{"make", "-C", f.chkout, "update-client"},
	)
}

func TestUpdateClientStopsWhenThePullIsRefused(t *testing.T) {
	f := newUpdateFixture(t)
	f.failOn = "client-pull.sh"
	code, _, stderr := f.run("client")
	if code != exitUpdateFailed {
		t.Fatalf("exit %d, want %d", code, exitUpdateFailed)
	}
	f.want(t, []string{filepath.Join(f.chkout, "scripts", "client-pull.sh")})
	if !strings.Contains(stderr, "innsegl update client") {
		t.Errorf("the failure does not name the command: %q", stderr)
	}
}

func TestUpdateClientFailsWhenTheBuildFails(t *testing.T) {
	f := newUpdateFixture(t)
	f.failOn = "update-client"
	if code, _, _ := f.run("client"); code != exitUpdateFailed {
		t.Fatalf("exit %d, want %d", code, exitUpdateFailed)
	}
}

func TestUpdateServerApprovesAndUpdatesTheHost(t *testing.T) {
	f := newUpdateFixture(t)
	code, _, stderr := f.run("server")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	f.want(t, []string{filepath.Join(f.chkout, "scripts", "deploy.sh")})

	if code, _, _ := f.run("server", "-commit", "abc123"); code != exitOK {
		t.Fatalf("exit %d with -commit", code)
	}
	f.want(t, []string{filepath.Join(f.chkout, "scripts", "deploy.sh"), "abc123"})

	f.failOn = "deploy.sh"
	if code, _, _ := f.run("server"); code != exitUpdateFailed {
		t.Fatalf("exit %d when the host update fails, want %d", code, exitUpdateFailed)
	}
}

func TestUpdateServerApproveOnlySignsAndDoesNotContactTheHost(t *testing.T) {
	f := newUpdateFixture(t)
	if code, _, stderr := f.run("server", "-approve-only"); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	f.want(t, []string{filepath.Join(f.chkout, "scripts", "deploy-approval.sh"), "approve"})

	if code, _, _ := f.run("server", "-approve-only", "-commit", "abc123"); code != exitOK {
		t.Fatal("approve-only with a commit failed")
	}
	f.want(t, []string{filepath.Join(f.chkout, "scripts", "deploy-approval.sh"), "approve", "abc123"})
}

func TestUpdateRefusesWhatItDoesNotUnderstand(t *testing.T) {
	f := newUpdateFixture(t)
	for _, args := range [][]string{
		{},
		{"everything"},
		{"client", "extra"},
		{"client", "-commit", "abc123"},
		{"client", "-approve-only"},
		{"server", "-no-such-flag"},
		{"server", "-commit", "-oProxyCommand=x"},
		{"server", "-commit", "a b"},
	} {
		code, _, stderr := f.run(args...)
		if code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
		if len(f.calls) != 0 {
			t.Errorf("%v: ran %v; a command line that was not understood runs nothing", args, f.calls)
		}
		if !strings.Contains(stderr, "innsegl update") {
			t.Errorf("%v: no usage on stderr: %q", args, stderr)
		}
	}
}

func TestUpdateHelpSucceedsAndRunsNothing(t *testing.T) {
	f := newUpdateFixture(t)
	for _, args := range [][]string{{"-h"}, {"client", "-h"}, {"server", "--help"}} {
		code, stdout, _ := f.run(args...)
		if code != exitOK || !strings.Contains(stdout, "innsegl update client") || !strings.Contains(stdout, "innsegl update server") {
			t.Errorf("%v: exit %d, stdout %q", args, code, stdout)
		}
		if len(f.calls) != 0 {
			t.Errorf("%v ran %v", args, f.calls)
		}
	}
}

func TestUpdateFindsTheCheckout(t *testing.T) {
	t.Run("from a folder inside it", func(t *testing.T) {
		f := newUpdateFixture(t)
		f.deps.cwd = filepath.Join(f.chkout, "cmd", "innsegl", "deep")
		if code, _, stderr := f.run("server"); code != exitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		f.want(t, []string{filepath.Join(f.chkout, "scripts", "deploy.sh")})
	})
	t.Run("the one it used last, from anywhere", func(t *testing.T) {
		f := newUpdateFixture(t)
		if code, _, _ := f.run("server"); code != exitOK {
			t.Fatal("the first run failed")
		}
		f.deps.cwd = f.outside
		if code, _, stderr := f.run("server"); code != exitOK {
			t.Fatalf("exit %d from outside the checkout: %s", code, stderr)
		}
		f.want(t, []string{filepath.Join(f.chkout, "scripts", "deploy.sh")})
	})
	t.Run("the one named", func(t *testing.T) {
		f := newUpdateFixture(t)
		f.deps.cwd = f.outside
		if code, _, stderr := f.run("server", "-checkout", f.chkout); code != exitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		f.want(t, []string{filepath.Join(f.chkout, "scripts", "deploy.sh")})
	})
	t.Run("none", func(t *testing.T) {
		f := newUpdateFixture(t)
		f.deps.cwd = f.outside
		code, _, stderr := f.run("server")
		if code != exitUsage || len(f.calls) != 0 || !strings.Contains(stderr, "-checkout") {
			t.Fatalf("exit %d, calls %v, stderr %q", code, f.calls, stderr)
		}
	})
	t.Run("a folder named that is not a checkout", func(t *testing.T) {
		f := newUpdateFixture(t)
		code, _, stderr := f.run("server", "-checkout", f.outside)
		if code != exitUsage || len(f.calls) != 0 || !strings.Contains(stderr, "not an innsegl checkout") {
			t.Fatalf("exit %d, calls %v, stderr %q", code, f.calls, stderr)
		}
	})
	t.Run("a remembered folder that is gone", func(t *testing.T) {
		f := newUpdateFixture(t)
		if code, _, _ := f.run("server"); code != exitOK {
			t.Fatal("the first run failed")
		}
		if err := os.RemoveAll(f.chkout); err != nil {
			t.Fatal(err)
		}
		f.deps.cwd = f.outside
		if code, _, _ := f.run("server"); code != exitUsage {
			t.Fatalf("exit %d, want %d", code, exitUsage)
		}
	})
}

func TestUpdateDoesNotRememberAFailedRunsCheckout(t *testing.T) {
	f := newUpdateFixture(t)
	f.failOn = "deploy.sh"
	if code, _, _ := f.run("server"); code != exitUpdateFailed {
		t.Fatal("the run did not fail")
	}
	if _, err := os.Stat(filepath.Join(f.home, ".innsegl", "client", "checkout")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed run recorded its checkout: %v", err)
	}
}

func TestUpdateSaysSoWhenItCannotRememberTheCheckout(t *testing.T) {
	f := newUpdateFixture(t)
	// A file where the folder should be: the record cannot be written.
	if err := os.WriteFile(filepath.Join(f.home, ".innsegl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := f.run("server")
	if code != exitOK {
		t.Fatalf("exit %d; the update itself succeeded", code)
	}
	if !strings.Contains(stderr, "could not record") {
		t.Errorf("nothing said the checkout was not recorded: %q", stderr)
	}
}

func TestUpdateIsInTheCommandTable(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"update", "-h"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("innsegl update -h = %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "innsegl update client") {
		t.Errorf("no usage: %q", stdout.String())
	}
}

func TestExecUpdateStepRunsInTheFolderAndPassesTheExitOn(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	if err := execUpdateStep(context.Background(), dir, []string{"sh", "-c", "pwd"}, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := filepath.EvalSymlinks(strings.TrimSpace(stdout.String()))
	if err != nil || got != want {
		t.Errorf("ran in %q (%v), want %q", stdout.String(), err, want)
	}
	if err := execUpdateStep(context.Background(), dir, []string{"sh", "-c", "exit 3"}, strings.NewReader(""), &stdout, &stderr); err == nil {
		t.Error("a step that exits 3 was reported as a success")
	}
}
