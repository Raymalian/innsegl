// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// `innsegl update client|server` — the one command that updates a
// workstation client or the deployment host (ADR-0091). It is run by the
// operator on their own machine.
//
// It adds no authority of its own. It runs the checkout's own steps, in
// order, and stops at the first that fails: the client pull goes only to an
// approved commit, the host checks the approval and the commit signatures
// itself before it changes anything, and the approval is signed with the
// approver's key (Touch ID).

const updateUsage = `usage:
  innsegl update client                        update this workstation's client
  innsegl update server                        approve and update the deployment host
  innsegl update server -approve-only          sign the approval; do not contact the host

innsegl update client moves the checkout forward to the newest approved commit
of origin/main, then builds, installs and restarts the client. On a
workstation with no client approvers file it moves to the head, and says so.

innsegl update server shows the head of origin/main, asks to confirm, signs the
approval with the approver's key and pushes it, then runs the host's own
update over SSH. The host fetches, checks the approval, verifies the commit
signatures, and only then updates. -approve-only is for a host this machine
cannot reach: run innsegl-update on the host afterwards.

Flags:
  -checkout <dir>   the innsegl checkout; default: the one this is run in,
                    else the one used last
  -commit <commit>  server only: approve this commit, not the head of origin/main

Exit status:
  0   updated, or nothing to do
  2   usage: the command line was not understood, or no checkout was found
  37  a step failed or was refused; what it printed says why
`

// exitUpdateFailed: a step of the update failed or was refused.
const exitUpdateFailed = 37

// updateCheckoutMarkers are the files that make a folder an innsegl checkout
// this command can drive, relative to its root.
var updateCheckoutMarkers = []string{
	"Makefile",
	filepath.Join("scripts", "client-pull.sh"),
	filepath.Join("scripts", "deploy.sh"),
	filepath.Join("scripts", "deploy-approval.sh"),
}

// updateCommit admits what names a commit and nothing that could be read as
// an option or split into two arguments.
var updateCommit = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/~^-]*$`)

type updateDeps struct {
	home string
	cwd  string
	// run runs argv in dir with the terminal attached: the steps prompt,
	// ask for Touch ID and ask for sudo.
	run func(ctx context.Context, dir string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error
}

func updateCommand(args []string, stdout, stderr io.Writer) int {
	home, err := os.UserHomeDir()
	if err != nil {
		fprintf(stderr, "innsegl update: %v\n", err)
		return exitUsage
	}
	cwd, err := os.Getwd()
	if err != nil {
		cwd = ""
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runUpdate(ctx, args, os.Stdin, stdout, stderr, updateDeps{home: home, cwd: cwd, run: execUpdateStep})
}

// execUpdateStep runs one step. runUpdate is its only caller, and argv is
// built there from fixed names inside a folder checked to be a checkout.
func execUpdateStep(ctx context.Context, dir string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	// #nosec G204 -- argv only, no shell; see above.
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = dir, stdin, stdout, stderr
	return cmd.Run()
}

func runUpdate(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, d updateDeps) int {
	usage := func(why string) int {
		if why != "" {
			fprintf(stderr, "innsegl update: %s\n\n", why)
		}
		fprintf(stderr, "%s", updateUsage)
		return exitUsage
	}
	if len(args) == 0 {
		return usage("")
	}
	target, rest := args[0], args[1:]
	if target == "-h" || target == "--help" || target == "help" {
		fprintf(stdout, "%s", updateUsage)
		return exitOK
	}
	if target != "client" && target != "server" {
		return usage("`" + target + "` is not client or server")
	}

	fs := flag.NewFlagSet("innsegl update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	checkout := fs.String("checkout", "", "")
	commit := fs.String("commit", "", "")
	approveOnly := fs.Bool("approve-only", false, "")
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fprintf(stdout, "%s", updateUsage)
			return exitOK
		}
		return usage(err.Error())
	}
	switch {
	case fs.NArg() != 0:
		return usage("`" + fs.Arg(0) + "` was not understood")
	case target == "client" && (*commit != "" || *approveOnly):
		return usage("-commit and -approve-only are for `innsegl update server`")
	case *commit != "" && !updateCommit.MatchString(*commit):
		return usage("`" + *commit + "` does not name a commit")
	}

	dir, why := updateCheckout(*checkout, d)
	if why != "" {
		return usage(why)
	}

	script := func(name string, more ...string) []string {
		return append([]string{filepath.Join(dir, "scripts", name)}, more...)
	}
	named := func(argv []string) []string {
		if *commit != "" {
			return append(argv, *commit)
		}
		return argv
	}
	var steps [][]string
	switch {
	case target == "client":
		steps = [][]string{script("client-pull.sh"), {"make", "-C", dir, "update-client"}}
	case *approveOnly:
		steps = [][]string{named(script("deploy-approval.sh", "approve"))}
	default:
		steps = [][]string{named(script("deploy.sh"))}
	}
	for _, argv := range steps {
		if err := d.run(ctx, dir, argv, stdin, stdout, stderr); err != nil {
			fprintf(stderr, "innsegl update %s: %s: %v\n", target, filepath.Base(argv[0]), err)
			return exitUpdateFailed
		}
	}

	if err := rememberUpdateCheckout(d.home, dir); err != nil {
		fprintf(stderr, "innsegl update: could not record the checkout for next time: %v\n", err)
	}
	return exitOK
}

// updateCheckout says which checkout to drive: the one named; else the one
// the command is run in, from any folder inside it; else the one used last.
// The second value says why none was found.
func updateCheckout(named string, d updateDeps) (string, string) {
	if named != "" {
		abs, err := filepath.Abs(named)
		if err != nil || !isUpdateCheckout(abs) {
			return "", "`" + named + "` is not an innsegl checkout"
		}
		return abs, ""
	}
	for dir := d.cwd; dir != ""; {
		if isUpdateCheckout(dir) {
			return dir, ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if b, err := os.ReadFile(updateCheckoutRecord(d.home)); err == nil {
		if dir := strings.TrimSpace(string(b)); filepath.IsAbs(dir) && isUpdateCheckout(dir) {
			return dir, ""
		}
	}
	return "", "no innsegl checkout here and none used before: run this inside the checkout, or name it with -checkout <dir>"
}

func isUpdateCheckout(dir string) bool {
	for _, m := range updateCheckoutMarkers {
		// #nosec G703 -- dir is the operator's own: the folder they named,
		// the one they are in, or the one this command recorded for them.
		if st, err := os.Stat(filepath.Join(dir, m)); err != nil || st.IsDir() {
			return false
		}
	}
	return true
}

func updateCheckoutRecord(home string) string {
	return filepath.Join(home, ".innsegl", "client", "checkout")
}

func rememberUpdateCheckout(home, dir string) error {
	path := updateCheckoutRecord(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(dir+"\n"), 0o600)
}
