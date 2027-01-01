// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"innsegl.dev/innsegl/internal/client"
	"innsegl.dev/innsegl/internal/signprobe"
	"innsegl.dev/innsegl/internal/trustbackup"
	"innsegl.dev/innsegl/internal/trusthistory"
	"innsegl.dev/innsegl/internal/version"
)

// `innsegl status` (#472): from an enrolled machine, what is up, what is
// down, the versions, and this machine's scope. Exit 1 names what is down.

type statusDeps struct {
	home string
	// socket overrides the client service's CLI socket; empty means the
	// enrolment's own (client.SocketPath).
	socket string
	// now is this machine's clock, and its zone is the one times are shown
	// in; nil is time.Now.
	now func() time.Time
}

func statusCommand(args []string, stdout, stderr io.Writer) int {
	home, err := os.UserHomeDir()
	if err != nil {
		fprintf(stderr, "innsegl status: %v\n", err)
		return exitUsage
	}
	return runStatus(context.Background(), args, stdout, stderr, statusDeps{home: home})
}

func runStatus(ctx context.Context, args []string, stdout, stderr io.Writer, deps statusDeps) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	verbose := fs.Bool("v", false, "print each finding (unrouted sessions, branches the mirror is behind on) whole, with what to do")
	fs.Usage = func() {
		fprintf(stderr, "usage: innsegl status [-v]\n\nSay what is up and down between this machine and its core, "+
			"the versions, and what this machine may record. Exits 1 naming whatever is down.\n\n"+
			"  -v  print each finding (unrouted sessions, branches the mirror is behind on) whole, with what to do\n")
	}
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return exitOK
	} else if err != nil || fs.NArg() != 0 {
		fs.Usage()
		return exitUsage
	}
	paths := client.ClientPaths(deps.home)
	cfg, configErr := client.ReadCoreConfig(paths)
	if configErr != nil {
		fprintf(stderr, "innsegl status: this machine is not connected to a core (%v)\n", configErr)
		return exitConnectFailed
	}

	now := deps.now
	if now == nil {
		now = time.Now
	}
	var down []string
	table := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	tw := deviceTimes{w: table, zone: now().Location()}
	line := func(name string, up bool, detail string) {
		state := "up"
		if !up {
			state = "DOWN"
			down = append(down, name)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", name, state, detail)
	}
	fmt.Fprintf(tw, "this binary\t\t%s\n", version.String())

	local := deps.socket
	if local == "" {
		local = client.SocketPath(paths)
	}
	var unrouted []client.UnroutedSession
	clientSource := ""
	if svc, err := localClientStatus(ctx, local); err != nil {
		line("client service", false, "not answering at "+local+"; start it: "+client.RestartCommand(runtime.GOOS))
		_, refusedErr := os.Stat(paths.Refused)
		_, legacyErr := os.Stat(paths.Revoked)
		if refusedErr == nil || legacyErr == nil {
			line("certificate recovery", false, "saved credential refusal (cause unknown); renewal is not running; "+client.RecoveryInstruction(cfg.CoreURL, paths.CA))
		}
	} else {
		detail := "certificate until " + svc.CertificateExpiresAt
		if svc.CredentialRefused || svc.Revoked {
			detail = "the core refused this certificate (cause unknown); " + client.RecoveryInstruction(cfg.CoreURL, paths.CA)
			if svc.Recovery != nil && (svc.Recovery.State == "retrying" || svc.Recovery.State == "recovering") {
				detail = "the core refused this traffic certificate (cause unknown); automatic device recovery is " + svc.Recovery.State + "; to work without capture, run innsegl connect --pause and restart the harness"
			}
		}
		line("client service", !svc.CredentialRefused && !svc.Revoked, detail)
		if r := svc.Recovery; r != nil && r.State != "ready" {
			detail := r.State
			if r.Error != "" {
				detail += "; " + r.Error
			}
			if !r.LastAttempt.IsZero() {
				detail += "; last attempt " + r.LastAttempt.UTC().Format(time.RFC3339)
			}
			if !r.LastSuccess.IsZero() {
				detail += "; last renewal " + r.LastSuccess.UTC().Format(time.RFC3339)
			}
			if !r.NextRetry.IsZero() {
				detail += "; next retry " + r.NextRetry.UTC().Format(time.RFC3339)
			}
			if r.Action != "" {
				detail += "; " + r.Action
			}
			line("certificate recovery", false, detail)
		}
		unrouted = svc.Unrouted
		clientSource = svc.Source
	}

	body, err := client.FetchCoreStatus(ctx, paths, local)
	if err != nil {
		line("core", false, err.Error())
	} else {
		var st coreStatus
		if jerr := json.Unmarshal(body, &st); jerr != nil {
			line("core", false, "unreadable status: "+jerr.Error())
		} else {
			// #868: two commits, named apart. The program's moves only when
			// its own sources change; the deployment's moves with every update.
			line("core", true, "program "+st.Version)
			if st.Deployed != "" {
				fmt.Fprintf(tw, "deployment\t\tat commit %s\n", st.Deployed)
			} else {
				fmt.Fprintf(tw, "deployment\t\tnot reported by this core\n")
			}
			// CLI-062: the service and the core built from different code.
			if skew := client.CodeDiffers(clientSource, st.Source, st.Version); skew.Differ {
				fmt.Fprintf(tw, "versions\tWARN\t%s\n", skew.Line())
			}
			for _, c := range st.Components {
				if c.Name == signprobe.ReportName && !c.Up {
					// RM-339: one line, untabulated, that reads as a
					// sentence: `signing: FAILING since <time> — <reason>`.
					down = append(down, c.Name)
					fmt.Fprintf(tw, "%s: %s\n", c.Name, c.Detail)
					continue
				}
				line(c.Name, c.Up, c.Detail)
			}
			// ADR-0073: a CA near expiry, or a sentinel that stopped
			// verifying, is a WARN line. Neither is an outage, so neither
			// changes the exit status.
			for _, e := range st.TrustExpiries {
				fmt.Fprintf(tw, "%s\t\texpires %s\n", e.Name, e.NotAfter.Format(time.DateOnly))
				if e.Warning != trusthistory.WarningNone {
					fmt.Fprintf(tw, "trust\tWARN\tthe %s %s on %s\n", e.Name, e.Warning,
						e.NotAfter.Format(time.DateOnly))
				}
			}
			for _, p := range st.TrustProblems {
				fmt.Fprintf(tw, "trust\tWARN\t%s (since %s)\n", p.Text, p.Since.UTC().Format(time.RFC3339))
			}
			if sc := st.ServerCertificate; sc != nil {
				fmt.Fprintf(tw, "server certificate\t\t%s\n", describeServerCert(*sc))
			}
			in := st.Installation
			repos := strings.Join(in.Repos, ", ")
			if len(in.Repos) == 0 || (len(in.Repos) == 1 && in.Repos[0] == "*") {
				repos = "all repositories"
			}
			fmt.Fprintf(tw, "this machine\t%s\t%s, %s, %s, %s\n", in.Status, in.Name, in.Kind, in.Organisation, repos)
		}
	}
	found := unroutedLines(tw, unrouted, *verbose)
	trustBackupLine(tw, paths, now)
	found = mirrorBehindLines(tw, paths, *verbose) || found
	if found && !*verbose {
		fmt.Fprintf(tw, "\t\teach finding in full, and what to do: innsegl status -v\n")
	}
	if err := table.Flush(); err != nil {
		return exitConnectFailed
	}
	if len(down) > 0 {
		fprintf(stderr, "innsegl status: down: %s\n", strings.Join(down, ", "))
		return exitConnectFailed
	}
	return exitOK
}

type localStatus struct {
	Recovery             *client.RecoveryStatus   `json:"recovery,omitempty"`
	Revoked              bool                     `json:"revoked"`
	CredentialRefused    bool                     `json:"credential_refused"`
	CertificateExpiresAt string                   `json:"certificate_expires_at"`
	Unrouted             []client.UnroutedSession `json:"unrouted_sessions"`
	Version              string                   `json:"version"`
	Source               string                   `json:"source"`
}

// unroutedLines warns for each session whose model traffic did not pass
// through innsegl (RM-319). A finding, not an outage: the exit status stays.
//
// Short unless verbose (CLI-055): the repository, the session and when. The
// sentence of advice is the same for every session and is printed with -v.
// It reports whether there was anything to say.
func unroutedLines(tw io.Writer, sessions []client.UnroutedSession, verbose bool) bool {
	for _, s := range sessions {
		if !verbose {
			fmt.Fprintf(tw, "unrouted\tWARN\t%s: session %s, last %s, not recorded\n",
				s.Repo, s.SessionID, s.LastActivity.UTC().Format(time.RFC3339))
			continue
		}
		fmt.Fprintf(tw, "unrouted\tWARN\tsession %s in %s sent model traffic that did not pass through "+
			"innsegl, last at %s; it is not recorded. Start it again after `innsegl connect`\n",
			s.SessionID, s.Repo, s.LastActivity.UTC().Format(time.RFC3339))
	}
	return len(sessions) > 0
}

// localStatusTimeout is longer than the client's own probe of the core
// (internal/client's reachable, three seconds): a core outage makes the
// client's status that slow, and must not read as the client being down.
const localStatusTimeout = 8 * time.Second

// localClientStatus asks the client service for its status on its CLI
// socket (#600).
func localClientStatus(ctx context.Context, socket string) (localStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, localStatusTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, client.SocketBase+client.StatusPath, http.NoBody)
	if err != nil {
		return localStatus{}, err
	}
	rt := client.SocketTransport(socket)
	defer rt.CloseIdleConnections()
	resp, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil {
		return localStatus{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var st localStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st); err != nil {
		return localStatus{}, err
	}
	return st, nil
}

// trustBackupStale is how old the newest local copy of the trust-key backup
// may be before status warns (ADR-0074). The core writes one a day, so two
// days is one missed day and then some.
const trustBackupStale = 48 * time.Hour

// trustBackupLine says how old the newest local copy of the core's trust-key
// backup is. Missing or stale is a WARN line; like the trust lines above, it
// does not change the exit status.
func trustBackupLine(tw io.Writer, paths client.Paths, now func() time.Time) {
	newest, err := (&trustbackup.Store{Dir: paths.TrustBackups}).Latest()
	if err != nil {
		fmt.Fprintf(tw, "trust backup\tWARN\tno local copy in %s; the client service fetches it on the "+
			"operator's machine, or run `innsegl trust-backup fetch`\n", paths.TrustBackups)
		return
	}
	age := now().Sub(newest.CreatedAt)
	state := ""
	if age > trustBackupStale {
		state = "WARN"
	}
	fmt.Fprintf(tw, "trust backup\t%s\tnewest %s, %s old\n", state, newest.Name, roughAge(age))
}

// mirrorBehindLines warns for each branch whose push the core's mirror
// refused as a rewrite (SNAP-009, #465). A warning, not an outage: the
// commits are signed and recorded either way; what is behind is the copy the
// reconciler's rebase pass walks.
//
// Short unless verbose (CLI-055): one line per repository with the count and
// the branch names. MEASURED 2026-12-22: eleven branches made eleven lines,
// each ending in the same 330 characters of advice, above which the answer
// to "is anything down" was lost. It reports whether there was anything to
// say.
func mirrorBehindLines(tw io.Writer, paths client.Paths, verbose bool) bool {
	behind, err := client.ReadMirrorBehind(paths)
	if err != nil {
		fmt.Fprintf(tw, "mirror\tWARN\tcannot read what the mirror refused: %v\n", err)
		return false
	}
	if !verbose {
		var repos []string
		byRepo := map[string][]string{}
		for _, b := range behind {
			if _, seen := byRepo[b.Repo]; !seen {
				repos = append(repos, b.Repo)
			}
			byRepo[b.Repo] = append(byRepo[b.Repo], b.Branch)
		}
		sort.Strings(repos)
		for _, repo := range repos {
			branches := byRepo[repo]
			sort.Strings(branches)
			noun := "branches"
			if len(branches) == 1 {
				noun = "branch"
			}
			fmt.Fprintf(tw, "mirror\tWARN\t%s: %d %s behind: %s\n", repo, len(branches), noun,
				namesWithin(branches, mirrorNamesWidth-len(repo)))
		}
		return len(behind) > 0
	}
	for _, b := range behind {
		fmt.Fprintf(tw, "mirror\tWARN\tthe core's copy of %s in %s is behind since %s: %s. "+
			"The mirror keeps no rewrites: once a branch has reached it, merge rather than rebase "+
			"or amend, or carry on under a new branch name. Signed commits are kept either way; "+
			"the next push of this branch the mirror takes clears this\n",
			b.Branch, b.Repo, b.Since.UTC().Format(time.RFC3339), b.Reason)
	}
	return len(behind) > 0
}

// mirrorNamesWidth is the room a short mirror line has for a repository and
// its branch names, so the whole line stays under 120 characters.
const mirrorNamesWidth = 70

// namesWithin joins as many names as fit in width and says how many more
// there are. The first name is always printed.
func namesWithin(names []string, width int) string {
	out := ""
	for i, n := range names {
		next := out
		if i > 0 {
			next += ", "
		}
		next += n
		if i > 0 && len(next) > width {
			return fmt.Sprintf("%s and %d more", out, len(names)-i)
		}
		out = next
	}
	return out
}

// roughAge is an age a person reads at a glance: minutes, hours or days.
func roughAge(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}
