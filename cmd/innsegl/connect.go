// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"innsegl.dev/innsegl/internal/client"
	"innsegl.dev/innsegl/internal/hostdeps"
	"innsegl.dev/innsegl/internal/trustbackup"
)

// `innsegl connect` — RM-285 (#461), ADR-0063 decisions 2 and 4. One
// command enrols this machine with a core: it makes a key pair here, sends a
// certificate request with a single-use token, keeps the key and the
// certificate under ~/.innsegl/client, points Claude Code's managed
// settings at the local endpoint `innsegl client serve` runs, and installs
// that service.
//
// The managed settings carry the route and innsegl's own hooks, nothing
// more (RM-312): no sandbox, no allowManagedHooksOnly, no permissions, so
// the user's own status line, gh, git push and go build keep working.
// `--hardened` adds that lockdown, with the sandbox denying an agent's shell
// ~/.innsegl. `--update` moves an enrolled machine between the two without
// a token, and removes lockdown keys an earlier version wrote.
//
// Trust in the core is never taken on first use. The core's certificate is
// issued by its own CA (ADR-0066), and connect needs that CA either as a
// file (--ca) or as a fingerprint it confirms against what the core presents
// (--ca-fingerprint). The token is sent only to a core that verifies.
//
// Nothing is written before the core has answered: a refused token leaves no
// key, no settings and no service behind. And the managed settings are
// checked for writability before the token is spent, so the
// administrator's one command can run first and connect again after.

// connectDeps is what connect reaches outside the process; tests replace
// every one of them.
// exitConnectFailed: connect, pause, resume or disconnect did not complete.
// The message says what, if anything, was changed.
const exitConnectFailed = 24

type connectDeps struct {
	// codexSettings is the system managed layer, empty when Codex is absent.
	codexSettings     string
	codexUnavailable  bool
	codexCapabilities func(context.Context, string) (codexCapabilities, error)
	loadCodex         func(context.Context, client.CodexManagedConfig) error
	home              string
	binPath           func() (string, error)
	goos              string
	uid               int
	run               func(name string, args ...string) error
	now               func() time.Time
	hostname          func() (string, error)
	// underSudo: run as root through sudo; home and uid are the invoking
	// user's (connectHome).
	underSudo bool
	// loadHarness has Claude Code read the settings (connectverify.go); nil
	// means the real one.
	loadHarness func(settings string, named bool, debugFile, ca string) error
	// socket is the client service's CLI socket --disconnect asks to revoke
	// this machine on; empty means the enrolment's own (client.SocketPath).
	socket string
	// presence asks the person at this machine to confirm a disconnect,
	// with the question to show; nil is the terminal (CLI-045, #600).
	presence func(question string) error
	// lookPath finds a program on this shell's PATH; nil is exec.LookPath.
	lookPath func(string) (string, error)
	// host is the machine the preflight checks; nil is this one.
	host *hostdeps.Env
	// release is the installed copy hooks and services run (#599); empty is
	// client.ReleaseBinary().
	release string
	// writable says why the user could change the file at a path, or ""
	// when they cannot; nil is realWritable.
	writable func(path string) string
	// settingsWritable preflights the managed settings change. install=false
	// means disconnect is planned without touching the file.
	settingsWritable func(path string, cfg client.SettingsConfig, install bool) error
	writeEnrolment   func(paths client.Paths, enrolment *client.Enrolment, listen string) error
}

// realWritable is userWritable on the path with its symlinks resolved; a
// path that cannot be resolved cannot be vouched for.
func (d connectDeps) realWritable() func(string) string {
	return func(p string) string {
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			return err.Error()
		}
		return userWritable(resolved, d.uid)
	}
}

func (d connectDeps) changeable(p string) string {
	if d.writable == nil {
		return d.realWritable()(p)
	}
	return d.writable(p)
}

func (d connectDeps) checkSettingsWritable(path string, cfg client.SettingsConfig, install bool) error {
	if d.settingsWritable != nil {
		return d.settingsWritable(path, cfg, install)
	}
	if install {
		return client.CheckSettingsWritable(path, cfg)
	}
	return client.CheckUninstallSettingsWritable(path, cfg)
}

func (d connectDeps) saveEnrolment(paths client.Paths, enrolment *client.Enrolment, listen string) error {
	if d.writeEnrolment != nil {
		return d.writeEnrolment(paths, enrolment, listen)
	}
	return client.WriteEnrolment(paths, enrolment, listen)
}

func (d connectDeps) releasePath() string {
	if d.release == "" {
		return client.ReleaseBinary()
	}
	return d.release
}

// releaseRepair is what a refused binary is told to do.
const releaseRepair = "Install this build as that copy, once per build (it asks for sudo and checks the copy's hash), " +
	"then run the same command again:\n\n  make install-release    (in the innsegl checkout this binary was built in)\n\nNothing was changed."

// hookBinary is the binary connect names in the hooks, the client service
// and scheduled jobs (#599, CLI-041): one the user cannot change. That is
// this binary when it already is one, or else the installed copy when it
// holds this binary's bytes. Anything else is refused, with the repair:
// hooks run on every prompt, and a binary any agent can rebuild would run
// that agent's code as innsegl.
func (d connectDeps) hookBinary() (string, error) {
	self, err := d.binPath()
	if err != nil {
		return "", fmt.Errorf("resolving this binary's own path: %w", err)
	}
	why := d.changeable(self)
	if why == "" {
		return self, nil
	}
	release := d.releasePath()
	lead := fmt.Sprintf("hooks and the client service run only a copy of innsegl you cannot change, and %s is one you can (%s)", self, why)
	if _, err := os.Stat(release); err != nil {
		return "", fmt.Errorf("%s; no copy is installed at %s. %s", lead, release, releaseRepair)
	}
	if rwhy := d.changeable(release); rwhy != "" {
		return "", fmt.Errorf("%s; the installed copy %s can be changed too (%s): it must be owned by root, "+
			"as must every folder above it. %s", lead, release, rwhy, releaseRepair)
	}
	if !sameContent(self, release) {
		return "", fmt.Errorf("%s; the installed copy %s is another build than this one. %s", lead, release, releaseRepair)
	}
	return release, nil
}

// preflight names every dependency this machine lacks (CLI-027, #592) and
// says whether connect may go on: not when one it cannot work without is
// missing. It installs nothing.
func (d connectDeps) preflight(stderr io.Writer) bool {
	env := hostdeps.Real(d.goos, client.ClientPaths(d.home).TrustIdentity)
	if d.host != nil {
		env = *d.host
	}
	missing := hostdeps.Check(env)
	hostdeps.Report(stderr, "innsegl connect", missing)
	if hostdeps.AnyRequired(missing) {
		fprintf(stderr, "innsegl connect: install what is missing above, then run the same command again. Nothing was changed.\n")
		return false
	}
	return true
}

func (d connectDeps) look() func(string) (string, error) {
	if d.lookPath == nil {
		return exec.LookPath
	}
	return d.lookPath
}

// connectHome answers the home folder and uid connect acts for. Under sudo,
// macOS resets HOME to root's, so the enrolment in the invoking user's
// ~/.innsegl was not found and --update/--pause silently did nothing
// (measured 2026-10-02): run as root with SUDO_USER set, the invoking
// user's home and uid are the ones that count.
func connectHome(getenv func(string) string, euid int, lookup func(string) (*user.User, error),
	ownHome func() (string, error),
) (home string, uid int, underSudo bool, err error) {
	if name := getenv("SUDO_USER"); euid == 0 && name != "" && name != "root" {
		u, lerr := lookup(name)
		if lerr != nil {
			return "", 0, false, fmt.Errorf("find the home folder of %s (SUDO_USER): %w", name, lerr)
		}
		id, cerr := strconv.Atoi(u.Uid)
		if cerr != nil {
			return "", 0, false, fmt.Errorf("the uid of %s is not a number: %q", name, u.Uid)
		}
		return u.HomeDir, id, true, nil
	}
	h, herr := ownHome()
	return h, euid, false, herr
}

func defaultConnectDeps() (connectDeps, error) {
	home, uid, underSudo, err := connectHome(os.Getenv, os.Geteuid(), user.Lookup, os.UserHomeDir)
	if err != nil {
		return connectDeps{}, err
	}
	codexSettings := ""
	codexUnavailable := false
	if path := client.CodexManagedPath(runtime.GOOS); path != "" {
		if _, err := exec.LookPath("codex"); err == nil {
			codexSettings = path
		} else if _, err := os.Stat(path); err == nil {
			codexSettings = path
			codexUnavailable = true
		}
	}
	return connectDeps{
		codexSettings:    codexSettings,
		codexUnavailable: codexUnavailable,
		home:             home,
		underSudo:        underSudo,
		binPath:          innseglBinaryPath,
		goos:             runtime.GOOS,
		uid:              uid,
		run: func(name string, args ...string) error {
			out, err := exec.CommandContext(context.Background(), name, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
			}
			return nil
		},
		now:      time.Now,
		hostname: os.Hostname,
	}, nil
}

func connectCommand(args []string, stdout, stderr io.Writer) int {
	deps, err := defaultConnectDeps()
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitUsage
	}
	return runConnect(context.Background(), args, stdout, stderr, deps)
}

// defaultManagedSettingsPath is the system path Claude Code reads its
// managed settings from, the same one install.sh writes.
func defaultManagedSettingsPath(goos string) string {
	if goos == "darwin" {
		return "/Library/Application Support/ClaudeCode/managed-settings.json"
	}
	return "/etc/claude-code/managed-settings.json"
}

type connectFlags struct {
	codexAPI, codexSigning                             *bool
	token, ca, fingerprint, name, listen, settings     string
	noService, pause, resume, disconnect, update, hard bool
	replace                                            bool
	// service: with --update, also rewrite and reload the client service.
	service bool
	// egress is --egress-control's allowlist file (with --hardened).
	egress string
}

func runConnect(ctx context.Context, args []string, stdout, stderr io.Writer, deps connectDeps) int {
	var f connectFlags
	fs := flag.NewFlagSet("innsegl connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.token, "token", "", "the single-use enrolment token (ie_…)")
	fs.StringVar(&f.ca, "ca", "", "a file holding the core's CA certificate")
	fs.StringVar(&f.fingerprint, "ca-fingerprint", "", "the core CA's fingerprint, sha256:<hex>; the CA is fetched once and confirmed against it")
	fs.StringVar(&f.name, "name", "", "this installation's display name (default: the host name)")
	fs.StringVar(&f.listen, "listen", client.DefaultListen, "the loopback address the client service listens on")
	fs.StringVar(&f.settings, "managed-settings", "", "write Claude Code's managed settings here instead of the system path")
	fs.BoolVar(&f.noService, "no-service", false, "do not install or remove the user service")
	fs.BoolVar(&f.service, "service", false, "with --update: also rewrite and reload the client service (ADR-0076)")
	fs.BoolVar(&f.pause, "pause", false, "set the managed settings aside, unchanged")
	fs.BoolVar(&f.resume, "resume", false, "put paused managed settings back")
	fs.BoolVar(&f.disconnect, "disconnect", false, "remove what connect wrote: the managed settings keys, the service, ~/.innsegl/client (asks you to confirm on the terminal)")
	fs.BoolVar(&f.replace, "replace", false, "replace an existing enrollment after core verification; archives the old installation's outbox")
	fs.BoolVar(&f.update, "update", false, "rewrite this enrolled machine's managed settings to the chosen mode; no token")
	fs.StringVar(&f.egress, "egress-control", "", "with --hardened, lock the sandbox's network to the hosts in this file, one per line")
	fs.BoolVar(&f.hard, "hardened", false, "also lock the harness down: managed hooks only, bypass mode disabled, the sandbox; the user's statusLine is copied in")
	codexAPI := fs.Bool("codex-api", false, "configure ordinary Codex launches for existing API-key authentication instead of ChatGPT login")
	codexSigning := fs.Bool("codex-sign-commits", false, "enable experimental direct-shell commit signing for ordinary Codex launches (rewrites may approve the whole shell invocation)")
	fs.Usage = func() {
		fprintf(stderr, "innsegl connect - enrol this machine with an innsegl core (#461)\n\n")
		fprintf(stderr, "Usage:\n"+
			"  innsegl connect <core-url> --token <ie_…> (--ca <file> | --ca-fingerprint sha256:<hex>) [--replace]\n"+
			"                  [--hardened] [--name <n>] [--listen 127.0.0.1:28195] [--managed-settings <path>] [--no-service] [DIR…]\n"+
			"  innsegl connect --update [--hardened] [--managed-settings <path>]\n"+
			"  innsegl connect --pause | --resume | --disconnect [--managed-settings <path>]\n\n")
		fprintf(stderr, "Flags:\n")
		fs.PrintDefaults()
	}
	positional, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	fs.Visit(func(flag *flag.Flag) {
		switch flag.Name {
		case "codex-api":
			f.codexAPI = codexAPI
		case "codex-sign-commits":
			f.codexSigning = codexSigning
		}
	})
	if f.settings == "" {
		f.settings = defaultManagedSettingsPath(deps.goos)
	}

	modes := 0
	for _, m := range []bool{f.pause, f.resume, f.disconnect, f.update} {
		if m {
			modes++
		}
	}
	switch {
	case modes > 1:
		fprintf(stderr, "innsegl connect: --pause, --resume, --disconnect and --update are separate steps; give one\n")
		return exitUsage
	case modes == 1 && len(positional) > 0:
		fprintf(stderr, "innsegl connect: --pause, --resume, --disconnect and --update take no other arguments\n")
		return exitUsage
	case f.replace && modes > 0:
		fprintf(stderr, "innsegl connect: --replace is for enrolment; it cannot be combined with --pause, --resume, --disconnect or --update\n")
		return exitUsage
	case f.service && !f.update:
		fprintf(stderr, "innsegl connect: --service rewrites an enrolled machine's service; give it with --update\n")
		return exitUsage
	case f.egress != "" && !f.hard:
		fprintf(stderr, "innsegl connect: --egress-control locks the --hardened sandbox; give --hardened too\n")
		return exitUsage
	case f.hard && (f.pause || f.resume || f.disconnect):
		fprintf(stderr, "innsegl connect: --hardened chooses what connect or --update writes; --pause, --resume and --disconnect take no mode\n")
		return exitUsage
	case (f.codexAPI != nil || f.codexSigning != nil) && (f.pause || f.resume || f.disconnect):
		fprintf(stderr, "innsegl connect: Codex mode flags apply to enrollment or --update\n")
		return exitUsage
	case (f.codexAPI != nil || f.codexSigning != nil) && (deps.codexSettings == "" || deps.codexUnavailable):
		fprintf(stderr, "innsegl connect: install Codex before choosing its managed mode\n")
		return exitUsage
	case f.pause || f.resume:
		return connectPauseResume(f, stdout, stderr, deps)
	case f.disconnect:
		return connectDisconnect(ctx, f, stdout, stderr, deps)
	case f.update:
		return connectUpdate(ctx, f, stdout, stderr, deps)
	}
	if deps.underSudo {
		// Enrolment under sudo would leave root-owned files in the user's
		// home and a service running as root. connect asks for sudo itself,
		// for the one file that needs it.
		fprintf(stderr, "innsegl connect: run it without sudo; it prints the one sudo command it needs "+
			"(the managed settings) and nothing else runs as root\n")
		return exitUsage
	}
	return connectEnrol(ctx, f, positional, stdout, stderr, deps)
}

func connectPauseResume(f connectFlags, stdout, stderr io.Writer, deps connectDeps) int {
	if deps.codexSettings != "" {
		if err := client.CheckCodexPauseWritable(deps.codexSettings, f.pause); err != nil {
			return reportCodexSettingsError(err, stderr, "`innsegl connect --"+map[bool]string{true: "pause", false: "resume"}[f.pause]+"`")
		}
	}
	var err error
	verb := "paused"
	if f.pause {
		err = client.Pause(f.settings)
	} else {
		verb = "resumed"
		err = client.Resume(f.settings)
	}
	if code, done := reportNotWritable(err, stderr, ""); done {
		return code
	}
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitConnectFailed
	}
	if deps.codexSettings != "" {
		if err := client.PauseCodexSettings(deps.codexSettings, f.pause, deps.now, stdout); err != nil {
			return reportCodexSettingsError(err, stderr, "`innsegl connect --"+map[bool]string{true: "pause", false: "resume"}[f.pause]+"`")
		}
	}
	harness := "Claude Code"
	if deps.codexSettings != "" {
		harness += " and Codex"
	}
	fprintf(stdout, "innsegl connect: %s %s\ninnsegl connect: restart %s for it to take effect\n", verb, f.settings, harness)
	return exitOK
}

// reportNotWritable prints the administrator's one command for a
// *client.NotWritableError and reports whether err was one.
func reportNotWritable(err error, stderr io.Writer, then string) (int, bool) {
	var nw *client.NotWritableError
	if !errors.As(err, &nw) {
		return 0, false
	}
	fprintf(stderr, "innsegl connect: %s is not writable. Run this once, as an administrator%s:\n\n  %s\n\n", nw.Path, then, nw.Command)
	return exitConnectFailed, true
}

// userSettingsPath is the user's own Claude Code settings file, the one a
// statusLine normally lives in.
func (d connectDeps) userSettingsPath() string {
	return filepath.Join(d.home, ".claude", "settings.json")
}

// hookBinaryUse says how settingsConfig picks the binary it names.
type hookBinaryUse int

const (
	// thisBinary names the running binary: disconnect, which only looks
	// for what to remove.
	thisBinary hookBinaryUse = iota
	// preferInstalled names hookBinary's answer, or this binary when it
	// refuses: settings of the caller's own (--managed-settings) and no
	// service, which nothing loads or starts on its own.
	preferInstalled
	// requireInstalled names hookBinary's answer and refuses with it: the
	// system managed settings, which every session loads, or a client
	// service, which runs unattended.
	requireInstalled
)

// unattended says whether connect is about to write something that runs
// the binary it names with nobody choosing to: the system managed settings,
// or a client service.
func (d connectDeps) unattended(f connectFlags, service bool) hookBinaryUse {
	if f.settings == defaultManagedSettingsPath(d.goos) || service || (d.codexSettings != "" && !d.codexUnavailable) {
		return requireInstalled
	}
	return preferInstalled
}

// serviceInstalled says a client service definition is there.
func (d connectDeps) serviceInstalled() bool {
	_, err := os.Stat(d.service().Path())
	return err == nil
}

// settingsConfig is what connect writes, naming the binary use picks.
func (d connectDeps) settingsConfig(listen string, hardened bool, use hookBinaryUse) (client.SettingsConfig, error) {
	var bin string
	var err error
	if use != thisBinary {
		bin, err = d.hookBinary()
	}
	if use == thisBinary || (err != nil && use == preferInstalled) {
		if bin, err = d.binPath(); err != nil {
			err = fmt.Errorf("resolving this binary's own path: %w", err)
		}
	}
	if err != nil {
		return client.SettingsConfig{}, err
	}
	// The harness runs the hook command through a shell, unquoted, as
	// install.sh has always written it.
	if !isShellSafeForInterpolation(bin) {
		return client.SettingsConfig{}, fmt.Errorf("this binary's path %q holds characters a hook command cannot carry unquoted; install innsegl at a plain path", bin)
	}
	// The user's own statusLine: --hardened copies it into the managed
	// settings, and every other mode removes that copy. A file it cannot
	// read stops only --hardened; elsewhere no copy is assumed, so none is
	// removed.
	line, err := client.ReadStatusLine(d.userSettingsPath())
	if err != nil {
		if hardened {
			return client.SettingsConfig{}, fmt.Errorf("reading the user's statusLine to copy it: %w", err)
		}
		line = nil
	}
	return client.SettingsConfig{
		HookBin:    bin,
		LocalURL:   "http://" + listen,
		ProxyCA:    client.ClientPaths(d.home).ProxyCA,
		LogDeny:    filepath.Join(d.home, ".innsegl"),
		CAAllow:    filepath.Join(d.home, ".innsegl", "ca"),
		Hardened:   hardened,
		StatusLine: line,
	}, nil
}

// reportLeftoverJobs names a scheduled job an older innsegl installed that
// runs code from a folder the user can change, with the command that
// removes it (#599, CLI-042). It removes nothing: the job is the operator's
// to drop.
func (d connectDeps) reportLeftoverJobs(stderr io.Writer) {
	if path, remove, ok := d.service().LeftoverBackupJob(); ok {
		fprintf(stderr, "innsegl connect: %s still schedules the host backup innsegl dropped (#237). "+
			"It runs a script from a checkout, which any agent working there can change, and the ledger "+
			"backup now runs in the deployment (innsegl-backup). Remove it:\n\n  %s\n\n", path, remove)
	}
}

func (d connectDeps) service() client.Service {
	return client.Service{GOOS: d.goos, Home: d.home, UID: d.uid, Run: d.run}
}

// pinPlugins resolves each age plugin the operator's identity file names,
// as this shell finds it now, and records its absolute path and SHA-256 in
// the client folder (#598). Every later use runs only that file. A plugin
// not found, or one someone other than its owner could replace, is not
// pinned and is named here; using it is then refused until it is fixed and
// connect pins it. It answers the pins written and the ones there before.
func (d connectDeps) pinPlugins(stdout, stderr io.Writer) (pins, before []trustbackup.PluginPin) {
	paths := client.ClientPaths(d.home)
	file := client.PluginPinsFile(paths)
	before, err := trustbackup.ReadPluginPins(file)
	if err != nil {
		fprintf(stderr, "innsegl connect: %v; it is replaced\n", err)
	}
	pins, problems, err := client.PinPlugins(paths.TrustIdentity, d.look())
	if err != nil {
		fprintf(stderr, "innsegl connect: reading %s: %v; no age plugin is pinned\n", paths.TrustIdentity, err)
	}
	for _, p := range problems {
		fprintf(stderr, "innsegl connect: %s; the CA cannot be unlocked with it until it is pinned\n", p)
	}
	if err := os.MkdirAll(paths.Dir, 0o700); err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return before, before
	}
	if err := trustbackup.WritePluginPins(file, pins); err != nil {
		fprintf(stderr, "innsegl connect: recording the age plugins: %v\n", err)
		return before, before
	}
	for _, p := range pins {
		fprintf(stdout, "innsegl connect: pinned age-plugin-%s at %s (sha256 %s)\n", p.Name, p.Path, p.SHA256)
	}
	return pins, before
}

// serviceToInstall is service() with the PATH the client service needs to
// run the pinned age plugins (CLI-025, #592; #598): each pinned file's own
// directory.
func (d connectDeps) serviceToInstall(pins []trustbackup.PluginPin) client.Service {
	svc := d.service()
	svc.PATH = client.ServicePATH(d.goos, pins)
	return svc
}

// enrolledListen is the loopback address the enrolment in ~/.innsegl/client
// names, or the default.
func enrolledListen(paths client.Paths) string {
	if cfg, err := client.ReadCoreConfig(paths); err == nil && cfg.Listen != "" {
		return cfg.Listen
	}
	return client.DefaultListen
}

// recheckServerCertificate asks the core once whether its server certificate
// is public (#473) and records the answer in core.json, so a core moved to or
// from a public certificate is reached again after `connect --update` and a
// restart of the client service. A core that cannot be reached leaves
// core.json as it is.
func recheckServerCertificate(ctx context.Context, paths client.Paths, stdout, stderr io.Writer) {
	core, err := client.ReadCoreConfig(paths)
	if err != nil {
		return
	}
	cas, err := os.ReadFile(paths.CA)
	if err != nil {
		return
	}
	block, _ := pem.Decode(cas)
	if block == nil {
		return
	}
	own, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	public, err := client.ProbeServerCertificate(ctx, core.CoreURL, own)
	if err != nil {
		fprintf(stderr, "innsegl connect: could not check the core's server certificate (%v); core.json is unchanged\n", err)
		return
	}
	if public == core.PublicServer() {
		return
	}
	core.ServerCertificate = ""
	if public {
		core.ServerCertificate = client.ServerCertificatePublic
	}
	if err := client.WriteCoreConfig(paths, core); err != nil {
		fprintf(stderr, "innsegl connect: recording the core's server certificate: %v\n", err)
		return
	}
	fprintf(stdout, "innsegl connect: the core's server certificate is now %s; restart the client service: %s\n",
		map[bool]string{true: "public", false: "from its own CA"}[public], client.RestartCommand(runtime.GOOS))
}

// connectUpdate rewrites an enrolled machine's managed settings to the mode
// chosen now, from the enrolment already in ~/.innsegl/client: no token and
// no service change; it asks the core once whether its server certificate is
// public (recheckServerCertificate).
func connectUpdate(ctx context.Context, f connectFlags, stdout, stderr io.Writer, deps connectDeps) int {
	paths := client.ClientPaths(deps.home)
	if _, err := os.Stat(paths.Core); err != nil {
		fprintf(stderr, "innsegl connect: this machine is not connected (%s is missing); "+
			"--update rewrites an enrolled machine's settings. Run `innsegl connect <core-url> --token ...` first.\n", paths.Core)
		return exitConnectFailed
	}
	if !deps.preflight(stderr) {
		return exitConnectFailed
	}
	settings, err := deps.settingsConfig(enrolledListen(paths), f.hard, deps.unattended(f, f.service || deps.serviceInstalled()))
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitConnectFailed
	}
	if settings.EgressAllowlist, err = readAllowlist(f.egress); err != nil {
		fprintf(stderr, "innsegl connect: --egress-control: %v\n", err)
		return exitConnectFailed
	}
	again := "`innsegl connect --update`"
	if f.hard {
		again = "`innsegl connect --update --hardened`"
	}
	if err = deps.checkCodexSettings(f, settings, true); err != nil {
		return reportCodexSetupError(err, stderr)
	}
	// RM-329: the settings name the proxy CA; it exists before they do.
	if err = client.EnsureProxyCA(paths, deps.uid, deps.underSudo); err != nil {
		fprintf(stderr, "innsegl connect: the client's proxy CA: %v\n", err)
		return exitConnectFailed
	}
	recheckServerCertificate(ctx, paths, stdout, stderr)
	err = client.InstallSettings(f.settings, settings, deps.now, stdout)
	if code, done := reportNotWritable(err, stderr, ", then run "+again+" again"); done {
		return code
	}
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitConnectFailed
	}
	if code := verifyHarnessLoaded(deps, f.settings, f.settings != defaultManagedSettingsPath(deps.goos), settings.ProxyCA, stdout, stderr); code != exitOK {
		return code
	}
	mode := "the route and innsegl's hooks only"
	if f.hard {
		mode = "hardened"
	}
	fprintf(stdout, "innsegl connect: managed settings %s are %s\ninnsegl connect: restart Claude Code for it to take effect\n", f.settings, mode)
	// #598: --update is the repair for a refused plugin, so it pins again.
	// The service reads the pins at each unlock; only its PATH is fixed at
	// start, so a pinned plugin whose directory moved (an upgrade) rewrites
	// and restarts an installed service on its own.
	pins, before := deps.pinPlugins(stdout, stderr)
	def, statErr := os.ReadFile(deps.service().Path())
	moved := statErr == nil && client.ServicePATH(deps.goos, pins) != client.ServicePATH(deps.goos, before)
	// #599 (CLI-042): an installed service that starts any other binary than
	// the hooks now run (the checkout build an earlier connect named) moves
	// onto it here.
	elsewhere := statErr == nil && serviceProgram(deps.goos, def) != settings.HookBin
	// ADR-0076: a machine enrolled before a change to the service definition
	// gets it here, without a token. Otherwise only when asked: RM-312's
	// --update changes no service on its own.
	defer deps.reportLeftoverJobs(stderr)
	if f.service || moved || elsewhere {
		if err := deps.serviceToInstall(pins).Install(settings.HookBin); err != nil {
			fprintf(stderr, "innsegl connect: reinstalling the client service: %v\n", err)
			return exitConnectFailed
		}
		fprintf(stdout, "innsegl connect: rewrote and restarted the client service (%s)\n", deps.service().Path())
	}
	if err := deps.installCodexSettings(ctx, f, settings, stdout); err != nil {
		return reportCodexSetupError(err, stderr)
	}
	return exitOK
}

func connectDisconnect(ctx context.Context, f connectFlags, stdout, stderr io.Writer, deps connectDeps) int {
	paths := client.ClientPaths(deps.home)
	// CLI-045 (#600): an enrolled machine is revoked on the core below; the
	// person at it confirms first, before anything changes.
	if cfg, cerr := client.ReadCoreConfig(paths); cerr == nil {
		question := fmt.Sprintf("innsegl connect: this will revoke this machine (installation %s) on %s; its "+
			"agents stop being recorded there, and it can only enrol again with a new token.",
			cfg.InstallationID, cfg.CoreURL)
		if perr := deps.askPresence(question); perr != nil {
			fprintf(stderr, "innsegl connect: %v. Nothing was changed.\n", perr)
			return exitConnectFailed
		}
	}
	settings, err := deps.settingsConfig(enrolledListen(paths), false, thisBinary)
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitConnectFailed
	}
	err = deps.checkSettingsWritable(f.settings, settings, false)
	if code, done := reportNotWritable(err, stderr, ", then run `innsegl connect --disconnect` again"); done {
		return code
	}
	if err != nil {
		fprintf(stderr, "innsegl connect: checking managed settings: %v\n", err)
		return exitConnectFailed
	}
	if err = deps.checkCodexSettings(f, settings, false); err != nil {
		return reportCodexSettingsError(err, stderr, "`innsegl connect --disconnect`")
	}
	err = client.UninstallSettings(f.settings, settings, deps.now, stdout)
	if code, done := reportNotWritable(err, stderr, ", then run `innsegl connect --disconnect` again"); done {
		return code
	}
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitConnectFailed
	}
	if deps.codexSettings != "" {
		if err := client.UninstallCodexSettings(deps.codexSettings, deps.now, stdout); err != nil {
			return reportCodexSettingsError(err, stderr, "`innsegl connect --disconnect`")
		}
	}
	// Revoke the installation on the core while this machine still holds the
	// key that proves it is this installation (#490). A core that cannot be
	// reached does not stop the disconnect; it is said, with where to finish.
	revokedOnCore := false
	if _, statErr := os.Stat(paths.Core); statErr == nil {
		if rerr := client.RevokeInstallation(ctx, paths, deps.socket); rerr != nil {
			fprintf(stderr, "innsegl connect: the core could not revoke this machine (%v); its installation is "+
				"still active on the core. Revoke it from the Account page, under Machines.\n", rerr)
		} else {
			revokedOnCore = true
		}
	}
	if !f.noService {
		if err := deps.service().Uninstall(); err != nil {
			fprintf(stderr, "innsegl connect: removing the client service: %v\n", err)
		}
	}
	if err := os.RemoveAll(paths.Dir); err != nil {
		fprintf(stderr, "innsegl connect: removing %s: %v\n", paths.Dir, err)
		return exitConnectFailed
	}
	fprintf(stdout, "innsegl connect: removed %s\n", paths.Dir)
	if revokedOnCore {
		fprintf(stdout, "innsegl connect: this machine's installation is revoked on the core\n")
	}
	fprintf(stdout, "innsegl connect: disconnected; restart Claude Code for the settings change to take effect.\n")
	return exitOK
}

func connectEnrol(ctx context.Context, f connectFlags, positional []string, stdout, stderr io.Writer, deps connectDeps) int {
	if len(positional) == 0 {
		fprintf(stderr, "innsegl connect: the core's URL is required\n")
		return exitUsage
	}
	coreURL := strings.TrimSuffix(positional[0], "/")
	dirs := positional[1:]
	if u, err := url.Parse(coreURL); err != nil || u.Scheme != "https" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") {
		fprintf(stderr, "innsegl connect: the core URL %q is not https://<name>[:port]\n", positional[0])
		return exitUsage
	}
	if !client.ValidToken(f.token) {
		fprintf(stderr, "innsegl connect: --token must be an enrolment token, ie_<16 hex>_<64 hex>\n")
		return exitUsage
	}
	if (f.ca == "") == (f.fingerprint == "") {
		fprintf(stderr, "innsegl connect: give exactly one of --ca <file> or --ca-fingerprint sha256:<hex>; "+
			"the core's CA is never trusted on first use\n")
		return exitUsage
	}
	if err := client.CheckLoopback(f.listen); err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitUsage
	}
	if !deps.preflight(stderr) {
		return exitConnectFailed
	}
	paths := client.ClientPaths(deps.home)
	replacing := false
	oldInstallationID := ""
	if old, err := client.ReadCoreConfig(paths); err == nil {
		if !f.replace {
			fprintf(stderr, "innsegl connect: this machine is already connected (%s). "+
				"Use `--replace` with a fresh token to verify a new certificate; pending old-installation records are archived.\n", paths.Core)
			return exitConnectFailed
		}
		if strings.TrimSuffix(old.CoreURL, "/") != coreURL {
			fprintf(stderr, "innsegl connect: --replace must use the currently configured core %s; disconnect before changing cores\n", old.CoreURL)
			return exitConnectFailed
		}
		replacing = true
		oldInstallationID = old.InstallationID
	} else if !errors.Is(err, client.ErrNotEnrolled) {
		fprintf(stderr, "innsegl connect: reading the current enrollment: %v\n", err)
		return exitConnectFailed
	}
	settings, err := deps.settingsConfig(f.listen, f.hard, deps.unattended(f, !f.noService))
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitConnectFailed
	}
	if settings.EgressAllowlist, err = readAllowlist(f.egress); err != nil {
		fprintf(stderr, "innsegl connect: --egress-control: %v\n", err)
		return exitConnectFailed
	}
	err = deps.checkSettingsWritable(f.settings, settings, true)
	if code, done := reportNotWritable(err, stderr, ", then run the same `innsegl connect` again (the token is not spent yet)"); done {
		return code
	}
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitConnectFailed
	}

	if err = deps.checkCodexSettings(f, settings, true); err != nil {
		return reportCodexSettingsError(err, stderr, "the same enrollment command (the token has not been spent)")
	}

	ca, err := connectCA(ctx, f, coreURL)
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\nNothing was written.\n", err)
		return exitConnectFailed
	}
	name := f.name
	if name == "" {
		if name, err = deps.hostname(); err != nil || name == "" {
			name = "innsegl-client"
		}
	}
	enrolment, err := client.Enrol(ctx, client.EnrolOptions{CoreURL: coreURL, Token: f.token, Name: name, CA: ca})
	if errors.Is(err, client.ErrUnauthorized) {
		fprintf(stderr, "innsegl connect: %v. Nothing was written; ask for a new token.\n", err)
		return exitConnectFailed
	}
	if err != nil {
		fprintf(stderr, "innsegl connect: enrolling: %v\nNothing was written.\n", err)
		return exitConnectFailed
	}
	if err = client.VerifyEnrolment(ctx, enrolment); err != nil {
		fprintf(stderr, "innsegl connect: the core issued installation %s but did not accept its certificate: %v\n"+
			"The existing local enrollment and outbox were left in place. Ask for a fresh token before retrying.\n",
			enrolment.InstallationID, err)
		return exitConnectFailed
	}
	archivedOutbox := ""
	var revoker *client.InstallationRevoker
	if replacing {
		revoker, err = client.PrepareInstallationRevoker(paths)
		if err != nil {
			fprintf(stderr, "innsegl connect: preparing prior-installation cleanup: %v\nNothing was replaced.\n", err)
			return exitConnectFailed
		}
		defer revoker.Close()
		archivedOutbox, err = client.ArchiveOutboxForReplacement(paths, oldInstallationID)
		if err != nil {
			fprintf(stderr, "innsegl connect: the new certificate is verified, but the old outbox could not be safely separated: %v\n"+
				"Nothing was replaced. Resolve the outbox issue and retry with a fresh token.\n", err)
			return exitConnectFailed
		}
	}
	var credentialCleanupErr error
	if err = deps.saveEnrolment(paths, enrolment, f.listen); err != nil {
		if errors.Is(err, client.ErrEnrolmentCommitted) {
			credentialCleanupErr = err
			fprintf(stderr, "innsegl connect: the new credentials were installed, but cleanup needs attention: %v\n", err)
		} else {
			fprintf(stderr, "innsegl connect: writing %s: %v\n", paths.Dir, err)
			if restoreErr := client.RestoreOutboxAfterFailedReplacement(paths, archivedOutbox); restoreErr != nil {
				fprintf(stderr, "innsegl connect: restoring the old outbox failed: %v\n", restoreErr)
			}
			return exitConnectFailed
		}
	}
	var priorRevokeErr error
	if revoker != nil {
		if revokeErr := revoker.Revoke(ctx); revokeErr != nil {
			if errors.Is(revokeErr, client.ErrCredentialRefused) {
				fprintf(stderr, "innsegl connect: the prior certificate is refused; the prior installation may need cleanup in the core's Machines page\n")
			} else {
				priorRevokeErr = revokeErr
				fprintf(stderr, "innsegl connect: the new enrollment is installed, but the prior installation could not be revoked: %v\n"+
					"Revoke the prior installation from the core's Machines page.\n", revokeErr)
			}
		}
	}
	fprintf(stdout, "innsegl connect: enrolled as installation %s; the certificate expires %s\n",
		enrolment.InstallationID, enrolment.ExpiresAt.UTC().Format(time.RFC3339))
	if archivedOutbox != "" {
		fprintf(stdout, "innsegl connect: prior installation outbox preserved at %s; it will not be replayed under the replacement identity\n", archivedOutbox)
	}
	if enrolment.Key.Hardware() {
		fprintf(stdout, "innsegl connect: the machine key is in the Secure Enclave; it cannot be copied off this Mac\n")
	} else {
		fprintf(stdout, "innsegl connect: the machine key is %s (0600)\n", paths.Key)
	}

	// RM-329: the settings name the proxy CA; it exists before they do.
	if err = client.EnsureProxyCA(paths, deps.uid, false); err != nil {
		fprintf(stderr, "innsegl connect: the client's proxy CA: %v\n", err)
		return exitConnectFailed
	}
	err = client.InstallSettings(f.settings, settings, deps.now, stdout)
	if code, done := reportNotWritable(err, stderr, ""); done {
		return code
	}
	if err != nil {
		fprintf(stderr, "innsegl connect: %v\n", err)
		return exitConnectFailed
	}
	if code := verifyHarnessLoaded(deps, f.settings, f.settings != defaultManagedSettingsPath(deps.goos), settings.ProxyCA, stdout, stderr); code != exitOK {
		return code
	}

	failed := priorRevokeErr != nil || credentialCleanupErr != nil
	pins, _ := deps.pinPlugins(stdout, stderr)
	if f.noService {
		fprintf(stdout, "innsegl connect: --no-service: run `%s client serve` yourself; the managed settings point at http://%s\n",
			settings.HookBin, f.listen)
	} else if err := deps.serviceToInstall(pins).Install(settings.HookBin); err != nil {
		fprintf(stderr, "innsegl connect: installing the client service: %v\n"+
			"  Run `%s client serve` yourself until it is fixed.\n", err, settings.HookBin)
		failed = true
	} else {
		fprintf(stdout, "innsegl connect: installed and started the client service (%s)\n", deps.service().Path())
	}

	deps.reportLeftoverJobs(stderr)
	for _, dir := range dirs {
		if runLinkInstall(ctx, filepath.Clean(dir), stdout, stderr) != exitOK {
			failed = true
		}
	}

	if err := deps.installCodexSettings(ctx, f, settings, stdout); err != nil {
		return reportCodexSetupError(err, stderr)
	}
	fprintf(stdout, "\nConnected to %s.\nManaged settings: %s\nLocal endpoint:   http://%s\n"+
		"Restart Claude Code for the settings to take effect.\n", coreURL, f.settings, f.listen)
	if failed {
		return exitConnectFailed
	}
	return exitOK
}

// connectCA returns the core's CA, from --ca or fetched and confirmed by
// --ca-fingerprint.
func connectCA(ctx context.Context, f connectFlags, coreURL string) (*x509.Certificate, error) {
	if f.fingerprint != "" {
		return client.FetchCA(ctx, coreURL, f.fingerprint)
	}
	text, err := os.ReadFile(f.ca)
	if err != nil {
		return nil, fmt.Errorf("reading --ca: %w", err)
	}
	block, _ := pem.Decode(text)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("--ca %s holds no PEM certificate", f.ca)
	}
	return x509.ParseCertificate(block.Bytes)
}

// readAllowlist reads --egress-control's file: one host per line, with blank
// lines and lines starting with # ignored. No file is no allowlist.
func readAllowlist(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	// #nosec G304 -- the operator's own file, named on their command line.
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var hosts []string
	for _, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hosts = append(hosts, line)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("%s names no host", path)
	}
	return hosts, nil
}
