// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"io"
)

// exitCredentialUnusable reports that the command could not issue an
// enrollment code or credential because a dependency was unavailable.
const exitCredentialUnusable = 19

func adminCredentialCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		adminCredentialUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "help", "-h", "--help":
		adminCredentialUsage(stdout)
		return exitOK
	case "enrol-code":
		return adminCredentialEnrolCode(args[1:], stdout, stderr)
	default:
		fprintf(stderr, "innsegl admin-credential: unknown verb %q\n\n", args[0])
		adminCredentialUsage(stderr)
		return exitUsage
	}
}

func adminCredentialUsage(w io.Writer) {
	fprintf(w, "innsegl admin-credential - issue a dashboard passkey enrollment code\n\n")
	fprintf(w, "Usage:\n  innsegl admin-credential enrol-code [flags]\n\n")
	fprintf(w, "Exit status:\n")
	fprintf(w, "  %d  the command completed\n", exitOK)
	fprintf(w, "  %d  the command line was not understood\n", exitUsage)
	fprintf(w, "  %d  UNUSABLE - the command could not do its job\n", exitCredentialUnusable)
}

func adminCredentialParse(fs *flag.FlagSet, args []string) (int, bool) {
	redactCredentialDefaults(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK, false
		}
		return exitUsage, false
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return exitUsage, false
	}
	return exitOK, true
}
