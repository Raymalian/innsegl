// SPDX-License-Identifier: Apache-2.0

// Package version reports the build identity of the innsegl binary.
//
// The values are stamped at link time by the Makefile:
//
//	go build -ldflags "-X innsegl.dev/innsegl/internal/version.version=v0.1.0 ..."
//
// An unstamped build (go build ./..., go test ./...) reports "dev", which is
// deliberately not a plausible release version.
package version

import (
	"fmt"
	"runtime"
)

// Stamped at link time; never assign to these at run time.
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
	// source is the last commit that changed the runtime's sources: what the
	// core's image is stamped with as its commit, and what a workstation's
	// build is stamped with beside its own commit. Empty means the commit.
	source = ""
)

// Version returns the release version, or "dev" for an unstamped build.
func Version() string { return version }

// String returns a single-line build identity suitable for `innsegl version`.
func String() string {
	return fmt.Sprintf("innsegl %s (commit %s, built %s, %s %s/%s)",
		version, commit, date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// Source returns the commit this build's runtime sources last changed in. A
// client and a core with the same Source run the same code, whatever commit
// each was checked out at.
func Source() string { return sourceOf(source, commit) }

func sourceOf(source, commit string) string {
	if source != "" {
		return source
	}
	return commit
}
