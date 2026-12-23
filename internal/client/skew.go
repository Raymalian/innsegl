// SPDX-License-Identifier: Apache-2.0

package client

import (
	"regexp"
	"strings"
)

// Skew is a client and a core built from different code.
type Skew struct {
	Differ       bool
	Client, Core string
}

var (
	sourceCommit    = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	versionsCommit  = regexp.MustCompile(`\(commit ([0-9a-f]{7,40}),`)
	shownCommitSize = 12
)

// CodeDiffers compares the source commit a client and a core were built
// from: the last commit that changed the runtime's sources, which is what
// the core's image is stamped with (version.Source). coreVersion is the
// core's version line, read for the commit when the core is too old to say
// its source. Anything that is not a clean commit name on both sides finds
// nothing: an unstamped build, a build from changed files, a core that did
// not answer.
func CodeDiffers(clientSource, coreSource, coreVersion string) Skew {
	coreSource = coreSourceOf(coreSource, coreVersion)
	if !sourceCommit.MatchString(clientSource) || !sourceCommit.MatchString(coreSource) {
		return Skew{}
	}
	if strings.HasPrefix(clientSource, coreSource) || strings.HasPrefix(coreSource, clientSource) {
		return Skew{}
	}
	short := func(s string) string {
		if len(s) > shownCommitSize {
			return s[:shownCommitSize]
		}
		return s
	}
	return Skew{Differ: true, Client: short(clientSource), Core: short(coreSource)}
}

// Line is the one sentence said for a skew, and empty when there is none.
// It is fixed text and two commit names, nothing a core or a file chose.
func (s Skew) Line() string {
	if !s.Differ {
		return ""
	}
	return "this client is built from " + s.Client + " and the core from " + s.Core +
		": run `innsegl update client`, or `innsegl update server` if that finds nothing new"
}
