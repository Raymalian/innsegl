// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// SkewPath is where a session's hook asks this machine's client service
// whether the client and the core are built from different code, and
// whether this session has heard it (CLI-062). Loopback only, like the
// status beside it. A POST: asking marks the session told.
const SkewPath = "/_client/skew"

// skewAnswer is the answer. Two commit names and a yes or no: the sentence
// a session is given is built by the hook from the names (Skew.Line), never
// carried here.
type skewAnswer struct {
	Client string `json:"client,omitempty"`
	Core   string `json:"core,omitempty"`
	Tell   bool   `json:"tell"`
}

// skewToldLimit bounds what is remembered. Past it everything is forgotten,
// and a session still open hears the line once more.
const skewToldLimit = 512

// skewTold is which session heard of which difference.
type skewTold struct {
	mu   sync.Mutex
	told map[string]string
}

// first reports whether this session has not yet heard this pair, and
// remembers that it now has.
func (t *skewTold) first(session, pair string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.told[session] == pair {
		return false
	}
	if t.told == nil || len(t.told) >= skewToldLimit {
		t.told = map[string]string{}
	}
	t.told[session] = pair
	return true
}

func (t *skewTold) size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.told)
}

// coreSourceOf is the core's source commit from its status: the field, or
// from a core too old to have it, the commit in its version line.
func coreSourceOf(source, versionLine string) string {
	if source != "" {
		return source
	}
	if m := versionsCommit.FindStringSubmatch(versionLine); m != nil {
		return m[1]
	}
	return ""
}

func (s *Server) serveSkew(w http.ResponseWriter, r *http.Request) {
	var a skewAnswer
	session := r.URL.Query().Get("session")
	if cs := s.coreSource.Load(); cs != nil && session != "" && r.Method == http.MethodPost {
		if skew := CodeDiffers(s.source, *cs, ""); skew.Differ {
			a = skewAnswer{Client: skew.Client, Core: skew.Core,
				Tell: s.skewTold.first(session, skew.Client+"|"+skew.Core)}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(a); err != nil {
		s.log.Printf("answering the version question: %v", err)
	}
}

// skewToTellTimeout bounds the hook's question: every user turn waits on it.
const skewToTellTimeout = 500 * time.Millisecond

// SkewToTell asks this machine's client service whether this session is to
// be told that the client and the core are built from different code.
// Anything that keeps it from knowing -- no enrolment, no service, an
// address that is not loopback, an older service -- is nothing to tell.
func SkewToTell(ctx context.Context, paths Paths, session string) Skew {
	cfg, err := ReadCoreConfig(paths)
	if err != nil || session == "" {
		return Skew{}
	}
	listen := cfg.Listen
	if listen == "" {
		listen = DefaultListen
	}
	if CheckLoopback(listen) != nil {
		return Skew{}
	}
	ctx, cancel := context.WithTimeout(ctx, skewToTellTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+listen+SkewPath+"?session="+url.QueryEscape(session), http.NoBody)
	if err != nil {
		return Skew{}
	}
	// Never through a proxy: a shell inside a harness carries HTTPS_PROXY
	// pointing at this same service.
	rt := &http.Transport{Proxy: nil}
	defer rt.CloseIdleConnections()
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return Skew{}
	}
	defer func() { _ = resp.Body.Close() }()
	var a skewAnswer
	if resp.StatusCode != http.StatusOK ||
		json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&a) != nil || !a.Tell {
		return Skew{}
	}
	// Checked again here: what is said is built from two names that are
	// commits, whatever answered on that port.
	return CodeDiffers(a.Client, a.Core, "")
}
