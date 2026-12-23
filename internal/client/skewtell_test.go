// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// CLI-062 (PROPOSED for doc 07's TC-CLI): the client service keeps the
// core's source commit from the status it already reads each minute, and
// answers a session's hook whether there is a difference to say. Once for a
// session and a pair of commits: again only when either has changed.
func TestCLI062TheServiceTellsASessionOnceOfADifference(t *testing.T) {
	core, paths := enrolled(t)
	var mu sync.Mutex
	source := "4d75b88a0c11"
	core.Mux.HandleFunc(CoreStatusPath, func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		write(t, w, `{"version":"innsegl compose","source":"`+source+`","components":[{"name":"ledger","up":true}]}`)
	})
	s, err := NewServer(paths, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	s.source = "684ae3cd1f1e"
	n := &notes{}
	ask := func(session string) skewAnswer {
		t.Helper()
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, SkewPath+"?session="+session, http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var a skewAnswer
		if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		return a
	}

	if a := ask("one"); a.Tell {
		t.Fatalf("told before the core was ever read: %+v", a)
	}
	s.CheckSigning(t.Context(), n.notify)
	if st := s.Status(t.Context()); st.CoreSource != "4d75b88a0c11" || st.Source != "684ae3cd1f1e" {
		t.Fatalf("status carries source %q and core source %q", st.Source, st.CoreSource)
	}
	a := ask("one")
	if !a.Tell || a.Client != "684ae3cd1f1e" || a.Core != "4d75b88a0c11" {
		t.Fatalf("first ask = %+v, want a difference to tell", a)
	}
	if a := ask("one"); a.Tell {
		t.Errorf("the same session was told twice: %+v", a)
	}
	if a := ask("two"); !a.Tell {
		t.Errorf("another session was not told: %+v", a)
	}

	// The core moves again: that is news.
	mu.Lock()
	source = "aaaaaaaaaaaa"
	mu.Unlock()
	s.CheckSigning(t.Context(), n.notify)
	if a := ask("one"); !a.Tell || a.Core != "aaaaaaaaaaaa" {
		t.Errorf("after the core moved again: %+v, want told", a)
	}

	// The core is the client's code: nothing to say.
	mu.Lock()
	source = "684ae3cd1f1e"
	mu.Unlock()
	s.CheckSigning(t.Context(), n.notify)
	if a := ask("three"); a.Tell {
		t.Errorf("told of the same code: %+v", a)
	}
	if a := ask(""); a.Tell {
		t.Errorf("told a caller that names no session: %+v", a)
	}
}

// What is remembered is bounded: a service that runs for weeks does not
// keep every session it ever told.
func TestCLI062ToldSessionsAreBounded(t *testing.T) {
	var told skewTold
	for i := range skewToldLimit + 10 {
		told.first("s"+string(rune('a'+i%26))+string(rune('0'+i/26%10))+string(rune('0'+i/260)), "a|b")
	}
	if n := told.size(); n > skewToldLimit {
		t.Errorf("%d sessions remembered, limit %d", n, skewToldLimit)
	}
}

// The hook's side: it asks the running service on its loopback address, and
// anything that keeps it from knowing is nothing to tell.
func TestCLI062TheHookAsksTheRunningService(t *testing.T) {
	core, paths := enrolled(t)
	core.Mux.HandleFunc(CoreStatusPath, func(w http.ResponseWriter, _ *http.Request) {
		write(t, w, `{"version":"innsegl compose (commit 4d75b88a0c11, built unknown, go1.27.1 linux/amd64)","components":[]}`)
	})
	setListen(t, paths, "127.0.0.1:1")
	if skew := SkewToTell(t.Context(), paths, "one"); skew.Differ {
		t.Fatal("a difference read from a service that is not running")
	}
	srv, front, _ := startClient(t, paths)
	srv.source = "684ae3cd1f1e"
	setListen(t, paths, strings.TrimPrefix(front.URL, "http://"))
	srv.CheckSigning(t.Context(), (&notes{}).notify)

	skew := SkewToTell(t.Context(), paths, "one")
	if !skew.Differ || skew.Client != "684ae3cd1f1e" || skew.Core != "4d75b88a0c11" {
		t.Fatalf("SkewToTell = %+v, want the difference, read from an older core's version line", skew)
	}
	if skew := SkewToTell(t.Context(), paths, "one"); skew.Differ {
		t.Error("told twice")
	}
	if skew := SkewToTell(t.Context(), ClientPaths(t.TempDir()), "two"); skew.Differ {
		t.Error("a difference on a machine that is not connected")
	}
	setListen(t, paths, "192.0.2.1:28195")
	if skew := SkewToTell(t.Context(), paths, "two"); skew.Differ {
		t.Error("a difference read from a non-loopback address")
	}
}
