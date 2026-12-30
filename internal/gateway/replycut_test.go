// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// cutRecorder collects what Proxy.OnReplyCut was told.
type cutRecorder struct {
	mu   sync.Mutex
	cuts []ReplyCut
}

func (c *cutRecorder) note(cut ReplyCut) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cuts = append(c.cuts, cut)
}

func (c *cutRecorder) wait(t *testing.T, n int) []ReplyCut {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		got := append([]ReplyCut(nil), c.cuts...)
		c.mu.Unlock()
		if len(got) >= n || time.Now().After(deadline) {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// cutWrite, cutFlush and cutDrop are an upstream's moves in these cases:
// send some of a reply, push it out, and drop the connection.
func cutWrite(t *testing.T, w http.ResponseWriter, s string) {
	t.Helper()
	if _, err := io.WriteString(w, s); err != nil {
		t.Errorf("upstream: write: %v", err)
	}
}

func cutFlush(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	f, ok := w.(http.Flusher)
	if !ok {
		t.Error("upstream: ResponseWriter is not a Flusher")
		return
	}
	f.Flush()
}

func cutDrop(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	h, ok := w.(http.Hijacker)
	if !ok {
		t.Error("upstream: ResponseWriter is not a Hijacker")
		return
	}
	conn, _, err := h.Hijack()
	if err != nil {
		t.Errorf("upstream: hijack: %v", err)
		return
	}
	if err := conn.Close(); err != nil {
		t.Errorf("upstream: close: %v", err)
	}
}

// cutDrain reads a reply to wherever it ends. A reply cut short ends in an
// error by design, so the error is noted, not failed on.
func cutDrain(t *testing.T, resp *http.Response) {
	t.Helper()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Logf("the reply ended with: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Logf("closing the reply: %v", err)
	}
}

func cutTestRequest(t *testing.T, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url+"/v1/messages", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(headerClaudeCodeSessionID, validSessionID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("gateway request: %v", err)
	}
	return resp
}

// GW-021 (PROPOSED for doc 07, #737): a reply the upstream cut short is
// forwarded as far as it got, because its status is already on the wire, and
// is reported: which side ended it, and how many bytes had been relayed. A
// reply cut short carries tool calls nobody observed, and before this
// nothing said so.
func TestGW021AReplyTheUpstreamCutShortIsReported(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		// Promise more than is sent, then drop the connection.
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		cutWrite(t, w, "event: message_start\ndata: {}\n\n")
		cutFlush(t, w)
		cutDrop(t, w)
	}))
	defer upstream.Close()

	up, err := NewUpstream(upstream.URL, upstream.Client())
	if err != nil {
		t.Fatal(err)
	}
	rec := &cutRecorder{}
	gw := httptest.NewServer(&Proxy{Upstream: up, OnReplyCut: rec.note})
	defer gw.Close()

	resp := cutTestRequest(t, gw.URL) //nolint:bodyclose // cutDrain closes it
	cutDrain(t, resp)

	cuts := rec.wait(t, 1)
	if len(cuts) != 1 {
		t.Fatalf("OnReplyCut was called %d times, want once", len(cuts))
	}
	if cuts[0].Side != ReplyCutByUpstream {
		t.Errorf("Side = %q, want %q", cuts[0].Side, ReplyCutByUpstream)
	}
	if cuts[0].Relayed != int64(len("event: message_start\ndata: {}\n\n")) {
		t.Errorf("Relayed = %d, want the bytes that did arrive", cuts[0].Relayed)
	}
	if cuts[0].Err == nil {
		t.Error("Err is nil, want the read's own error")
	}
}

func TestGW021AReplyTheClientLeftIsReportedAsTheClients(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		cutWrite(t, w, "event: message_start\ndata: {}\n\n")
		cutFlush(t, w)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer func() { close(release); upstream.Close() }()

	up, err := NewUpstream(upstream.URL, upstream.Client())
	if err != nil {
		t.Fatal(err)
	}
	rec := &cutRecorder{}
	gw := httptest.NewServer(&Proxy{Upstream: up, OnReplyCut: rec.note})
	defer gw.Close()

	resp := cutTestRequest(t, gw.URL)
	buf := make([]byte, 16)
	if _, err := resp.Body.Read(buf); err != nil {
		t.Fatalf("first read: %v", err)
	}
	if err := resp.Body.Close(); err != nil { // the client walks away mid-reply
		t.Logf("closing the reply: %v", err)
	}

	cuts := rec.wait(t, 1)
	if len(cuts) != 1 {
		t.Fatalf("OnReplyCut was called %d times, want once", len(cuts))
	}
	if cuts[0].Side != ReplyCutByClient {
		t.Errorf("Side = %q, want %q", cuts[0].Side, ReplyCutByClient)
	}
}

func TestGW021ACompleteReplyIsNotReported(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		cutWrite(t, w, "event: message_stop\ndata: {}\n\n")
	}))
	defer upstream.Close()

	up, err := NewUpstream(upstream.URL, upstream.Client())
	if err != nil {
		t.Fatal(err)
	}
	rec := &cutRecorder{}
	gw := httptest.NewServer(&Proxy{Upstream: up, OnReplyCut: rec.note})
	defer gw.Close()

	resp := cutTestRequest(t, gw.URL) //nolint:bodyclose // cutDrain closes it
	cutDrain(t, resp)

	time.Sleep(100 * time.Millisecond)
	if cuts := rec.wait(t, 0); len(cuts) != 0 {
		t.Fatalf("a complete reply was reported as cut: %+v", cuts)
	}
}
