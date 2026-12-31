// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// GW-025 (PROPOSED for doc 07), #737: an upstream may begin its reply before
// the request's body has all been sent. The request body is still being
// forwarded then, so the gateway must not let the start of its own reply end
// the reading of that body: the forward comes up short, the upstream
// connection is closed for it, and the rest of the reply is lost, tool calls
// included.
func TestGW025AReplyThatBeginsBeforeTheRequestBodyEndsIsRelayedWhole(t *testing.T) {
	t.Run("the proxy alone", func(t *testing.T) {
		replyBeforeBodyEnds(t, func(p *Proxy) http.Handler { return p })
	})
	// The served gateway wraps the reply's writer. The wrapper must not hide
	// the connection from the proxy.
	t.Run("behind the Retry-After wrapper", func(t *testing.T) {
		replyBeforeBodyEnds(t, func(p *Proxy) http.Handler { return WithRetryAfterHeader(p) })
	})
}

func replyBeforeBodyEnds(t *testing.T, serve func(*Proxy) http.Handler) {
	t.Helper()
	const events = 6
	bodySeen := make(chan int, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// This upstream reads the body after it has begun to reply.
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			t.Errorf("upstream: full duplex: %v", err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		// The reply starts at once, as the headers arrive, and goes on
		// while the body is still on its way.
		for i := range events {
			cutWrite(t, w, fmt.Sprintf("event: e\ndata: {\"n\":%d}\n\n", i))
			cutFlush(t, w)
			time.Sleep(60 * time.Millisecond)
		}
		n, copyErr := io.Copy(io.Discard, r.Body)
		if copyErr != nil {
			t.Logf("upstream: reading the body ended on: %v", copyErr)
		}
		bodySeen <- int(n)
	}))
	defer upstream.Close()

	up, err := NewUpstream(upstream.URL, upstream.Client())
	if err != nil {
		t.Fatal(err)
	}
	rec := &cutRecorder{}
	gw := httptest.NewServer(serve(&Proxy{Upstream: up, OnReplyCut: rec.note}))
	defer gw.Close()

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(gw.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err = conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}

	// The body goes out in three parts, with the reply already under way
	// after the first.
	parts := []string{strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)}
	total := len(parts) * 64
	head := "POST /v1/messages HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\n" +
		"User-Agent: claude-cli/2.0\r\nX-Claude-Code-Session-Id: d5a6a1a0-0000-4000-8000-000000000025\r\n" +
		fmt.Sprintf("Content-Length: %d\r\n\r\n", total)
	if _, err = io.WriteString(conn, head+parts[0]); err != nil {
		t.Fatal(err)
	}
	for _, part := range parts[1:] {
		time.Sleep(150 * time.Millisecond)
		if _, err = io.WriteString(conn, part); err != nil {
			t.Fatal(err)
		}
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("reading the reply: %v", err)
	}
	if n := strings.Count(string(got), "event: e"); n != events {
		t.Errorf("the client got %d of the reply's %d events", n, events)
	}
	if cuts := rec.wait(t, 0); len(cuts) != 0 {
		t.Errorf("the reply was cut: %+v", cuts)
	}
	select {
	case n := <-bodySeen:
		if n != total {
			t.Errorf("the upstream got %d bytes of a %d byte body", n, total)
		}
	case <-time.After(10 * time.Second):
		t.Error("the upstream never finished reading the request body")
	}
}
