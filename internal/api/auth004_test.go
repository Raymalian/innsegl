// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestAUTH004LoginBeginThrottlesBeforePersisting(t *testing.T) {
	srv, _, store := testServerConfigured(t)
	for range 5 {
		a := do(t, http.MethodPost, srv.URL+"/api/v1/auth/login/begin", "{}")
		if a.status != http.StatusOK {
			t.Fatalf("login begin within limit: %d %s", a.status, a.body)
		}
	}
	a := do(t, http.MethodPost, srv.URL+"/api/v1/auth/login/begin", "{}")
	var count int
	if err := store.pool.QueryRow(t.Context(), "SELECT count(*) FROM innsegl_auth.webauthn_ceremonies WHERE kind = 'login'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if a.status != http.StatusTooManyRequests || a.header.Get("Retry-After") == "" || count != 5 {
		t.Errorf("throttled request: HTTP %d, Retry-After %q, stored login ceremonies %d", a.status, a.header.Get("Retry-After"), count)
	}
}

func TestAUTH004LoginCeremonyCapAndExpiryCleanup(t *testing.T) {
	srv, _, store := testServerConfigured(t)
	ctx := t.Context()
	_, err := store.pool.Exec(ctx, `
		INSERT INTO innsegl_auth.webauthn_ceremonies (ceremony_id, kind, session_data, expires_at)
		SELECT 'pending-' || n, 'login', '{}'::jsonb, clock_timestamp() + interval '10 minutes'
		  FROM generate_series(1, 511) AS n
		UNION ALL SELECT 'expired-login', 'login', '{}', clock_timestamp() - interval '1 minute'
		UNION ALL SELECT 'expired-register', 'register', '{}', clock_timestamp() - interval '1 minute'`)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, saveErr := store.SaveCeremony(ctx, "login", []byte("{}"), "", "", time.Minute)
			results <- saveErr
		}()
	}
	accepted := 0
	for range 2 {
		switch saveErr := <-results; {
		case saveErr == nil:
			accepted++
		case !errors.Is(saveErr, errLoginCeremonyCapacity):
			t.Fatal(saveErr)
		}
	}
	a := do(t, http.MethodPost, srv.URL+"/api/v1/auth/login/begin", "{}")
	if a.status != http.StatusTooManyRequests || a.header.Get("Retry-After") == "" {
		t.Errorf("login begin at capacity: HTTP %d, Retry-After %q", a.status, a.header.Get("Retry-After"))
	}
	var pending, expiredLogin, unrelated int
	err = store.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE kind = 'login' AND expires_at > clock_timestamp()),
		count(*) FILTER (WHERE ceremony_id = 'expired-login'), count(*) FILTER (WHERE ceremony_id = 'expired-register')
		FROM innsegl_auth.webauthn_ceremonies`).Scan(&pending, &expiredLogin, &unrelated)
	if err != nil {
		t.Fatal(err)
	}
	if accepted != 1 || pending != 512 || expiredLogin != 0 || unrelated != 1 {
		t.Errorf("accepted %d, pending %d, expired login %d, unrelated %d", accepted, pending, expiredLogin, unrelated)
	}
}

func TestAUTH004LoginRateLimitBoundsSourcesAndResets(t *testing.T) {
	now := time.Now()
	var limiter loginLimiter
	for i := range loginProcessLimit {
		peer := net.JoinHostPort("192.0.2."+strconv.Itoa(i+1), "1234")
		if wait := limiter.allow(peer, now); wait != 0 {
			t.Fatalf("request %d with a distinct peer was limited for %v", i+1, wait)
		}
	}
	const extraPeer = "192.0.2.200:4321"
	if wait := limiter.allow(extraPeer, now); wait != loginRateWindow || len(limiter.sources) != loginProcessLimit {
		t.Fatalf("process limit: wait %v, %d tracked peers", wait, len(limiter.sources))
	}
	if wait := limiter.allow(extraPeer, now.Add(loginRateWindow)); wait != 0 || len(limiter.sources) != 1 {
		t.Fatalf("new window: wait %v, %d tracked peers", wait, len(limiter.sources))
	}
	for range loginSourceLimit {
		if wait := limiter.allow("[2001:db8::1]:1", now.Add(loginRateWindow)); wait != 0 {
			t.Fatalf("IPv6 peer within source limit was limited for %v", wait)
		}
	}
	if wait := limiter.allow("[2001:db8::2]:2", now.Add(loginRateWindow)); wait != loginRateWindow {
		t.Fatalf("same IPv6 prefix should be limited for %v, got %v", loginRateWindow, wait)
	}
}

// AUTH-004 (C): forged/replayed assertion, reused code, cross-origin request
// → refused. The reused-code case is auth002_test.go's
// TestAUTH002AUsedCodeIsRefused, named here rather than duplicated.

// A login assertion whose signature does not verify against the enrolled
// public key — the software authenticator signs with a SECOND, unrelated
// key — is refused rather than silently accepted.
func TestAUTH004AForgedAssertionIsRefused(t *testing.T) {
	srv, _, cookie := testServerWithSession(t)
	whoAmI := get(t, srv.URL, "/api/v1/auth/session", cookie)
	var status SessionStatus
	decodeBody(t, whoAmI, &status)
	if !status.Authenticated {
		t.Fatal("no signed-in session to attack")
	}

	beginResp := do(t, http.MethodPost, srv.URL+"/api/v1/auth/login/begin", "{}")
	if beginResp.status != http.StatusOK {
		t.Fatalf("login/begin: %d: %s", beginResp.status, beginResp.body)
	}
	var assertion loginCeremonyResponse
	if err := json.Unmarshal(beginResp.body, &assertion); err != nil {
		t.Fatalf("decoding login/begin: %v", err)
	}

	// A different authenticator — a different private key, and no
	// credential this deployment ever registered — answers the same
	// challenge. Its assertion's signature cannot verify against any
	// enrolled public key, forged or not.
	forger := newSoftAuthenticator(t)
	credentialBody, aerr := forger.Assert(assertion.CredentialAssertion, testWebAuthnConfig.RPOrigin,
		"not-a-real-user-handle")
	if aerr != nil {
		t.Fatalf("Assert: %v", aerr)
	}

	finishBody, err := json.Marshal(map[string]any{
		"ceremony_id": assertion.CeremonyID,
		"credential":  json.RawMessage(credentialBody),
	})
	if err != nil {
		t.Fatalf("encoding login/finish: %v", err)
	}
	finish := do(t, http.MethodPost, srv.URL+"/api/v1/auth/login/finish", string(finishBody))
	if finish.status != http.StatusUnauthorized {
		t.Fatalf("a forged assertion returned %d, want 401: %s", finish.status, finish.body)
	}
}

// The SAME finished ceremony, replayed a second time with the identical
// request body, finds nothing: LoadAndConsumeCeremony deletes on read. The
// first attempt, from the actually-enrolled authenticator, succeeds — so the
// second's refusal is provably about replay, not about an assertion that
// was never going to verify in the first place.
func TestAUTH004AReplayedCeremonyIsRefused(t *testing.T) {
	srv, _, authStore := testServerConfigured(t)
	auth, cookie := enrolTestUser(t, srv.URL, authStore)
	userID, _, ok := verifySessionToken(t, authStore, cookie.Value)
	if !ok {
		t.Fatal("the session enrolTestUser just created does not verify")
	}

	beginResp := do(t, http.MethodPost, srv.URL+"/api/v1/auth/login/begin", "{}")
	if beginResp.status != http.StatusOK {
		t.Fatalf("login/begin: %d: %s", beginResp.status, beginResp.body)
	}
	var assertion loginCeremonyResponse
	if err := json.Unmarshal(beginResp.body, &assertion); err != nil {
		t.Fatalf("decoding login/begin: %v", err)
	}

	credentialBody, aerr := auth.Assert(assertion.CredentialAssertion, testWebAuthnConfig.RPOrigin, userID)
	if aerr != nil {
		t.Fatalf("Assert: %v", aerr)
	}
	finishBody, err := json.Marshal(map[string]any{
		"ceremony_id": assertion.CeremonyID,
		"credential":  json.RawMessage(credentialBody),
	})
	if err != nil {
		t.Fatalf("encoding login/finish: %v", err)
	}

	first := do(t, http.MethodPost, srv.URL+"/api/v1/auth/login/finish", string(finishBody))
	if first.status != http.StatusOK {
		t.Fatalf("the enrolled authenticator's own sign-in was refused: %d: %s", first.status, first.body)
	}

	second := do(t, http.MethodPost, srv.URL+"/api/v1/auth/login/finish", string(finishBody))
	if second.status != http.StatusUnauthorized {
		t.Fatalf("replaying the same, already-consumed ceremony returned %d, want 401", second.status)
	}
}

// A POST to the sign-in surface whose Origin header names a different
// origin than this deployment's own is refused before any ceremony logic
// runs.
func TestAUTH004ACrossOriginRequestIsRefused(t *testing.T) {
	srv, _, _ := testServerConfigured(t)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/api/v1/auth/login/begin", nil)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	req.Header.Set("Origin", "https://attacker.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST login/begin with a foreign Origin: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a cross-origin POST returned %d, want 403", resp.StatusCode)
	}
}

// The matching origin is, correctly, not refused by the origin check (it may
// still be refused for other reasons, which is not what this case is about).
func TestAUTH004ASameOriginRequestIsNotRefusedByTheOriginCheck(t *testing.T) {
	srv, _, _ := testServerConfigured(t)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/api/v1/auth/login/begin", nil)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	req.Header.Set("Origin", testWebAuthnConfig.RPOrigin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST login/begin with the matching Origin: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		t.Fatal("a same-origin request was refused by the origin check")
	}
}
