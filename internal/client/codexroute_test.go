// SPDX-License-Identifier: Apache-2.0

package client

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"innsegl.dev/innsegl/internal/clientjournal"
)

// Synthetic credentials, assembled so no literal resembles a live one.
var (
	routeLoginToken = "eyJ" + "synthetic" + "." + "login" + "." + "canary"
	routeAPIKey     = "sk-" + "synthetic-api-canary"
)

// OAI-024: the credential's kind selects between the two fixed Codex routes,
// so each credential reaches only its intended upstream. An unrecognised
// credential never moves to another route.
func TestOAI024CodexRouteFollowsCredentialKind(t *testing.T) {
	for _, tc := range []struct{ name, path, authorization, want string }{
		{"login token on the API route", "/v1/responses", "Bearer " + routeLoginToken, "/backend-api/codex/responses"},
		{"login token on the API catalog", "/v1/models", "Bearer " + routeLoginToken, "/backend-api/codex/models"},
		{"API key on the login route", "/backend-api/codex/responses", "Bearer " + routeAPIKey, "/v1/responses"},
		{"API key on the login catalog", "/backend-api/codex/models", "Bearer " + routeAPIKey, "/v1/models"},
		{"login token already on its route", "/backend-api/codex/responses", "Bearer " + routeLoginToken, "/backend-api/codex/responses"},
		{"API key already on its route", "/v1/responses", "Bearer " + routeAPIKey, "/v1/responses"},
		{"case-insensitive scheme", "/v1/responses", "bearer " + routeLoginToken, "/backend-api/codex/responses"},
		{"unrecognised credential stays", "/v1/responses", "Bearer provider-canary", "/v1/responses"},
		{"unrecognised credential stays on login route", "/backend-api/codex/responses", "Bearer provider-canary", "/backend-api/codex/responses"},
		{"no credential stays", "/v1/models", "", "/v1/models"},
		{"another scheme stays", "/v1/responses", "Basic " + routeLoginToken, "/v1/responses"},
		{"two-part token is not a login token", "/v1/responses", "Bearer eyJsynthetic.canary", "/v1/responses"},
		{"empty segment is not a login token", "/v1/responses", "Bearer eyJsynthetic..canary", "/v1/responses"},
		{"bare prefix is not an API key", "/backend-api/codex/responses", "Bearer sk-", "/backend-api/codex/responses"},
		{"Messages route is never moved", "/v1/messages", "Bearer " + routeLoginToken, "/v1/messages"},
		{"a longer Responses path is never moved", "/v1/responses/compact", "Bearer " + routeLoginToken, "/v1/responses/compact"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := codexRouteForCredential(tc.path, tc.authorization); got != tc.want {
				t.Fatalf("route=%s, want %s", got, tc.want)
			}
		})
	}
}

type routeRecordingTransport struct {
	hosts  chan string
	target *url.URL
	base   http.RoundTripper
}

func (rt routeRecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.hosts <- req.URL.Host + req.URL.Path
	return responsesProviderRouteTransport{target: rt.target, base: rt.base}.RoundTrip(req)
}

// OAI-024: a Codex request whose configured route disagrees with its
// credential reaches the core, and during an outage the provider, on the
// credential's own route. Both forwarding paths make the same choice.
func TestOAI024CodexCredentialSelectsRouteOnBothForwardingPaths(t *testing.T) {
	const stream = "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n"
	for _, tc := range []struct{ name, asked, credential, route, host, account string }{
		{"login token", "/v1/responses", routeLoginToken, "/backend-api/codex/responses", "chatgpt.com", "synthetic-account-canary"},
		{"API key", "/backend-api/codex/responses", routeAPIKey, "/v1/responses", "api.openai.com", ""},
	} {
		for _, mode := range []string{"core", "outage"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				core, paths := enrolled(t)
				core.Mux.HandleFunc("/_gateway/capabilities", func(w http.ResponseWriter, _ *http.Request) {
					if _, err := io.WriteString(w, `{"formats":["responses-http"]}`); err != nil {
						t.Error(err)
					}
				})
				core.Mux.HandleFunc(SessionStatementPath, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
				coreSaw := make(chan string, 2)
				for _, path := range []string{"/v1/responses", "/backend-api/codex/responses"} {
					core.Mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
						coreSaw <- r.URL.Path
						w.Header().Set(clientjournal.RecordedHeader, clientjournal.RecordedFalse)
						w.Header().Set("Content-Type", "text/event-stream")
						if _, err := io.WriteString(w, stream); err != nil {
							t.Error(err)
						}
					})
				}
				providerSaw := make(chan http.Header, 1)
				provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					providerSaw <- r.Header.Clone()
					w.Header().Set("Content-Type", "text/event-stream")
					if _, err := io.WriteString(w, stream); err != nil {
						t.Error(err)
					}
				}))
				defer provider.Close()
				srv, front, logs := startJournalClient(t, paths, nil, ServerOptions{})
				target, err := url.Parse(provider.URL)
				if err != nil {
					t.Fatal(err)
				}
				hosts := make(chan string, 1)
				srv.providerClient = &http.Client{Transport: routeRecordingTransport{hosts: hosts, target: target, base: provider.Client().Transport}}
				if !srv.responsesAvailable(httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.asked, nil)) {
					t.Fatal("missing capability")
				}
				if status, _, _ := postJSON(t, front.URL+SessionStatementPath, repoStatement(jrnRepoSession), nil); status != http.StatusNoContent {
					t.Fatalf("statement=%d", status)
				}
				if mode == "outage" {
					core.Close()
				}
				status, _, body := postJSON(t, front.URL+tc.asked, `{"input":"hello"}`, map[string]string{
					"Session-Id": jrnRepoSession, "Authorization": "Bearer " + tc.credential, "ChatGPT-Account-ID": "synthetic-account-canary",
				})
				if status != http.StatusOK {
					t.Fatalf("status=%d, body=%q, logs=%q", status, body, logs.String())
				}
				if mode == "core" {
					if got := <-coreSaw; got != tc.route {
						t.Fatalf("core route=%s, want %s", got, tc.route)
					}
				} else {
					if got, want := <-hosts, tc.host+tc.route; got != want {
						t.Fatalf("provider=%s, want %s", got, want)
					}
					h := <-providerSaw
					if h.Get("Authorization") != "Bearer "+tc.credential {
						t.Fatal("outage changed the provider credential")
					}
					if h.Get("ChatGPT-Account-ID") != tc.account {
						t.Fatal("outage sent the account identifier to the wrong provider")
					}
				}
				if strings.Contains(logs.String(), tc.credential) {
					t.Fatal("credential logged")
				}
			})
		}
	}
}
