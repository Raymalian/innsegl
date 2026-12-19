// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

// RM-189 — the health response says whether the service is up, and nothing
// about which repositories it serves. Anyone who can reach a health probe
// could otherwise read the deployment's list of projects off it.
func TestRM189HealthResponseNamesNoRepository(t *testing.T) {
	srv, _ := testServer(t)

	a := get(t, srv.URL, "/api/v1/health")
	if a.status != http.StatusOK {
		t.Fatalf("GET /api/v1/health: %d", a.status)
	}
	if bytes.Contains(a.body, []byte(fixtureRepo)) {
		t.Errorf("the health response names the served repository %q:\n%s", fixtureRepo, a.body)
	}

	var fields map[string]json.RawMessage
	decodeBody(t, a, &fields)
	if _, ok := fields["repos"]; ok {
		t.Errorf("the health response carries a %q field:\n%s", "repos", a.body)
	}
}

func TestAUTH001HealthDiagnosticsRequireAnOperator(t *testing.T) {
	h := newOrgHarness(t, roleOwner, true)
	const health = "/api/v1/health"
	const diagnostics = "/api/v1/account/health"
	for _, cookie := range [][]*http.Cookie{nil, {h.cookie}} {
		a := get(t, h.srv.URL, health, cookie...)
		if a.status != http.StatusOK || string(bytes.TrimSpace(a.body)) != `{"auth":{"enrolled":true}}` {
			t.Fatalf("unexpected health response: %d %s", a.status, a.body)
		}
	}
	if a := get(t, h.srv.URL, diagnostics); a.status != http.StatusUnauthorized {
		t.Errorf("anonymous diagnostics = %d, want 401", a.status)
	}
	for _, tc := range []struct {
		role     string
		operator bool
		status   int
	}{
		{roleOwner, true, http.StatusOK},
		{roleAdmin, true, http.StatusOK},
		{roleMember, true, http.StatusForbidden},
		{roleOwner, false, http.StatusForbidden},
	} {
		h.orgs.mu.Lock()
		h.orgs.memberships[h.userID] = []OrgMembership{{AccountID: orgA, Role: tc.role, Operator: tc.operator}}
		h.orgs.mu.Unlock()
		a := get(t, h.srv.URL, diagnostics, h.cookie)
		if a.status != tc.status {
			t.Errorf("diagnostics with role %s (operator %v) = %d, want %d", tc.role, tc.operator, a.status, tc.status)
			continue
		}
		if tc.status == http.StatusOK {
			var report Health
			decodeBody(t, a, &report)
			if len(report.Database.Probes) == 0 || report.Database.Writable() || report.Resolver == nil || report.TrustExpiries == nil {
				t.Errorf("operator diagnostics missing report fields: %s", a.body)
			}
		}
	}
}

// ADR-0073: the health response carries when each CA in use expires, so the
// dashboard can warn a year and 90 days ahead. Always a list: empty when the
// deployment has no trust history to read them from, never absent.
func TestHealthCarriesTheTrustExpiries(t *testing.T) {
	h := newOrgHarness(t, roleOwner, true)
	a := get(t, h.srv.URL, "/api/v1/account/health", h.cookie)
	var fields map[string]json.RawMessage
	decodeBody(t, a, &fields)
	if _, ok := fields["trust_problems"]; !ok {
		t.Errorf("the health response carries no trust_problems:\n%s", a.body)
	}
	raw, ok := fields["trust_expiries"]
	if !ok {
		t.Fatalf("the health response carries no trust_expiries:\n%s", a.body)
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		t.Errorf("trust_expiries is not a list: %s", raw)
	}
}
