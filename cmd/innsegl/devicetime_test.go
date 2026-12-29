// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The person at this machine reads `innsegl status` and `innsegl doctor`
// beside their own clock. Every time in them is on that clock, with the
// offset, whoever wrote it: the command, the client service, or the core in
// the middle of a sentence. The core cannot do it: it does not know the
// reader's zone.

var utcTime = regexp.MustCompile(`T\d\d:\d\d:\d\dZ`)

func TestStatusShowsTimesOnThisMachinesClock(t *testing.T) {
	deps := statusFixtureLocal(t,
		`[{"name":"signing","up":true,"detail":"a certificate was issued at 2026-12-29T09:57:12Z"},`+
			`{"name":"worm canary","up":true,"detail":"passed 2026-12-29T08:21:12Z, every 24h0m0s"}]`, true,
		`{"core_reachable":true,"revoked":false,"certificate_expires_at":"2026-12-29T22:22:20Z",`+
			`"unrouted_sessions":[{"session_id":"s-unrouted","repo":"github.com/acme/app",`+
			`"first_seen":"2026-12-18T17:00:00Z","last_activity":"2026-12-18T17:54:38Z"}]}`)
	zone := time.FixedZone("CET", 60*60)
	deps.now = func() time.Time { return time.Date(2026, 12, 29, 11, 3, 11, 0, zone) }
	var out, errOut bytes.Buffer
	if code := runStatus(t.Context(), nil, &out, &errOut, deps); code != exitOK {
		t.Fatalf("exit %d; stderr:\n%s", code, errOut.String())
	}
	for _, want := range []string{
		"certificate until 2026-12-29T23:22:20+01:00",
		"a certificate was issued at 2026-12-29T10:57:12+01:00",
		"passed 2026-12-29T09:21:12+01:00, every 24h0m0s",
		"last 2026-12-18T18:54:38+01:00",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout lacks %q", want)
		}
	}
	if left := utcTime.FindAllString(out.String(), -1); len(left) != 0 {
		t.Errorf("times still in UTC: %q", left)
	}
	if t.Failed() {
		t.Logf("stdout:\n%s", out.String())
	}
}

// A failing signing probe is its own line, outside the table.
func TestStatusShowsSinceWhenSigningFailsOnThisMachinesClock(t *testing.T) {
	deps := statusFixture(t, `[{"name":"signing","up":false,`+
		`"detail":"FAILING since 2026-07-01T09:00:00Z — the CA refused the certificate"}]`, true)
	zone := time.FixedZone("CEST", 2*60*60)
	deps.now = func() time.Time { return time.Date(2026, 7, 1, 12, 0, 0, 0, zone) }
	var out, errOut bytes.Buffer
	if code := runStatus(t.Context(), nil, &out, &errOut, deps); code == exitOK {
		t.Fatalf("exit 0 with signing failing; stdout:\n%s", out.String())
	}
	want := "signing: FAILING since 2026-07-01T11:00:00+02:00 — the CA refused the certificate\n"
	if !strings.Contains(out.String(), want) {
		t.Errorf("stdout lacks %q:\n%s", want, out.String())
	}
}

func TestDoctorShowsTimesOnThisMachinesClock(t *testing.T) {
	d := newDoctorRun(t, healthyDoctorCore())
	zone := time.FixedZone("CET", 60*60)
	d.now = func() time.Time { return time.Now().In(zone) }
	code, out := d.run(t)
	if code != exitOK {
		t.Fatalf("a working chain: exit %d\n%s", code, out)
	}
	for _, want := range []string{
		`certificate until \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+01:00`,
		`signing: OK \(probe passed \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+01:00\)`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("doctor does not print %q:\n%s", want, out)
		}
	}
	if left := utcTime.FindAllString(out, -1); len(left) != 0 {
		t.Errorf("times still in UTC: %q", left)
	}
}

func TestTimesInShowsATimeInASentenceAndLeavesNamesAlone(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, in, want string }{
		{"winter", "issued at 2026-12-29T09:57:12Z", "issued at 2026-12-29T10:57:12+01:00"},
		{"summer", "issued at 2026-07-01T09:57:12Z", "issued at 2026-07-01T11:57:12+02:00"},
		{"past midnight", "until 2026-12-31T23:30:00Z", "until 2027-01-01T00:30:00+01:00"},
		{"another offset, in brackets", "(since 2026-10-06T05:00:00-04:00)", "(since 2026-10-06T11:00:00+02:00)"},
		{"its own offset", "built 2026-12-24T20:05:06+01:00, go1.27", "built 2026-12-24T20:05:06+01:00, go1.27"},
		{"two, and a comma", "2026-12-29T09:00:00Z 2026-12-29T10:00:00Z, x", "2026-12-29T10:00:00+01:00 2026-12-29T11:00:00+01:00, x"},
		{"a fraction", "at 2026-12-29T09:57:12.345Z", "at 2026-12-29T10:57:12+01:00"},
		{"a backup's name", "newest trust-backup-20261225T065139Z.tar.age", "newest trust-backup-20261225T065139Z.tar.age"},
		{"inside a path", "open /x/run-2026-12-29T09:57:12Z.log", "open /x/run-2026-12-29T09:57:12Z.log"},
		{"a date", "expires 2036-10-08", "expires 2036-10-08"},
		{"not a time", "at 2026-13-45T99:00:00Z", "at 2026-13-45T99:00:00Z"},
	} {
		if got := timesIn(berlin, c.in); got != c.want {
			t.Errorf("%s: %q became %q, want %q", c.name, c.in, got, c.want)
		}
	}
	// A machine set to UTC sees what it saw before.
	if got := timesIn(time.UTC, "at 2026-12-29T09:57:12Z"); got != "at 2026-12-29T09:57:12Z" {
		t.Errorf("in UTC: %q", got)
	}
}

// What stands around a time can come from the network, and the zone from the
// environment. The text is passed on byte for byte, the zone's name is never
// printed, and a time can only become digits, "T", ":", "-", "+" and "Z": it
// has no way to carry a command, a format verb or an escape sequence.
func TestTimesInGivesATimeNoWayToCarryAnythingElse(t *testing.T) {
	const at, shown = "2026-12-29T09:57:12Z", "2026-12-29T10:57:12+01:00"
	zone := time.FixedZone("$(touch x)", 60*60)
	for _, around := range [][2]string{
		{"$(touch x) ", "; touch x"},
		{"`touch x` ", " && touch x"},
		{"a\n", "\n| sh"},
		{"' ", "'"},
		{`" `, `"`},
		{"%s%n ", "%[1]d"},
		{"\x1b[31m ", "\x1b[0m"},
		{"\xff\xfe ", "\x00"},
	} {
		in, want := around[0]+at+around[1], around[0]+shown+around[1]
		if got := timesIn(zone, in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}
