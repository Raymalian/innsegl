// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"strings"
	"testing"
)

func TestADR0071ObserveToolCallSessionPathRefusesAsDeprecated(t *testing.T) {
	for _, in := range []observeToolCallIn{
		{SessionID: "s-1", CWD: "/srv/example"},
		{SessionID: "s-1", RunID: "run-1"},
	} {
		assertSessionPathRefused(t, observeNamedIdentity(in))
	}
}

func assertSessionPathRefused(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("a session_id call resolved a run; observe_session is deprecated")
	}
	var e *Error
	if !errors.As(err, &e) || e.Class != ClassInvariantViolation {
		t.Fatalf("err = %v, want %s", err, ClassInvariantViolation)
	}
	for _, want := range []string{"session_id", "deprecated", "ADR-0071"} {
		if !strings.Contains(e.Error(), want) {
			t.Errorf("message %q does not contain %q", e.Error(), want)
		}
	}
}

// MCP-064, kept after its session-path rows went: a call naming no run is
// refused as malformed, never answered RUN_NOT_FOUND about a run nobody named.
func TestObserveToolCallNamingNoRunIsRefused(t *testing.T) {
	err := observeNamedIdentity(observeToolCallIn{Tool: "Edit", Body: "{}"})
	var e *Error
	if !errors.As(err, &e) || e.Class != ClassInvariantViolation || !strings.Contains(e.Message, "run_id is required") {
		t.Fatalf("err = %v, want %s naming run_id", err, ClassInvariantViolation)
	}
}

// ADR-0077: the MCP wire surface is deprecated as a whole. Every one of the
// eight tools says so in its tools/list description, in one identical
// sentence, one minor release ahead of the major that removes the binding
// (VERSIONING.md). The six working tools keep working; only the description
// changes.
