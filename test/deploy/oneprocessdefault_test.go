// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"context"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// RM-211 (#339). One-process mode is built into the compose file, not a flag.
//
// The reconciler's SPIRE pass runs only with the MCP's admin identity, so only
// when the reconciler runs inside the MCP (ADR-0056). That arrangement was an
// overlay file and a Makefile flag, and a redeploy that forgot the flag
// brought the separate containers back and turned the pass off without a
// word. So a PLAIN `docker compose up` of the shipped files has to be the
// one-process arrangement, and the separate containers have to be something a
// deployment asks for by name: the `separate` profile.
func TestRM211OneProcessIsBuiltIn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := deploytest.ComposeUsable(ctx); err != nil {
		t.Skipf("skipping RM-211: %v", err)
	}
	t.Setenv("INNSEGL_MCP_ALSO", "")
	t.Setenv("INNSEGL_CORE_ALSO", "")

	for _, files := range [][]string{
		{"deploy/compose/innsegl.yml"},
	} {
		plain := deploytest.InterpolateComposeProfiles(ctx, t, "innsegl-segments", nil, files...)

		also, _ := plain.Env("innsegl-core", "INNSEGL_CORE_ALSO")
		have := map[string]bool{}
		for _, name := range strings.Split(also, ",") {
			have[strings.TrimSpace(name)] = true
		}
		for _, want := range []string{"seal", "reconcile", "reap", "gateway"} {
			if !have[want] {
				t.Errorf("%v with no profile: innsegl-core's INNSEGL_CORE_ALSO = %q, which does not run %s",
					files, also, want)
			}
		}
		for _, folded := range []string{"innsegl-sealer", "innsegl-reconciler"} {
			if _, ok := plain.Services[folded]; ok {
				t.Errorf("%v with no profile starts %s; it runs inside the MCP unless --profile separate asks for it",
					files, folded)
			}
		}

		// The multi-replica topology (doc 05 §2) still has both, by name.
		separate := deploytest.InterpolateComposeProfiles(ctx, t, "innsegl-segments", []string{"separate"}, files...)
		for _, folded := range []string{"innsegl-sealer", "innsegl-reconciler"} {
			if _, ok := separate.Services[folded]; !ok {
				t.Errorf("%v with --profile separate does not declare %s", files, folded)
			}
		}
	}

	// And the loop list is still the operator's to set: the separate
	// topology runs the MCP with the reaper alone.
	t.Setenv("INNSEGL_MCP_ALSO", "reap")
	cfg := deploytest.InterpolateComposeProfiles(ctx, t, "innsegl-segments", []string{"separate"}, "deploy/compose/innsegl.yml")
	if also, _ := cfg.Env("innsegl-core", "INNSEGL_CORE_ALSO"); also != "reap" {
		t.Errorf("INNSEGL_MCP_ALSO=reap is not honoured: innsegl-core gets %q", also)
	}
}

func TestENG020ComposeUsesCoreEnvironmentNames(t *testing.T) {
	ctx := t.Context()
	if err := deploytest.ComposeUsable(ctx); err != nil {
		t.Skipf("skipping ENG-020: %v", err)
	}
	t.Setenv("INNSEGL_CORE_ALSO", "")
	t.Setenv("INNSEGL_MCP_ALSO", "reap")
	t.Setenv("INNSEGL_CORE_HEALTH_PORT", "")
	t.Setenv("INNSEGL_MCP_HEALTH_PORT", "39081")

	check := func(wantAlso, wantHealthPort string) {
		t.Helper()
		cfg := deploytest.InterpolateComposeProfiles(ctx, t, "innsegl-segments", nil, "deploy/compose/innsegl.yml")
		for name, want := range map[string]string{
			"INNSEGL_CORE_ALSO": wantAlso, "INNSEGL_CORE_HEALTH_LISTEN": "0.0.0.0:8081",
			"INNSEGL_CORE_LOG_DIR": "/agentlog", "INNSEGL_CORE_MESSAGE_KEY_DIR": "/message-key",
		} {
			if got, _ := cfg.Env("innsegl-core", name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
		for _, port := range cfg.Service(t, "innsegl-core").Ports {
			if port.Target == 8081 && port.Published == wantHealthPort && port.HostIP == "127.0.0.1" {
				return
			}
		}
		t.Errorf("health port %s missing on loopback", wantHealthPort)
	}
	check("reap", "39081")
	t.Setenv("INNSEGL_CORE_ALSO", "gateway")
	t.Setenv("INNSEGL_CORE_HEALTH_PORT", "39082")
	check("gateway", "39082")
}
