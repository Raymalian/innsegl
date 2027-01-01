// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"context"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// OPS-256 (proposed for doc 07) — the core can say which commit the
// deployment is at (#868). `make update` keeps that in a marker on the host,
// which no container sees, so the update also writes it to a volume the core
// mounts read-only and reads per request. The commit is not a setting of the
// core: a definition that named it would restart the core on every update,
// which ADR-0088 exists to avoid.
func TestOPS256TheCoreReadsTheDeployedCommitFromAVolumeTheUpdateWrites(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := deploytest.ComposeUsable(ctx); err != nil {
		t.Skipf("skipping OPS-256: %v", err)
	}
	cfg := deploytest.InterpolateComposeProfiles(ctx, t, "innsegl-deployed", nil, "deploy/compose/innsegl.yml")

	marker, _ := cfg.Env("innsegl-core", "INNSEGL_DEPLOYED_MARKER")
	if marker == "" {
		t.Fatal("innsegl-core is told of no deployed-commit marker (INNSEGL_DEPLOYED_MARKER)")
	}
	mounted := false
	for _, v := range cfg.Service(t, "innsegl-core").Volumes {
		if v.Source == "innsegl-deployed" && v.Target == path.Dir(marker) {
			mounted = true
			if !v.ReadOnly {
				t.Error("innsegl-core mounts the innsegl-deployed volume read-write; it only reads the marker")
			}
		}
	}
	if !mounted {
		t.Errorf("innsegl-core reads %s, which is not on the innsegl-deployed volume", marker)
	}
}

// OPS-256 — the update writes the marker's own content to that volume, after
// the marker, and a failure to write it is said and does not fail the update:
// what status can show is never a reason for an update to stop.
func TestOPS256TheUpdateWritesTheDeployedCommitWhereTheCoreReadsIt(t *testing.T) {
	raw, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	makefile := string(raw)
	if !strings.Contains(makefile, "DEPLOYED_VOLUME := $(STACK_PREFIX)-core_innsegl-deployed") {
		t.Error("the Makefile does not name the volume the core reads the deployed commit from")
	}
	wrote := strings.Index(makefile, "echo '$(DEPLOY_STATE)' > '$(DEPLOYED_FILE)'")
	call := strings.LastIndex(makefile, "$(DEPLOYED_REPORT)")
	if wrote < 0 || call < wrote {
		t.Fatal("make update does not report the deployed commit to the core after writing its marker")
	}
	var recipe string
	for _, line := range strings.Split(makefile, "\n") {
		if strings.HasPrefix(line, "DEPLOYED_REPORT") {
			recipe = line
		}
	}
	for _, want := range []string{"$(DEPLOYED_VOLUME)", "$(DEPLOY_STATE)", "--network none", "||"} {
		if !strings.Contains(recipe, want) {
			t.Errorf("the report step lacks %q:\n%s", want, recipe)
		}
	}
	migrate, err := os.ReadFile("../../scripts/innsegl-migrate.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migrate), "-core_innsegl-deployed|") {
		t.Error("innsegl-migrate.sh does not list the innsegl-deployed volume")
	}
}
