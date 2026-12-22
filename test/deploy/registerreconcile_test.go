// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// OPS-228 (PROPOSED for doc 07's TC-OPS; issue #754).
//
// MEASURED 2026-12-20 on a deployment host: two entries for the OIDC
// discovery provider, the same image selectors and two unix:sha256 values.
// Hashing the provider binary of the pinned image for each CPU architecture
// gave exactly those two values. The pinned reference is a multi-architecture
// index, so its digest is the same on both, and the binary is not: a server
// whose data was written on a host of one architecture and now runs on the
// other keeps an entry no workload there can match. register.sh saw "an
// entry exists" and left it.
//
// One entry an identity: an entry whose selectors are not the running
// workload's is removed, and one that matches is created when none does.

const registerBinary = "the provider binary on this host\n"

// registerHarness copies register.sh into a tree of its own (it writes .env
// beside the compose files) and puts a docker in front of it that answers
// from, and records into, files in dir.
func registerHarness(t *testing.T, entries string) (script, dir string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skipf("bash is not on PATH: %v", err)
	}
	dir = t.TempDir()
	spire := filepath.Join(dir, "deploy", "compose", "spire")
	if err := os.MkdirAll(spire, 0o755); err != nil {
		t.Fatal(err)
	}
	script = filepath.Join(spire, "register.sh")
	body := deploytest.ReadFile(t, filepath.Join(deploytest.RepoRoot(t), "deploy", "compose", "spire", "register.sh"))
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	// register.sh sets its line of the settings file with scripts/env-set.sh.
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil { // #nosec G301 -- a scratch tree
		t.Fatal(err)
	}
	setter := deploytest.ReadFile(t, filepath.Join(deploytest.RepoRoot(t), "scripts", "env-set.sh"))
	if err := os.WriteFile(filepath.Join(dir, "scripts", "env-set.sh"), []byte(setter), 0o755); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "entries"), []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "binary"), []byte(registerBinary), 0o600); err != nil {
		t.Fatal(err)
	}
	docker := `#!/usr/bin/env bash
state="` + dir + `"
all="$*"
case "$1" in
  compose)
    case "$all" in
      *"agent list"*) echo "SPIFFE ID         : spiffe://innsegl.dev/spire/agent/x509pop/abc" ;;
      *"entry show"*"oidc-discovery-provider"*) cat "$state/entries" ;;
      *"entry show"*) echo "Found 0 entries" ;;
      *"entry delete"*) echo "$all" | sed 's/.*-entryID \([^ ]*\).*/\1/' >> "$state/deleted" ;;
      *"entry create"*) echo "$all" >> "$state/created" ;;
      *) echo "unexpected: $all" >&2; exit 1 ;;
    esac ;;
  inspect)
    case "$all" in
      *"{{.Image}}"*) echo "sha256:theimage" ;;
      *"{{.Config.Image}}"*) echo "example.invalid/provider:1@sha256:theimage" ;;
    esac ;;
  cp) cp "$state/binary" "$3" ;;
  image) exit 1 ;;
  *) echo "unexpected: $all" >&2; exit 1 ;;
esac
`
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0o755); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	return script, dir
}

func registerEntry(id, binarySHA string) string {
	return fmt.Sprintf(`Entry ID                : %s
SPIFFE ID               : spiffe://innsegl.dev/innsegl/oidc-discovery-provider
Parent ID               : spiffe://innsegl.dev/spire/agent/x509pop/abc
Revision                : 0
X509-SVID TTL           : 1800
JWT-SVID TTL            : 300
Selector                : docker:image_config_digest:sha256:theimage
Selector                : docker:label:dev.innsegl.component:oidc-discovery-provider
Selector                : unix:sha256:%s
Selector                : unix:uid:1000

`, id, binarySHA)
}

func TestOPS228RegisterKeepsOneEntryThatMatchesTheRunningProvider(t *testing.T) {
	sum := sha256.Sum256([]byte(registerBinary))
	current := hex.EncodeToString(sum[:])
	const other = "0000000000000000000000000000000000000000000000000000000000000000"

	for _, c := range []struct {
		name, entries string
		deleted       []string
		created       bool
	}{
		{"none", "Found 0 entries\n", nil, true},
		{"one that matches", "Found 1 entry\n" + registerEntry("id-current", current), nil, false},
		{"one for another binary", "Found 1 entry\n" + registerEntry("id-other", other), []string{"id-other"}, true},
		{"one of each", "Found 2 entries\n" + registerEntry("id-other", other) + registerEntry("id-current", current), []string{"id-other"}, false},
		{"two that match", "Found 2 entries\n" + registerEntry("id-a", current) + registerEntry("id-b", current), []string{"id-b"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			script, dir := registerHarness(t, c.entries)
			cmd := exec.CommandContext(t.Context(), "bash", script)
			cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("register.sh: %v\n%s", err, out)
			}
			deleted := strings.Fields(readOrEmpty(t, filepath.Join(dir, "deleted")))
			if strings.Join(deleted, " ") != strings.Join(c.deleted, " ") {
				t.Errorf("deleted %v, want %v\n%s", deleted, c.deleted, out)
			}
			created := readOrEmpty(t, filepath.Join(dir, "created"))
			if (created != "") != c.created {
				t.Errorf("created an entry: %v, want %v\n%s", created != "", c.created, out)
			}
			if c.created && !strings.Contains(created, "unix:sha256:"+current) {
				t.Errorf("the created entry does not name the running binary:\n%s", created)
			}
			// An update prints this on every run; it says what it did in a
			// line and does not print the entries.
			if strings.Contains(string(out), "Selector") {
				t.Errorf("register.sh printed the entries:\n%s", out)
			}
		})
	}
}

func readOrEmpty(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- a path under the test's own directory
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatal(err)
	}
	return string(b)
}

// OPS-232 (PROPOSED) — register.sh leaves a settings file it has nothing to
// change in exactly as it was, and changes its own line where that line is
// (#770). It used to rewrite the file on every run with its line moved to the
// end, so the update that had just finished read as one whose settings had
// changed, and the next update ran steps again.
func TestOPS232RegisterLeavesTheSettingsFileItDoesNotChange(t *testing.T) {
	const parent = "INNSEGL_SPIRE_PARENT_ID=spiffe://innsegl.dev/spire/agent/x509pop/abc"
	run := func(t *testing.T, script, dir string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "bash", script)
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("register.sh: %v\n%s", err, out)
		}
	}
	script, dir := registerHarness(t, "Found 0 entries\n")
	env := filepath.Join(dir, "deploy", "compose", ".env")

	// The line is in the middle and already right: nothing is written.
	same := "FIRST=1\n" + parent + "\nLAST=2\n"
	if err := os.WriteFile(env, []byte(same), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(env)
	if err != nil {
		t.Fatal(err)
	}
	run(t, script, dir)
	after, err := os.Stat(env)
	if err != nil {
		t.Fatal(err)
	}
	if got := deploytest.ReadFile(t, env); got != same {
		t.Fatalf("the settings file already had the value and was changed to:\n%s", got)
	}
	if !os.SameFile(before, after) {
		t.Fatal("the settings file already had the value and was replaced by another file with the same bytes")
	}

	// Another value: written where the line was, and no line moves.
	stale := "FIRST=1\nINNSEGL_SPIRE_PARENT_ID=spiffe://innsegl.dev/spire/agent/x509pop/old\nLAST=2\n"
	if err := os.WriteFile(env, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, script, dir)
	if got := deploytest.ReadFile(t, env); got != same {
		t.Fatalf("a stale value was not replaced in place; the file is:\n%s", got)
	}
}
