// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// OPS-237 (PROPOSED for doc 07's TC-OPS): the services write the stack's
// host folders as their own user, uid 1000, and on Linux a folder made by
// another host user is not theirs to write. scripts/host-dirs.sh asks
// whether the SERVICES can write a folder, and refuses a start whose core
// would not come up (#805).

// hostDirs runs the script as a Linux host whose services run as uid.
func hostDirs(t *testing.T, uid int, args ...string) (int, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), filepath.Join(deploytest.RepoRoot(t), "scripts", "host-dirs.sh"), args...)
	cmd.Env = append(os.Environ(), "HOST_DIRS_KERNEL=Linux", "HOST_DIRS_SERVICE_UID="+strconv.Itoa(uid))
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exit):
		return exit.ExitCode(), string(out)
	}
	t.Fatalf("running host-dirs.sh: %v", err)
	return -1, ""
}

func TestOPS237AFolderOfAnotherUserIsNamedForTheServices(t *testing.T) {
	// A uid that is not this user's: the folders below are this user's.
	other := os.Getuid() + 1
	dir := filepath.Join(t.TempDir(), "log")
	code, out := hostDirs(t, other, dir)
	if code != 0 {
		t.Fatalf("a folder that is only warned of stopped the run: exit %d\n%s", code, out)
	}
	for _, want := range []string{"WARNING", dir, "uid " + strconv.Itoa(other), "chown " + strconv.Itoa(other)} {
		if !strings.Contains(out, want) {
			t.Errorf("the warning lacks %q:\n%s", want, out)
		}
	}
}

func TestOPS237AFolderTheCoreNeedsRefusesTheStart(t *testing.T) {
	other := os.Getuid() + 1
	dir := filepath.Join(t.TempDir(), "log")
	code, out := hostDirs(t, other, "--needed", dir)
	if code != 1 {
		t.Fatalf("a folder the core cannot start without: exit %d, want 1\n%s", code, out)
	}
	for _, want := range []string{"REFUSED", dir, "chown " + strconv.Itoa(other), "Nothing was started"} {
		if !strings.Contains(out, want) {
			t.Errorf("the refusal lacks %q:\n%s", want, out)
		}
	}
}

func TestOPS237AFolderTheServicesCanWritePasses(t *testing.T) {
	// Theirs: the services run as this user.
	own := filepath.Join(t.TempDir(), "own")
	if code, out := hostDirs(t, os.Getuid(), "--needed", own); code != 0 || out != "" {
		t.Errorf("the services' own folder: exit %d\n%s", code, out)
	}
	// Another user's, open to everyone.
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if code, out := hostDirs(t, os.Getuid()+1, "--needed", open); code != 0 || out != "" {
		t.Errorf("a folder anyone can write: exit %d\n%s", code, out)
	}
}

// The start names the log folder as one the core needs: without it the
// gateway does not start, and the core with it.
func TestOPS237TheStartNeedsTheLogFolder(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(deploytest.RepoRoot(t), "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `--needed "$${INNSEGL_LOG_DIR:-$$HOME/.innsegl/log}"`) {
		t.Error("the Makefile does not name the log folder as one the core needs")
	}
}
