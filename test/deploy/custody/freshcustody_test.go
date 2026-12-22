// SPDX-License-Identifier: Apache-2.0

package custody

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"innsegl.dev/innsegl/test/deploy/deploytest"
)

// ---------------------------------------------------------------------------
// A FRESH custody `make start` (#622). PROPOSED for doc 07.
//
// OPS-233. sigstore-up pinned the log in rekor-index-ready, AFTER
// ca-custody-up. A custody failure stopped the bring-up before the pin was
// written, and the next start was refused by the pin guard. The log is up
// before custody is, so it is pinned first.
// ---------------------------------------------------------------------------

func TestOPS233TheLogIsPinnedBeforeCustodyComesUp(t *testing.T) {
	for _, mode := range []string{"live", "dev"} {
		out := makeDryRunCustody(t, mode, "sigstore-up")
		pin := strings.Index(out, "scripts/rekor-tlog-pin.sh record")
		custody := strings.Index(out, "up -d innsegl-ca-store innsegl-ca-custodian")
		if pin < 0 || custody < 0 {
			t.Fatalf("%s: make -n sigstore-up with custody on does not both pin the log and bring "+
				"custody up (pin at %d, custody at %d):\n%s", mode, pin, custody, out)
		}
		if pin > custody {
			t.Errorf("%s: sigstore-up brings custody up before it pins the log, so a custody "+
				"failure leaves the log unpinned and the next start is refused", mode)
		}
	}
}

// OPS-234. The last line of `make start` asks whether the pinned tree is still
// served (OPS-034). rekor-tlog-health.sh looked for the pin under the checkout
// it ran from, while the pin lives in the repository's main worktree (RM-150).
// From a linked worktree, which is where a development stack is brought up,
// the fresh custody bring-up of #622 pinned its tree and the check still said
// "no tree pinned yet". The check reads the pin where rekor-tlog-pin.sh puts it.
func TestOPS234TheReadinessCheckReadsThePinWhereTheBringUpWroteIt(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git is not on PATH: %v", err)
	}
	root := deploytest.RepoRoot(t)
	main := filepath.Join(t.TempDir(), "main")
	for _, name := range []string{"rekor-tlog-health.sh", "rekor-tlog-pin.sh", "repo-main-worktree.sh", "rekor-port.sh"} {
		body := deploytest.ReadFile(t, filepath.Join(root, "scripts", name))
		path := filepath.Join(main, "scripts", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		deploytest.WriteFile(t, path, body)
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git(main, "init", "-q", "-b", "main")
	git(main, "add", ".")
	git(main, "commit", "-q", "--no-gpg-sign", "-m", "scripts")
	linked := filepath.Join(t.TempDir(), "linked")
	git(main, "worktree", "add", "-q", linked)

	const pinned = "579955947091588685"
	if err := os.MkdirAll(filepath.Join(main, "deploy", "compose"), 0o755); err != nil {
		t.Fatal(err)
	}
	deploytest.WriteFile(t, filepath.Join(main, "deploy", "compose", ".rekor-tlog-id.innsegl-dev"), pinned+"\n")
	rekor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("treeID") != pinned {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"treeID":%q,"treeSize":3}`, pinned)
	}))
	defer rekor.Close()

	cmd := exec.CommandContext(t.Context(), filepath.Join(linked, "scripts", "rekor-tlog-health.sh"), "--url", rekor.URL)
	cmd.Dir = linked
	cmd.Env = append(os.Environ(), "INNSEGL_STACK_PREFIX=innsegl-dev")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rekor-tlog-health.sh from a linked worktree: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "no tree pinned yet") || !strings.Contains(string(out), pinned) {
		t.Errorf("from a linked worktree the readiness check did not read the main worktree's pin "+
			"(tree %s):\n%s", pinned, out)
	}
}

// OPS-235 (PROPOSED for doc 07; #622). #591 (OPS-192) gave the ca-bootstrap
// image a mountpoint owned by the CA's uid, so a fresh fulcio-kms volume gets
// that owner. But nothing built, bundled or published that image: compose
// built it the first time it was missing and reused it for ever after. A
// machine that built it before #591 kept the old one, the volume stayed
// root's, and the bootstrap failed "permission denied" writing chain.pem. A
// host that names a registry built it itself, which ADR-0087 says a host
// does not do. So it is the fourth image: labelled with the commit of the Go
// inputs, built on a host that builds, carried by the bundle, and published
// and signed by the image workflow.
func TestOPS235TheCABootstrapImageIsOneOfTheImages(t *testing.T) {
	root := deploytest.RepoRoot(t)
	const ref = "${INNSEGL_CA_BOOTSTRAP_IMAGE:-innsegl-ca-bootstrap:local}"

	// A host that builds: innsegl-images builds the bootstrap from this
	// checkout, custody on or off, with the Go inputs' commit.
	for _, mode := range []string{"live", "dev"} {
		out := strings.ReplaceAll(deploytest.MakeDryRun(t, mode, "innsegl-images"), "\\\n", " ")
		build := regexp.MustCompile(`docker build [^\n]*--target ca-bootstrap[^\n]*--build-arg COMMIT='?[0-9a-f]{12}[^\n]*innsegl-ca-bootstrap:local`)
		if !build.MatchString(out) {
			t.Errorf("%s: make innsegl-images does not build the ca-bootstrap image from this "+
				"checkout with the Go inputs' commit, so a host keeps whichever one it built first:\n%s", mode, out)
		}
	}

	// The bundle and the registry carry it under the name compose runs.
	for _, name := range []string{"image-bundle.sh", "image-registry.sh"} {
		script := deploytest.ReadFile(t, filepath.Join(root, "scripts", name))
		if !strings.Contains(script, ref) {
			t.Errorf("scripts/%s does not give the bootstrap image the name compose runs, %s", name, ref)
		}
	}
	custody := deploytest.ReadFile(t, filepath.Join(root, "deploy", "compose", "sigstore.keycustody.yml"))
	if !strings.Contains(custody, "image: "+ref) {
		t.Errorf("sigstore.keycustody.yml no longer runs the bootstrap as %s", ref)
	}
	if !strings.Contains(custody, "COMMIT: ${INNSEGL_COMMIT:-unknown}") {
		t.Error("sigstore.keycustody.yml does not pass the commit to the bootstrap's build")
	}

	// What labels it, and what OPS-192 gave it.
	stage := deploytest.DockerfileStage(t, deploytest.ReadFile(t, filepath.Join(root, "Dockerfile")), "ca-bootstrap")
	if !regexp.MustCompile(`(?m)^ARG COMMIT=unknown$`).MatchString(stage) ||
		!regexp.MustCompile(`(?m)^LABEL dev\.innsegl\.commit=\$\{COMMIT\}$`).MatchString(stage) {
		t.Error("the ca-bootstrap stage does not label its image with its commit")
	}
	if !strings.Contains(stage, "chown 65532:65532 /etc/fulcio-kms") {
		t.Error("the ca-bootstrap stage no longer gives the KMS mountpoint to the CA's uid (OPS-192)")
	}

	// The sign job signs a digest of this image, and still nothing else.
	wf := deploytest.ReadFile(t, filepath.Join(root, ".github", "workflows", "images.yml"))
	m := regexp.MustCompile(`grep -Eq "\^\$\{repo\}/(innsegl\([^"]*)\$"`).FindStringSubmatch(wf)
	if m == nil {
		t.Fatal("images.yml no longer holds the sign job to a pattern of this repository's images")
	}
	accept := regexp.MustCompile("^" + m[1] + "$")
	digest := "@sha256:" + strings.Repeat("a", 64)
	for _, name := range []string{"innsegl", "innsegl-api", "innsegl-backup", "innsegl-ca-bootstrap"} {
		if !accept.MatchString(name + digest) {
			t.Errorf("the sign job would refuse to sign %s", name)
		}
	}
	for _, name := range []string{"innsegl-other", "innsegl-ca", "other"} {
		if accept.MatchString(name + digest) {
			t.Errorf("the sign job would sign %s, which is not one of the images", name)
		}
	}
}
