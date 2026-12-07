// SPDX-License-Identifier: Apache-2.0

//go:build destructive

package failure

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/dockertest"
	"innsegl.dev/innsegl/internal/event"
)

const signRepoBase = "signtest.invalid/mcp011"

func signParentID(t *testing.T, sig *sigStack) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	deadline := time.Now().Add(90 * time.Second)
	var lastErr error
	for {
		out, err := sig.sigSpireServer(ctx, "agent", "list")
		if err == nil {
			for _, line := range strings.Split(out, "\n") {
				if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "SPIFFE ID"); ok {
					if id := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), ":")); id != "" {
						return id
					}
				}
			}
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("no attested agent in sig's SPIRE within the deadline: %v", lastErr)
		}
		time.Sleep(2 * time.Second)
	}
}

func signAdminPEMs(t *testing.T, sig *sigStack) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, err := sig.sigSpireServer(ctx, "x509", "mint", "-spiffeID", failureAdminID, "-ttl", "2h")
	if err != nil {
		t.Fatalf("mint the admin SVID for the gateway signing fixture: %v", err)
	}
	svidPEM, keyPEM, rootsPEM, err := parseMint(out)
	if err != nil {
		t.Fatalf("parse `x509 mint` output: %v", err)
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"svid.pem": svidPEM, "key.pem": keyPEM, "bundle.pem": rootsPEM,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func signAdminProxy(t *testing.T, sig *sigStack) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	port, err := dockertest.FreeHostPort(ctx)
	if err != nil {
		t.Fatalf("reserve a host port for sig's admin proxy: %v", err)
	}
	name := sig.project + "-signadminproxy"
	if _, err := dockertest.Docker(ctx, "run", "--detach", "--name", name,
		"--publish", "127.0.0.1:"+port+":8081",
		envOr("INNSEGL_TEST_PROXY_IMAGE", defaultProxyImage),
		"TCP-LISTEN:8081,fork,reuseaddr", "TCP:spire-server:8081",
	); err != nil {
		t.Fatalf("start sig's admin proxy: %v", err)
	}
	t.Cleanup(func() {
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rmCancel()
		if _, err := dockertest.Docker(rmCtx, "rm", "--force", name); err != nil {
			fmt.Fprintf(os.Stderr, "warning: removing %s: %v\n", name, err)
		}
	})
	network := sig.project + "-spire-admin"
	if _, err := dockertest.Docker(ctx, "network", "connect", network, name); err != nil {
		t.Fatalf("join %s to %s: %v", name, network, err)
	}
	return "127.0.0.1:" + port
}

func signNewRepo(t *testing.T, c *campaign, root string) (repoName, repoDir string) {
	t.Helper()
	repoName = signRepoBase + "/" + c.name("repo")
	repoDir = filepath.Join(root, filepath.FromSlash(repoName))
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", repoDir, err)
	}
	cmd := exec.CommandContext(t.Context(), "git", "-C", repoDir, "init", "-q", "-b", "main")
	cmd.Env = sigGitEnv(repoDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init %s: %v: %s", repoDir, err, out)
	}
	return repoName, repoDir
}

func signStage(t *testing.T, repo, tag string) (tree string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", "-C", repo, "reset", "-q")
	cmd.Env = sigGitEnv(repo)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git reset in %s: %v: %s", repo, err, out)
	}
	stageSigFile(t, repo, "shot-"+tag+".txt", "innsegl RM-072 "+tag+"\n")
	return sigGitOut(t, repo, "write-tree")
}

func signEventByTree(records []event.Fields, eventType, tree string) (event.Fields, bool) {
	for _, rec := range records {
		if kind, ok := rec[event.FieldEventType].(string); !ok || kind != eventType {
			continue
		}
		if th, ok := rec[event.FieldTreeHash].(string); !ok || th != tree {
			continue
		}
		return rec, true
	}
	return nil, false
}

func countEventsWithTree(records []event.Fields, eventType, tree string) int {
	n := 0
	for _, rec := range records {
		if kind, ok := rec[event.FieldEventType].(string); !ok || kind != eventType {
			continue
		}
		if th, ok := rec[event.FieldTreeHash].(string); !ok || th != tree {
			continue
		}
		n++
	}
	return n
}
