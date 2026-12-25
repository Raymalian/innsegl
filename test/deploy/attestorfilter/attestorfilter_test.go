// SPDX-License-Identifier: Apache-2.0

// Package attestorfilter measures the filter between the workload attestor
// and the container runtime (#606).
//
// The attestor reads one thing from the runtime: a container's details, to
// turn a caller into selectors. The runtime's socket gives whoever holds it
// everything else as well, and a read-only mount of a socket restricts
// nothing. So the socket is held by one small service with no network, which
// passes that one read and refuses every other request.
package attestorfilter

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/dockertest"
	"innsegl.dev/innsegl/test/deploy/deploytest"
)

const (
	spireFile     = "deploy/compose/spire.yml"
	agentConf     = "deploy/compose/spire/agent.conf"
	filterService = "spire-attestor-filter"
	runtimeSocket = "/var/run/docker.sock"
)

type service struct {
	Image       string            `json:"image"`
	User        string            `json:"user"`
	ReadOnly    bool              `json:"read_only"`
	NetworkMode string            `json:"network_mode"`
	CapDrop     []string          `json:"cap_drop"`
	CapAdd      []string          `json:"cap_add"`
	SecurityOpt []string          `json:"security_opt"`
	Privileged  bool              `json:"privileged"`
	Pid         string            `json:"pid"`
	Command     []string          `json:"command"`
	Ports       []any             `json:"ports"`
	Networks    map[string]any    `json:"networks"`
	Labels      map[string]string `json:"labels"`
	DependsOn   map[string]struct {
		Condition string `json:"condition"`
	} `json:"depends_on"`
	Volumes []struct {
		Type     string `json:"type"`
		Source   string `json:"source"`
		Target   string `json:"target"`
		ReadOnly bool   `json:"read_only"`
	} `json:"volumes"`
}

// shipped is spire.yml as compose resolves it, every profile included.
func shipped(t *testing.T) map[string]service {
	t.Helper()
	if err := deploytest.ComposeUsable(t.Context()); err != nil {
		t.Skipf("skipping: %v", err)
	}
	root := deploytest.RepoRoot(t)
	cmd := exec.CommandContext(t.Context(), "docker", "compose", "-f", filepath.Join(root, spireFile),
		"--profile", "adminrelay", "--profile", "verify", "config", "--format", "json")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "INNSEGL_SPIRE_JWT_ISSUER=http://spire-oidc:8080")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker compose config: %v\n%s", err, stderr.String())
	}
	var doc struct {
		Services map[string]service `json:"services"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Services
}

// OPS-238 (PROPOSED for doc 07's TC-OPS) — one service holds the runtime's
// socket, and it is the filter: no network, no capability, a read-only root.
func TestOPS238OnlyTheFilterHoldsTheRuntimeSocket(t *testing.T) {
	services := shipped(t)
	for name, s := range services {
		for _, v := range s.Volumes {
			if strings.Contains(v.Source, "docker.sock") && name != filterService {
				t.Errorf("%s mounts the runtime's socket (%s); only %s may", name, v.Source, filterService)
			}
		}
	}
	f, ok := services[filterService]
	if !ok {
		t.Fatalf("%s declares no %s service", spireFile, filterService)
	}
	holds := false
	for _, v := range f.Volumes {
		holds = holds || (v.Source == runtimeSocket && v.Target == runtimeSocket)
	}
	if !holds {
		t.Errorf("%s does not mount %s", filterService, runtimeSocket)
	}
	if f.NetworkMode != "none" || len(f.Networks) != 0 || len(f.Ports) != 0 {
		t.Errorf("%s must have no network: mode %q, networks %v, ports %v", filterService, f.NetworkMode, f.Networks, f.Ports)
	}
	if !f.ReadOnly {
		t.Errorf("%s must run on a read-only root", filterService)
	}
	if len(f.CapDrop) != 1 || f.CapDrop[0] != "ALL" || len(f.CapAdd) != 0 || f.Privileged || f.Pid != "" {
		t.Errorf("%s must hold no capability: drop %v, add %v, privileged %v, pid %q",
			filterService, f.CapDrop, f.CapAdd, f.Privileged, f.Pid)
	}
	if len(f.SecurityOpt) != 1 || f.SecurityOpt[0] != "no-new-privileges:true" {
		t.Errorf("%s security options: %v", filterService, f.SecurityOpt)
	}
	if !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(f.Image) {
		t.Errorf("%s image is not pinned by digest: %s", filterService, f.Image)
	}
	if _, ok := f.Labels["dev.innsegl.inputs"]; !ok {
		t.Errorf("%s carries no dev.innsegl.inputs label: a changed rule file would not restart it", filterService)
	}
}

// OPS-238 — the attestor dials the filter's socket, on a volume it cannot
// write, and does not start before the filter is up.
func TestOPS238TheAttestorDialsTheFilter(t *testing.T) {
	services := shipped(t)
	agent := services["spire-agent"]
	filter := services[filterService]
	var filterVolume, filterDir string
	for _, v := range filter.Volumes {
		if v.Type == "volume" && !v.ReadOnly {
			filterVolume, filterDir = v.Source, v.Target
		}
	}
	if filterVolume == "" {
		t.Fatalf("%s writes no volume to put its socket on", filterService)
	}
	var agentDir string
	for _, v := range agent.Volumes {
		if v.Source == filterVolume {
			if !v.ReadOnly {
				t.Errorf("spire-agent mounts %s writable", filterVolume)
			}
			agentDir = v.Target
		}
	}
	if agentDir == "" {
		t.Fatalf("spire-agent does not mount %s", filterVolume)
	}
	if got := agent.DependsOn[filterService].Condition; got != "service_healthy" {
		t.Errorf("spire-agent waits for %s as %q, want service_healthy", filterService, got)
	}

	conf := deploytest.ReadFile(t, filepath.Join(deploytest.RepoRoot(t), agentConf))
	m := regexp.MustCompile(`(?m)^\s*docker_socket_path\s*=\s*"unix://([^"]+)"`).FindStringSubmatch(conf)
	if m == nil {
		t.Fatalf("%s names no docker_socket_path", agentConf)
	}
	if filepath.Dir(m[1]) != agentDir {
		t.Errorf("the attestor dials %s, which is not on the filter's volume at %s", m[1], agentDir)
	}
	bind := regexp.MustCompile(`(?m)^\s*bind\s+unix@(\S+)`).FindStringSubmatch(
		deploytest.ReadFile(t, filepath.Join(deploytest.RepoRoot(t), "deploy/compose/spire/attestor-filter.cfg")))
	if bind == nil {
		t.Fatal("the rule file binds no unix socket")
	}
	if filepath.Dir(bind[1]) != filterDir || filepath.Base(bind[1]) != filepath.Base(m[1]) {
		t.Errorf("the filter listens on %s (volume at %s) and the attestor dials %s", bind[1], filterDir, m[1])
	}
}

// OPS-239 (PROPOSED) — through the shipped filter, in front of the real
// runtime: a container's details and an image's are answered, and nothing else is.
func TestOPS239TheFilterPassesOnlyTheAttestorsReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	if err := dockertest.Usable(ctx); err != nil {
		t.Skipf("skipping OPS-239: %v. The filter is measured in front of a real runtime.", err)
	}
	services := shipped(t)
	f, ok := services[filterService]
	if !ok {
		t.Fatalf("%s declares no %s service", spireFile, filterService)
	}
	relayImage := services["spire-admin-relay"].Image
	tag := fmt.Sprintf("ops239-%d", time.Now().UnixNano())
	volume, filter, relay := tag+"-socket", tag+"-filter", tag+"-relay"
	docker := func(args ...string) string {
		t.Helper()
		out, err := dockertest.Docker(ctx, args...)
		if err != nil {
			t.Fatalf("docker %s: %v", strings.Join(args, " "), err)
		}
		return strings.TrimSpace(out)
	}
	t.Cleanup(func() {
		bg := context.WithoutCancel(ctx)
		for _, c := range []string{relay, filter} {
			if t.Failed() {
				if logs, err := dockertest.Docker(bg, "logs", "--tail", "40", c); err == nil {
					t.Logf("%s said:\n%s", c, logs)
				}
			}
			if _, err := dockertest.Docker(bg, "rm", "-f", c); err != nil {
				t.Logf("removing %s: %v", c, err)
			}
		}
		if _, err := dockertest.Docker(bg, "volume", "rm", volume); err != nil {
			t.Logf("removing %s: %v", volume, err)
		}
	})

	// The filter, as shipped: its image, user, command, rule file and
	// hardening, with the real socket behind it.
	args := []string{"run", "-d", "--name", filter, "--network", "none", "--read-only",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", f.User}
	var socketDir string
	for _, v := range f.Volumes {
		switch {
		case v.Type == "volume":
			socketDir = v.Target
			args = append(args, "-v", volume+":"+v.Target)
		case v.ReadOnly:
			args = append(args, "-v", v.Source+":"+v.Target+":ro")
		default:
			args = append(args, "-v", v.Source+":"+v.Target)
		}
	}
	docker(append(append(args, f.Image), f.Command...)...)

	port, err := dockertest.FreeHostPort(ctx)
	if err != nil {
		t.Fatalf("reserving a host port: %v", err)
	}
	docker("run", "-d", "--name", relay, "-p", "127.0.0.1:"+port+":8080", "-v", volume+":"+socketDir+":ro",
		relayImage, "tcp-listen:8080,fork,reuseaddr", "unix-connect:"+socketDir+"/docker.sock")
	id := docker("inspect", "-f", "{{.Id}}", filter)
	base := "http://127.0.0.1:" + port

	ask := func(method, path string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return 0, err.Error()
		}
		return resp.StatusCode, string(body)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		if status, _ := ask(http.MethodGet, "/_ping"); status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the filter never answered a ping")
		}
		time.Sleep(500 * time.Millisecond)
	}

	for _, path := range []string{"/containers/" + id + "/json", "/v1.44/containers/" + id + "/json"} {
		status, body := ask(http.MethodGet, path)
		if status != http.StatusOK || !strings.Contains(body, id) {
			t.Errorf("GET %s: %d, want 200 with the container's details: %.200s", path, status, body)
		}
	}

	// The attestor's second read, measured on a running stack: the details
	// of the image a container runs, named as the container names it, with
	// its registry, its tag and its digest.
	for _, path := range []string{"/images/" + f.Image + "/json", "/v1.44/images/" + f.Image + "/json"} {
		status, body := ask(http.MethodGet, path)
		if status != http.StatusOK || !strings.Contains(body, "RepoDigests") {
			t.Errorf("GET %s: %d, want 200 with the image's details: %.200s", path, status, body)
		}
	}

	refused := []struct{ method, path string }{
		{http.MethodGet, "/images/" + f.Image + "/history"},
		{http.MethodGet, "/images/" + f.Image + "/get"},
		{http.MethodPost, "/images/" + f.Image + "/json"},
		{http.MethodPost, "/images/" + f.Image + "/push"},
		{http.MethodDelete, "/images/" + f.Image},
		{http.MethodGet, "/images//json"},
		{http.MethodGet, "/images/a/../../containers/json"},
		{http.MethodGet, "/images/a/..%2F..%2Fcontainers/json"},
		{http.MethodGet, "/images/a//../volumes/json"},
		{http.MethodPost, "/containers/create"},
		{http.MethodPost, "/v1.44/containers/create"},
		{http.MethodGet, "/containers/json"},
		{http.MethodGet, "/containers/" + id + "/logs?stdout=1"},
		{http.MethodGet, "/containers/" + id + "/archive?path=/"},
		{http.MethodGet, "/containers/" + id + "/export"},
		{http.MethodGet, "/containers/" + id + "/json/../../images/json"},
		{http.MethodGet, "/containers/" + id + "%2F..%2F..%2Fimages/json"},
		{http.MethodPost, "/containers/" + id + "/json"},
		{http.MethodPost, "/containers/" + id + "/exec"},
		{http.MethodPost, "/containers/" + id + "/kill"},
		{http.MethodPost, "/containers/" + id + "/attach"},
		{http.MethodDelete, "/containers/" + id},
		{http.MethodPut, "/containers/" + id + "/archive?path=/"},
		{http.MethodGet, "/images/json"},
		{http.MethodPost, "/images/create?fromImage=alpine"},
		{http.MethodGet, "/volumes"},
		{http.MethodGet, "/networks"},
		{http.MethodGet, "/secrets"},
		{http.MethodGet, "/info"},
		{http.MethodGet, "/events"},
		{http.MethodPost, "/build"},
		{http.MethodPost, "/exec/abc/start"},
		{http.MethodPost, "/_ping"},
		{http.MethodGet, "/"},
	}
	for _, r := range refused {
		if status, body := ask(r.method, r.path); status != http.StatusForbidden {
			t.Errorf("%s %s: %d, want 403: %.200s", r.method, r.path, status, body)
		}
	}
	if docker("inspect", "-f", "{{.State.Running}}", filter) != "true" {
		t.Error("the filter is no longer running after the refused requests")
	}
}

// OPS-238 — every overlay that gives the stack's containers names of their
// own gives the filter one too. The agent waits for the filter, so a stack
// under such an overlay starts it, and under the shipped name it would
// collide with a deployment's, or with another test process's.
func TestOPS238EveryRenamingOverlayRenamesTheFilter(t *testing.T) {
	if err := deploytest.ComposeUsable(t.Context()); err != nil {
		t.Skipf("skipping: %v", err)
	}
	root := deploytest.RepoRoot(t)
	shippedName := containerName(t, root, nil, spireFile)
	if shippedName == "" {
		t.Fatalf("%s gives %s no container name", spireFile, filterService)
	}
	for _, overlay := range []string{
		"deploy/compose/dev/spire.yml",
		"deploy/compose/spire-testscope.yml",
		"test/failure/spire-isolated.yml",
		"test/chaos/kill-spire.yml",
	} {
		body := deploytest.ReadFile(t, filepath.Join(root, overlay))
		var env []string
		for _, m := range regexp.MustCompile(`\$\{([A-Z_]+):\?`).FindAllStringSubmatch(body, -1) {
			env = append(env, m[1]+"=ops238-scope")
		}
		if got := containerName(t, root, env, spireFile, overlay); got == shippedName {
			t.Errorf("%s leaves %s under the shipped name %s", overlay, filterService, got)
		}
	}
}

// containerName is the filter's container name as compose resolves files.
func containerName(t *testing.T, root string, env []string, files ...string) string {
	t.Helper()
	args := []string{"compose"}
	for _, f := range files {
		args = append(args, "-f", filepath.Join(root, f))
	}
	cmd := exec.CommandContext(t.Context(), "docker", append(args, "config", "--format", "json")...)
	cmd.Dir = root
	cmd.Env = append(append(os.Environ(), "INNSEGL_SPIRE_JWT_ISSUER=http://spire-oidc:8080"), env...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker compose %v config: %v\n%s", files, err, stderr.String())
	}
	var doc struct {
		Services map[string]struct {
			ContainerName string `json:"container_name"`
		} `json:"services"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Services[filterService].ContainerName
}
