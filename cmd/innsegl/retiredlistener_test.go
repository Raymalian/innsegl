// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestENG013RetiredAdminListenerCannotBeConfigured(t *testing.T) {
	clearServeEnv(t)
	for _, flag := range []string{"-admin-listen", "-admin-jwks"} {
		t.Run(flag, func(t *testing.T) {
			var stderr bytes.Buffer
			_, code, ok := parseServeFlags(completeServeArgs(flag, "unused")[1:], &stderr)
			if ok || code != exitUsage || !strings.Contains(stderr.String(), "flag provided but not defined: "+flag) {
				t.Fatalf("retired flag was not rejected as unknown: exit %d, valid %v, output %s", code, ok, stderr.String())
			}
		})
	}
	t.Setenv("INNSEGL_MCP_ADMIN_LISTEN", "not an address")
	t.Setenv("INNSEGL_MCP_ADMIN_JWKS_FILE", "not a path")
	var stderr bytes.Buffer
	opts, code, ok := parseServeFlags(completeServeArgs("-health-listen", "127.0.0.1:19081")[1:], &stderr)
	if !ok || code != exitOK || opts.healthListen != "127.0.0.1:19081" {
		t.Fatalf("obsolete environment affected startup configuration: exit %d, valid %v, output %s", code, ok, stderr.String())
	}
}

func TestENG013RetiredAdminCredentialCommandsCannotBeInvoked(t *testing.T) {
	for _, verb := range []string{"keygen", "mint", "verify"} {
		t.Run(verb, func(t *testing.T) {
			code, _, stderr := runAdminCredential(t, verb)
			if code != exitUsage || !strings.Contains(stderr, "unknown verb") {
				t.Fatalf("retired verb %q: exit %d, output %s", verb, code, stderr)
			}
		})
	}
}

func runAdminCredential(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"admin-credential"}, args...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestENG013DefaultServeDoesNotConfigureMCPListener(t *testing.T) {
	clearServeEnv(t)
	t.Setenv("INNSEGL_MCP_LISTEN", "0.0.0.0:8080")
	t.Setenv("INNSEGL_MCP_LIFECYCLE_ON_AGENT_LISTENER", "true")
	var stderr bytes.Buffer
	opts, code, ok := parseServeFlags(completeServeArgs()[1:], &stderr)
	if !ok || code != exitOK {
		t.Fatalf("valid core options rejected: exit %d, output %s", code, stderr.String())
	}
	if opts.listen != "" {
		t.Fatalf("core still configures a default MCP listener on %s", opts.listen)
	}
}

func TestLegacyMCPFixturesMustOptInOnTheCommandLine(t *testing.T) {
	clearServeEnv(t)
	var stderr bytes.Buffer
	opts, code, ok := parseServeFlags(completeServeArgs("-lifecycle-on-agent-listener", "-listen", "127.0.0.1:0")[1:], &stderr)
	if !ok || code != exitOK || opts.listen != "127.0.0.1:0" {
		t.Fatalf("legacy fixture could not request a loopback listener: exit %d, output %s", code, stderr.String())
	}
}
