// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestENG020CoreSettingsAcceptLegacyNames(t *testing.T) {
	for _, prefix := range []string{"INNSEGL_CORE_", "INNSEGL_MCP_"} {
		t.Run(prefix, func(t *testing.T) {
			clearServeEnv(t)
			settings := map[string]string{
				"ALSO": "gateway", "HEALTH_LISTEN": "127.0.0.1:19081",
				"LOG_DIR": t.TempDir(), "SHUTDOWN_TIMEOUT": "12s",
				"ADDR_FILE": filepath.Join(t.TempDir(), "health-address"),
				"SVID_FILE": "svid.pem", "KEY_FILE": "key.pem", "BUNDLE_FILE": "bundle.pem",
			}
			for name, value := range settings {
				current := "INNSEGL_CORE_" + name
				t.Setenv(current, "")
				if err := os.Unsetenv(current); err != nil {
					t.Fatal(err)
				}
				t.Setenv("INNSEGL_MCP_"+name, "")
				t.Setenv(prefix+name, value)
			}
			var stderr bytes.Buffer
			opts, _, ok := parseServeFlags(completeServeArgs()[1:], &stderr)
			if !ok {
				t.Fatalf("configuration refused: %s", stderr.String())
			}
			if strings.Join(opts.also, ",") != "gateway" || opts.healthListen != settings["HEALTH_LISTEN"] ||
				opts.observeBodyDir != settings["LOG_DIR"] || opts.shutdownTimeout != 12*time.Second ||
				opts.svidFile != settings["SVID_FILE"] || opts.keyFile != settings["KEY_FILE"] ||
				opts.bundleFile != settings["BUNDLE_FILE"] || opts.addrFile != settings["ADDR_FILE"] {
				t.Fatalf("settings from %s were not all applied", prefix)
			}

			t.Setenv(envClientJournalDir, "")
			if got, want := clientJournalDir(), filepath.Join(settings["LOG_DIR"], clientJournalSubdir); got != want {
				t.Errorf("client journal directory = %q, want %q", got, want)
			}
			for name := range settings {
				warned := strings.Contains(stderr.String(), "INNSEGL_MCP_"+name+" is deprecated; use INNSEGL_CORE_"+name)
				if warned != (prefix == "INNSEGL_MCP_") {
					t.Errorf("deprecation warning for %s = %v, output: %s", name, warned, stderr.String())
				}
			}
		})
	}
}

func TestENG020CoreSettingsPreferCurrentNameAndCommandLine(t *testing.T) {
	clearServeEnv(t)
	t.Setenv("INNSEGL_MCP_HEALTH_LISTEN", "127.0.0.1:19081")
	t.Setenv("INNSEGL_CORE_HEALTH_LISTEN", "127.0.0.1:19082")
	var stderr bytes.Buffer
	opts, _, ok := parseServeFlags(completeServeArgs()[1:], &stderr)
	if !ok || opts.healthListen != "127.0.0.1:19082" {
		t.Fatalf("new environment name did not win: %q (%s)", opts.healthListen, stderr.String())
	}
	opts, _, ok = parseServeFlags(completeServeArgs("-health-listen", "127.0.0.1:19083")[1:], &stderr)
	if !ok || opts.healthListen != "127.0.0.1:19083" {
		t.Fatalf("explicit flag did not win: %q (%s)", opts.healthListen, stderr.String())
	}
}

func TestENG020GatewaySettingsAcceptLegacyMessageKeyDirectory(t *testing.T) {
	gatewayTestValidCADirs(t)
	current := "INNSEGL_CORE_MESSAGE_KEY_DIR"
	legacy := "INNSEGL_MCP_MESSAGE_KEY_DIR"
	legacyDir := t.TempDir()
	t.Setenv(legacy, legacyDir)
	t.Setenv(current, "")
	if err := os.Unsetenv(current); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	opts, _, ok := parseGatewayFlags(nil, &stderr)
	if !ok || opts.messageKeyDir != legacyDir || !strings.Contains(stderr.String(), legacy+" is deprecated; use "+current) {
		t.Fatalf("legacy gateway setting was not applied with a warning: %q (%s)", opts.messageKeyDir, stderr.String())
	}
	currentDir := t.TempDir()
	t.Setenv(current, currentDir)
	opts, _, ok = parseGatewayFlags(nil, &stderr)
	if !ok || opts.messageKeyDir != currentDir {
		t.Fatalf("current gateway setting was not applied: %q (%s)", opts.messageKeyDir, stderr.String())
	}
}
