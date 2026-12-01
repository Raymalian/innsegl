// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"os"
	"strings"
)

func legacyCoreEnvName(name string) string {
	return "INNSEGL_MCP_" + strings.TrimPrefix(name, "INNSEGL_CORE_")
}

// coreEnv lets an explicitly set current name override the legacy alias,
// including when the current value intentionally clears a setting.
func coreEnv(name string) string {
	if value, set := os.LookupEnv(name); set {
		return value
	}
	return os.Getenv(legacyCoreEnvName(name))
}

func warnLegacyCoreEnv(stderr io.Writer, names ...string) {
	for _, name := range names {
		legacy := legacyCoreEnvName(name)
		if os.Getenv(legacy) != "" {
			fprintf(stderr, "Warning: %s is deprecated; use %s.\n", legacy, name)
		}
	}
}
