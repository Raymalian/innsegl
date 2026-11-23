// SPDX-License-Identifier: Apache-2.0

package main

import (
	"slices"
	"testing"

	"innsegl.dev/innsegl/internal/mcp"
)

// OPS-214 protects the default tool set while the demo and legacy smoke
// fixture still opt into the full surface.
func TestOPS214NoAdminListenerServesNoLifecycleTool(t *testing.T) {
	t.Run("the default serves the agent tools only", func(t *testing.T) {
		got := agentListenerTools(serveOptions{})
		if !slices.Equal(got, mcp.AgentTools()) {
			t.Fatalf("with no admin listener the agent listener serves %v, want %v", got, mcp.AgentTools())
		}
		for _, admin := range mcp.AdminTools() {
			if slices.Contains(got, admin) {
				t.Errorf("%s is served on the agent listener with no admin listener", admin)
			}
		}
	})

	t.Run("the old behaviour needs its own flag", func(t *testing.T) {
		got := agentListenerTools(serveOptions{lifecycleOnAgentListener: true})
		if got != nil {
			t.Fatalf("-lifecycle-on-agent-listener serves %v on the agent listener, want every tool (nil)", got)
		}
	})

}
