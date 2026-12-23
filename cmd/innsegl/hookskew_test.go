// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"innsegl.dev/innsegl/internal/client"
)

// CLI-062 (PROPOSED for doc 07's TC-CLI): a session is told, once, that the
// client and the core are built from different code. The hook prints it as
// the harness's own JSON: a message shown to the person, and the same line
// as context so the agent can say it. It never stops a prompt.
func hookWithSkew(t *testing.T, event, agent string, skew client.Skew) (stdout string, asked []string) {
	t.Helper()
	_, post := capturePosts(nil)
	in := `{"session_id":"7dc5d783-9896-4aef-84d9-a82114505fff","agent_id":"` + agent +
		`","cwd":"/workspace/repo","hook_event_name":"` + event + `"}`
	var out, errOut bytes.Buffer
	code := runHookSessionTelling(strings.NewReader(in), &out, &errOut,
		env(map[string]string{"INNSEGL_CORE_URL": "https://127.0.0.1:28095"}), post,
		func(_ context.Context, session string) client.Skew {
			asked = append(asked, session)
			return skew
		})
	if code != exitOK {
		t.Fatalf("%s: exit %d: %s", event, code, errOut.String())
	}
	return out.String(), asked
}

func TestCLI062TheSessionHookSaysTheDifference(t *testing.T) {
	skew := client.CodeDiffers("684ae3cd1f1e", "4d75b88a0c11", "")
	for _, event := range []string{"SessionStart", "UserPromptSubmit"} {
		out, asked := hookWithSkew(t, event, "", skew)
		if len(asked) != 1 || asked[0] != "7dc5d783-9896-4aef-84d9-a82114505fff" {
			t.Fatalf("%s: asked %v, want once for the session", event, asked)
		}
		var got struct {
			SystemMessage      string `json:"systemMessage"`
			HookSpecificOutput struct {
				HookEventName     string `json:"hookEventName"`
				AdditionalContext string `json:"additionalContext"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("%s: stdout is not one JSON object: %v\n%s", event, err, out)
		}
		if got.SystemMessage != "innsegl: "+skew.Line() {
			t.Errorf("%s: systemMessage = %q", event, got.SystemMessage)
		}
		if got.HookSpecificOutput.HookEventName != event ||
			!strings.Contains(got.HookSpecificOutput.AdditionalContext, skew.Line()) {
			t.Errorf("%s: hookSpecificOutput = %+v", event, got.HookSpecificOutput)
		}
	}
}

func TestCLI062TheSessionHookIsSilentOtherwise(t *testing.T) {
	skew := client.CodeDiffers("684ae3cd1f1e", "4d75b88a0c11", "")
	// Nothing to tell: nothing printed.
	if out, _ := hookWithSkew(t, "UserPromptSubmit", "", client.Skew{}); out != "" {
		t.Errorf("stdout with nothing to tell: %q", out)
	}
	// A subagent, a directory change and an ending session are not asked.
	for _, c := range [][2]string{{"SubagentStart", "a1"}, {"CwdChanged", ""}, {"SessionEnd", ""}, {"SubagentStop", "a1"}} {
		out, asked := hookWithSkew(t, c[0], c[1], skew)
		if out != "" || len(asked) != 0 {
			t.Errorf("%s: stdout %q, asked %v; want neither", c[0], out, asked)
		}
	}
}
