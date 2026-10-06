package arbiter_test

import (
	"encoding/json"
	"testing"

	"github.com/samiol29/vector/internal/arbiter"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/store"
)

func sp(s string) *string { return &s }

func pending(tool, mode string, sugg *string) store.PermissionRequest {
	return store.PermissionRequest{ID: "R", ToolName: tool, ModeAtRequest: sp(mode), Suggestions: sugg, State: contract.PermissionStatePending}
}

const goodRule = `[{"type":"addRules","behavior":"allow","destination":"localSettings","rules":[{"toolName":"Bash","ruleContent":"ls:*"}]}]`

func TestOffered(t *testing.T) {
	kinds := func(r store.PermissionRequest) string {
		s := ""
		for _, k := range arbiter.Offered(r) {
			s += string(k) + ","
		}
		return s
	}
	if got := kinds(pending("Bash", "default", nil)); got != "deny,deny_interrupt,allow_once," {
		t.Fatal(got)
	}
	if got := kinds(pending("Bash", "default", sp(goodRule))); got != "deny,deny_interrupt,allow_once,allow_session_rule," {
		t.Fatal(got)
	}
	if got := kinds(pending("Edit", "default", nil)); got != "deny,deny_interrupt,allow_once,allow_accept_edits," {
		t.Fatal(got)
	}
	for _, m := range []string{"plan", "acceptEdits", "auto", "dontAsk", "bypassPermissions", ""} {
		if got := kinds(pending("Edit", m, nil)); got != "deny,deny_interrupt,allow_once," {
			t.Fatalf("mode %q: %s", m, got)
		}
	}
	for _, tool := range []string{"Write", "MultiEdit", "NotebookEdit"} {
		if got := kinds(pending(tool, "default", nil)); got != "deny,deny_interrupt,allow_once,allow_accept_edits," {
			t.Fatalf("%s: %s", tool, got)
		}
	}
	r := pending("Bash", "default", nil)
	r.State = contract.PermissionStateDelivered
	if len(arbiter.Offered(r)) != 0 {
		t.Fatal("a resolved request offers nothing")
	}
	for _, bad := range []string{`not json`, `[]`, `{}`, `[{"type":"setMode","mode":"bypassPermissions"}]`, `[{"type":"addRules","behavior":"deny","rules":[{}]}]`, `[{"type":"addRules","behavior":"allow"}]`, `[{"type":"addRules","behavior":"allow","rules":[{"ruleContent":"«redacted»"}]}]`, `[7]`} {
		if got := kinds(pending("Bash", "default", sp(bad))); got != "deny,deny_interrupt,allow_once," {
			t.Errorf("suggestions %q offered %s", bad, got)
		}
	}
}

func TestBuildOutputIsAlwaysAValidatedDocumentedDecision(t *testing.T) {
	note := "because"
	type tc struct {
		r    store.PermissionRequest
		kind contract.DecisionKind
		note *string
		want string
	}
	cases := []tc{
		{pending("Bash", "default", nil), contract.DecisionKindDeny, nil, denyOut},
		{pending("Bash", "default", nil), contract.DecisionKindDeny, &note, `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Denied from Vector: because"}}}`},
		{pending("Bash", "default", nil), contract.DecisionKindDenyInterrupt, nil, `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Denied from Vector","interrupt":true}}}`},
		{pending("Bash", "default", nil), contract.DecisionKindAllowOnce, &note, allowOnce}, // a note never reaches an allow
		{pending("Bash", "default", sp(goodRule)), contract.DecisionKindAllowSessionRule, nil,
			`{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"allow","destination":"session","rules":[{"toolName":"Bash","ruleContent":"ls:*"}]}]}}}`},
		{pending("Write", "default", nil), contract.DecisionKindAllowAcceptEdits, nil,
			`{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}]}}}`},
	}
	for _, c := range cases {
		out, err := arbiter.BuildOutput(c.r, c.kind, c.note)
		if err != nil {
			t.Fatalf("%s: %v", c.kind, err)
		}
		jsonEq(t, out, c.want)
		if err := ipc.ValidateHookOutput(out); err != nil {
			t.Fatal(err)
		}
	}
	// only the first addRules entry's rules are forwarded; nothing else from the suggestion survives
	multi := `[{"type":"setMode","mode":"bypassPermissions","destination":"userSettings"},{"type":"addRules","behavior":"allow","destination":"userSettings","extra":"x","rules":[{"toolName":"Bash","ruleContent":"a"}]}]`
	out, err := arbiter.BuildOutput(pending("Bash", "default", sp(multi)), contract.DecisionKindAllowSessionRule, nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	_ = json.Unmarshal(out, &doc)
	jsonEq(t, out, `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"allow","destination":"session","rules":[{"toolName":"Bash","ruleContent":"a"}]}]}}}`)
	for _, bad := range []contract.DecisionKind{"", "allow", "allow_forever", "setMode", contract.DecisionKindAllowSessionRule, contract.DecisionKindAllowAcceptEdits} {
		if _, err := arbiter.BuildOutput(pending("Bash", "default", nil), bad, nil); err == nil {
			t.Errorf("kind %q built for a request that does not offer it", bad)
		}
	}
	r := pending("Bash", "default", nil)
	r.State = contract.PermissionStateDelivered
	if _, err := arbiter.BuildOutput(r, contract.DecisionKindAllowOnce, nil); err != nil {
		t.Log("BuildOutput judges the request as if pending; the state check is the compare-and-set's job")
	}
}

func TestNeverRemoteMatching(t *testing.T) {
	n := arbiter.NewNeverRemote([]string{"Bash(git push *)", "Bash(sudo *)", "Edit(/etc/*)", "mcp__prod__*", "WebFetch", "  ", "Bash(rm -rf *)"})
	cmd := func(s string) json.RawMessage { b, _ := json.Marshal(map[string]string{"command": s}); return b }
	file := func(s string) json.RawMessage { b, _ := json.Marshal(map[string]string{"file_path": s}); return b }
	yes := []struct {
		tool   string
		detail json.RawMessage
	}{
		{"Bash", cmd("git push origin main")}, {"Bash", cmd("git push")}, {"Bash", cmd("  git push --force  ")},
		{"Bash", cmd("cd x && git push origin")}, {"Bash", cmd("make; sudo reboot")}, {"Bash", cmd("echo hi | sudo tee /x")},
		{"Bash", cmd("(sudo ls)")}, {"Bash", cmd("echo $(sudo id)")}, {"Bash", cmd("echo `sudo id`")}, {"Bash", cmd("a || rm -rf /tmp/x")},
		{"Bash", cmd("sudo")}, {"Edit", file("/etc/hosts")}, {"mcp__prod__deploy", cmd("")}, {"WebFetch", nil},
		{"Bash", cmd("sleep 1 &\nsudo ls")},
	}
	for _, c := range yes {
		if !n.Matches(c.tool, c.detail) {
			t.Errorf("%s %s should be never_remote", c.tool, c.detail)
		}
	}
	no := []struct {
		tool   string
		detail json.RawMessage
	}{
		{"Bash", cmd("git status")}, {"Bash", cmd("echo git push")}, {"Bash", cmd("pseudo ls")}, {"Edit", file("/tmp/x")}, {"Read", file("/etc/hosts")},
		{"Bash", cmd("")}, {"Bash", nil}, {"mcp__dev__x", nil}, {"Bash", cmd("git pushd")},
	}
	for _, c := range no {
		if n.Matches(c.tool, c.detail) {
			t.Errorf("%s %s should not match", c.tool, c.detail)
		}
	}
	if arbiter.NewNeverRemote(nil).Matches("Bash", cmd("sudo ls")) {
		t.Fatal("an empty list matches nothing")
	}
}
