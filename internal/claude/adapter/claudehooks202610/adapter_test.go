package claudehooks202610_test

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/claude/adapter"
	"github.com/samiol29/vector/internal/claude/adapter/claudehooks202610"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/ipc"
)

var update = flag.Bool("update", false, "rewrite golden files")

var (
	shimTS     = time.Date(2026, 10, 5, 8, 41, 2, 113_000_000, time.UTC)
	receivedAt = shimTS.Add(6 * time.Millisecond)
	meta       = ipc.Meta{ReceivedAt: receivedAt, ShimTS: shimTS, ShimMono: 123, PPID: 4242, PPIDStartUS: 1759650000000000, BridgeSessionID: "session_01Ug"}
)

func newAdapter() *claudehooks202610.Adapter { return claudehooks202610.New(adapter.DefaultConfig()) }

type ctxFunc func(session, agent string) bool

func (f ctxFunc) SubagentOpen(s, a string) bool { return f(s, a) }

func snapshot(res adapter.Result) map[string]any {
	evs := []any{}
	for _, e := range res.Events {
		env := e.Envelope(0)
		b, _ := json.Marshal(env)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		m["id"] = "<id>"
		evs = append(evs, m)
	}
	fb, _ := json.Marshal(res.Facts)
	var facts any
	_ = json.Unmarshal(fb, &facts)
	warns := []any{}
	for _, w := range res.Warnings {
		warns = append(warns, map[string]string{"code": w.Code, "message": w.Message})
	}
	return map[string]any{"events": evs, "warnings": warns, "facts": facts}
}

func fixtures(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../../../../test/fixtures/hooks/*.*.json")
	if err != nil || len(files) < 18 {
		t.Fatalf("fixtures: %v (%d)", err, len(files))
	}
	var out []string
	for _, f := range files {
		if filepath.Base(f) != "MANIFEST.json" {
			out = append(out, f)
		}
	}
	return out
}

func hookOf(t *testing.T, raw []byte) string {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m["hook_event_name"].(string)
}

// Golden test: every real hook payload recorded in Phase 0 normalises to the committed expectation.
func TestGoldenFixtures(t *testing.T) {
	a := newAdapter()
	for _, f := range fixtures(t) {
		raw, _ := os.ReadFile(f)
		// The SubagentStop pair is only distinguishable by what the daemon knows: none open => internal.
		res := a.Normalize(hookOf(t, raw), raw, meta, ctxFunc(func(string, string) bool { return false }))
		got, _ := json.MarshalIndent(snapshot(res), "", "  ")
		got = append(got, '\n')
		golden := filepath.Join("testdata", "golden", strings.TrimSuffix(filepath.Base(f), ".json")+".golden.json")
		if *update {
			if err := os.WriteFile(golden, got, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%s: missing golden file (run with -update): %v", f, err)
		}
		if string(got) != string(want) {
			t.Errorf("%s differs from %s\n--- got ---\n%s\n--- want ---\n%s", f, golden, got, want)
		}
		for _, e := range res.Events {
			if err := e.Validate(); err != nil {
				t.Errorf("%s: invalid event %s: %v", f, e.Type, err)
			}
		}
	}
}

func TestNoRealFixtureProducesUnknownFieldsOrWarnings(t *testing.T) {
	// The observed schema is fully described by the adapter: drift must show up as a test failure here, not as noise.
	a := newAdapter()
	for _, f := range fixtures(t) {
		raw, _ := os.ReadFile(f)
		res := a.Normalize(hookOf(t, raw), raw, meta, ctxFunc(func(string, string) bool { return true }))
		for _, e := range res.Events {
			if len(e.UnknownFields) > 0 {
				t.Errorf("%s: unknown fields %v", filepath.Base(f), e.UnknownFields)
			}
		}
		if res.Facts.ParseError {
			t.Errorf("%s: parse error: %v", filepath.Base(f), res.Warnings)
		}
	}
}

func payload(hook string, extra map[string]any) json.RawMessage {
	m := map[string]any{"hook_event_name": hook, "session_id": "abc123", "cwd": "/Users/me/dev/mil", "transcript_path": "/Users/me/.claude/projects/x/abc123.jsonl"}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func TestEventTypesAndTimes(t *testing.T) {
	a := newAdapter()
	cases := map[string]struct {
		extra map[string]any
		want  string
	}{
		"SessionStart":       {map[string]any{"source": "startup", "model": "claude-sonnet-5-5"}, contract.EventTypeSessionStarted},
		"SessionEnd":         {map[string]any{"reason": "clear"}, contract.EventTypeSessionEnded},
		"UserPromptSubmit":   {map[string]any{"prompt": "hello"}, contract.EventTypePromptSubmitted},
		"PreToolUse":         {map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "npm test"}, "tool_use_id": "toolu_1"}, contract.EventTypeToolStarted},
		"PostToolUse":        {map[string]any{"tool_name": "Bash", "tool_use_id": "toolu_1", "duration_ms": 104, "tool_response": map[string]any{"stdout": "x"}}, contract.EventTypeToolSucceeded},
		"PostToolUseFailure": {map[string]any{"tool_name": "Bash", "tool_use_id": "toolu_1", "error": "Exit code 3"}, contract.EventTypeToolFailed},
		"PermissionDenied":   {map[string]any{"tool_name": "Bash"}, contract.EventTypePermissionAutoDenied},
		"Notification":       {map[string]any{"notification_type": "idle_prompt", "message": "Claude is waiting for your input"}, contract.EventTypeAttentionNeeded},
		"Stop":               {map[string]any{}, contract.EventTypeTurnCompleted},
		"StopFailure":        {map[string]any{"error": "rate_limit"}, contract.EventTypeTurnFailed},
		"SubagentStart":      {map[string]any{"agent_id": "a1", "agent_type": "general-purpose"}, contract.EventTypeSubagentStarted},
		"SubagentStop":       {map[string]any{"agent_id": "a1", "agent_type": "general-purpose"}, contract.EventTypeSubagentCompleted},
		"CwdChanged":         {map[string]any{"old_cwd": "/a", "new_cwd": "/b"}, contract.EventTypeCwdChanged},
		"PreCompact":         {map[string]any{"trigger": "manual"}, contract.EventTypeContextCompacting},
	}
	for hook, c := range cases {
		res := a.Normalize(hook, payload(hook, c.extra), meta, nil)
		if len(res.Events) != 1 || res.Events[0].Type != c.want {
			t.Errorf("%s: events %v want %s (warnings %v)", hook, types(res), c.want, res.Warnings)
			continue
		}
		e := res.Events[0]
		if !e.OccurredAt.Equal(shimTS) || !e.ReceivedAt.Equal(receivedAt) {
			t.Errorf("%s: times %v %v", hook, e.OccurredAt, e.ReceivedAt)
		}
		if e.Source.Kind != contract.SourceKindClaudeHook || e.Source.Name != hook || *e.Source.Adapter != "claudehooks/2026-10" || *e.Source.ClaudeSessionID != "abc123" {
			t.Errorf("%s: source %+v", hook, e.Source)
		}
		if err := e.Validate(); err != nil {
			t.Errorf("%s: %v", hook, err)
		}
		if res.Facts.BridgeSessionID != "session_01Ug" || res.Facts.PID != 4242 || res.Facts.ClaudeSessionID != "abc123" {
			t.Errorf("%s: facts %+v", hook, res.Facts)
		}
	}
}

func types(r adapter.Result) []string {
	var out []string
	for _, e := range r.Events {
		out = append(out, e.Type)
	}
	return out
}

func TestPermissionRequestEmitsNoEventButCompleteFacts(t *testing.T) {
	a := newAdapter()
	raw := payload("PermissionRequest", map[string]any{
		"tool_name": "Bash", "permission_mode": "default",
		"tool_input":             map[string]any{"command": "npm install zod", "description": "Install zod"},
		"permission_suggestions": []any{map[string]any{"type": "addRules", "behavior": "allow", "destination": "localSettings", "rules": []any{map[string]any{"toolName": "Bash", "ruleContent": "npm install:*"}}}},
	})
	res := a.Normalize("PermissionRequest", raw, meta, nil)
	f := res.Facts
	if len(res.Events) != 0 || f.ParseError || f.ToolName != "Bash" || f.PermissionMode != "default" || !f.HasToolInput {
		t.Fatalf("%+v %v", f, types(res))
	}
	if f.ToolInput.Summary != "npm install zod" || !strings.HasPrefix(f.ToolInput.InputHash, "sha256:") {
		t.Fatalf("tool input facts: %+v", f.ToolInput)
	}
	if strings.Join(f.RiskFlags, ",") != "network,package install" {
		t.Fatalf("risk flags %v", f.RiskFlags)
	}
	if !strings.Contains(string(f.Suggestions), `"addRules"`) {
		t.Fatalf("suggestions %s", f.Suggestions)
	}
}

func TestMissingRequiredFieldsBecomeParseErrors(t *testing.T) {
	a := newAdapter()
	cases := []struct {
		hook    string
		drop    []string
		missing []string
	}{
		{"PreToolUse", []string{"session_id"}, []string{"session_id"}},
		{"PreToolUse", []string{"tool_name"}, []string{"tool_name"}},
		{"PermissionRequest", []string{"tool_input"}, []string{"tool_input"}},
		{"SessionEnd", []string{"reason"}, []string{"reason"}},
		{"Notification", []string{"notification_type", "session_id"}, []string{"session_id", "notification_type"}},
		{"CwdChanged", []string{"new_cwd"}, []string{"new_cwd"}},
	}
	full := map[string]map[string]any{
		"PreToolUse":        {"tool_name": "Bash", "tool_input": map[string]any{}},
		"PermissionRequest": {"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}},
		"SessionEnd":        {"reason": "clear"},
		"Notification":      {"notification_type": "idle_prompt"},
		"CwdChanged":        {"new_cwd": "/b"},
	}
	for _, c := range cases {
		var m map[string]any
		_ = json.Unmarshal(payload(c.hook, full[c.hook]), &m)
		for _, d := range c.drop {
			delete(m, d)
		}
		raw, _ := json.Marshal(m)
		res := a.Normalize(c.hook, raw, meta, nil)
		if !res.Facts.ParseError || len(res.Events) != 1 || res.Events[0].Type != contract.EventTypeHookParseError {
			t.Errorf("%s drop %v: %+v", c.hook, c.drop, types(res))
			continue
		}
		d, _ := events.Decode[contract.DataHookParseError](res.Events[0])
		if d.Hook != c.hook || strings.Join(d.MissingFields, ",") != strings.Join(c.missing, ",") {
			t.Errorf("%s: data %+v", c.hook, d)
		}
		if res.Events[0].Severity != contract.SeverityWarning {
			t.Errorf("parse errors are warnings, got %s", res.Events[0].Severity)
		}
	}
	// a PermissionRequest whose tool_input is not an object is a parse error, never a held request
	res := a.Normalize("PermissionRequest", payload("PermissionRequest", map[string]any{"tool_name": "Bash", "tool_input": "ls"}), meta, nil)
	if !res.Facts.ParseError {
		t.Fatal("string tool_input accepted")
	}
	// non-object payloads
	for _, raw := range []string{`[]`, `"x"`, `nope`, ``} {
		r := a.Normalize("PreToolUse", json.RawMessage(raw), meta, nil)
		if !r.Facts.ParseError || len(r.Events) != 1 {
			t.Errorf("%q: %+v", raw, types(r))
		}
	}
}

func TestUnknownFieldsAreRecordedByNameOnly(t *testing.T) {
	a := newAdapter()
	raw := payload("PreToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "brand_new_key": "SECRETVALUE", "another": map[string]any{"x": "SECRETNESTED"}})
	res := a.Normalize("PreToolUse", raw, meta, nil)
	if len(res.Events) != 1 || strings.Join(res.Events[0].UnknownFields, ",") != "another,brand_new_key" {
		t.Fatalf("%+v", res.Events)
	}
	blob, _ := json.Marshal(snapshot(res))
	if strings.Contains(string(blob), "SECRETVALUE") || strings.Contains(string(blob), "SECRETNESTED") {
		t.Fatalf("an unknown field's value leaked: %s", blob)
	}
	warnCount := 0
	for _, w := range res.Warnings {
		if w.Code == "unknown_field" {
			warnCount++
		}
	}
	if warnCount != 2 {
		t.Fatalf("warnings %v", res.Warnings)
	}
}

func TestUnknownEventNames(t *testing.T) {
	res := newAdapter().Normalize("TaskCompleted", payload("TaskCompleted", nil), meta, nil)
	if len(res.Events) != 1 || res.Events[0].Type != contract.EventTypeClaudeUnknownEvent || !res.Facts.UnknownEvent {
		t.Fatalf("%v", types(res))
	}
	d, _ := events.Decode[contract.DataClaudeUnknownEvent](res.Events[0])
	if d.Name != "TaskCompleted" || res.Events[0].Severity != contract.SeverityWarning {
		t.Fatalf("%+v", d)
	}
}

func TestInternalSubagentStopIsDroppedAndItsMessageNeverTouched(t *testing.T) {
	a := newAdapter()
	internal := payload("SubagentStop", map[string]any{"agent_id": "aa8b3b0f6d423f2f6", "agent_type": "", "last_assistant_message": "SECRETSUGGESTION cat e4-file.txt"})
	none := ctxFunc(func(string, string) bool { return false })
	res := a.Normalize("SubagentStop", internal, meta, none)
	if len(res.Events) != 0 || !res.Facts.Dropped {
		t.Fatalf("internal SubagentStop not dropped: %v", types(res))
	}
	if blob, _ := json.Marshal(snapshot(res)); strings.Contains(string(blob), "SECRETSUGGESTION") {
		t.Fatal("last_assistant_message of the internal event was read")
	}
	if r := a.Normalize("SubagentStop", internal, meta, nil); !r.Facts.Dropped { // nil context: nothing is open
		t.Fatal("nil context must treat nothing as open")
	}
	open := ctxFunc(func(s, ag string) bool { return s == "abc123" && ag == "aa8b3b0f6d423f2f6" })
	if r := a.Normalize("SubagentStop", internal, meta, open); r.Facts.Dropped || len(r.Events) != 1 {
		t.Fatal("an empty agent_type with an open SubagentStart is a real stop")
	}
	typed := payload("SubagentStop", map[string]any{"agent_id": "a1", "agent_type": "general-purpose"})
	if r := a.Normalize("SubagentStop", typed, meta, none); r.Facts.Dropped || len(r.Events) != 1 || r.Events[0].Type != contract.EventTypeSubagentCompleted {
		t.Fatal("a typed SubagentStop must always be kept")
	}
}

func TestCompactSessionStartOnlyMarksTheSameSession(t *testing.T) {
	res := newAdapter().Normalize("SessionStart", payload("SessionStart", map[string]any{"source": "compact", "model": "m"}), meta, nil)
	if len(res.Events) != 1 || res.Events[0].Type != contract.EventTypeContextCompacted || res.Facts.StartSource != "compact" {
		t.Fatalf("%v %+v", types(res), res.Facts)
	}
	clear := newAdapter().Normalize("SessionStart", payload("SessionStart", map[string]any{"source": "clear"}), meta, nil)
	if len(clear.Events) != 1 || clear.Events[0].Type != contract.EventTypeSessionStarted {
		t.Fatalf("clear: %v", types(clear))
	}
}

func TestContentNeverEntersEventsOrFacts(t *testing.T) {
	a := claudehooks202610.New(adapter.Config{PromptPreviewChars: 0, TurnPreviewChars: 0})
	cases := map[string]json.RawMessage{
		"UserPromptSubmit":   payload("UserPromptSubmit", map[string]any{"prompt": "SECRETPROMPT please do the thing"}),
		"PostToolUse":        payload("PostToolUse", map[string]any{"tool_name": "Bash", "tool_response": map[string]any{"stdout": "SECRETOUTPUT"}, "tool_input": map[string]any{"command": "ls"}}),
		"PreToolUse":         payload("PreToolUse", map[string]any{"tool_name": "Write", "tool_input": map[string]any{"file_path": "/a", "content": "SECRETFILE"}}),
		"Stop":               payload("Stop", map[string]any{"last_assistant_message": "SECRETREPLY here you go"}),
		"SubagentStop":       payload("SubagentStop", map[string]any{"agent_id": "a", "agent_type": "x", "last_assistant_message": "SECRETSUB"}),
		"PreCompact":         payload("PreCompact", map[string]any{"trigger": "manual", "custom_instructions": "SECRETINSTR"}),
		"PostToolUseFailure": payload("PostToolUseFailure", map[string]any{"tool_name": "Bash", "error": "Exit code 1", "tool_response": "SECRETRESP"}),
	}
	for hook, raw := range cases {
		res := a.Normalize(hook, raw, meta, ctxFunc(func(string, string) bool { return true }))
		blob, _ := json.Marshal(snapshot(res))
		if i := strings.Index(string(blob), "SECRET"); i >= 0 {
			t.Errorf("%s: content leaked into events/facts: …%s…", hook, blob[i:min(len(blob), i+40)])
		}
	}
}

func TestPreviewsAreOptInRedactedAndClipped(t *testing.T) {
	tok := "ghp_" + strings.Repeat("aB3dE5fG7h", 4)
	reply := "Done. token=" + tok + " " + strings.Repeat("y", 400)
	a := claudehooks202610.New(adapter.Config{PromptPreviewChars: 10, TurnPreviewChars: 50})
	res := a.Normalize("Stop", payload("Stop", map[string]any{"last_assistant_message": reply}), meta, nil)
	d, _ := events.Decode[contract.DataTurnCompleted](res.Events[0])
	if d.MessagePreview == nil || strings.Contains(*d.MessagePreview, tok) || len([]rune(*d.MessagePreview)) > 51 {
		t.Fatalf("turn preview %v", d.MessagePreview)
	}
	pr := a.Normalize("UserPromptSubmit", payload("UserPromptSubmit", map[string]any{"prompt": "0123456789ABCDEFGHIJ"}), meta, nil)
	pd, _ := events.Decode[contract.DataPromptSubmitted](pr.Events[0])
	if pd.Length != 20 || pd.Preview == nil || *pd.Preview != "0123456789…" {
		t.Fatalf("prompt preview %+v", pd)
	}
	def := newAdapter().Normalize("UserPromptSubmit", payload("UserPromptSubmit", map[string]any{"prompt": "hi"}), meta, nil)
	dd, _ := events.Decode[contract.DataPromptSubmitted](def.Events[0])
	if dd.Preview != nil || dd.Length != 2 {
		t.Fatalf("default config must keep no prompt text: %+v", dd)
	}
}

func TestSecretsInKeptFieldsAreRedacted(t *testing.T) {
	tok := "ghp_" + strings.Repeat("aB3dE5fG7h", 4)
	a := newAdapter()
	res := a.Normalize("PreToolUse", payload("PreToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "git push https://x:" + tok + "@github.com/o/r"}}), meta, nil)
	blob, _ := json.Marshal(snapshot(res))
	if strings.Contains(string(blob), tok) {
		t.Fatalf("token survived: %s", blob)
	}
	res = a.Normalize("PostToolUseFailure", payload("PostToolUseFailure", map[string]any{"tool_name": "Bash", "error": "fatal: Authentication failed for 'https://u:" + tok + "@h/r'"}), meta, nil)
	blob, _ = json.Marshal(snapshot(res))
	if strings.Contains(string(blob), tok) {
		t.Fatalf("error preview leaked: %s", blob)
	}
}

func TestStorableRawKeepsStructureDropsContentAndRedacts(t *testing.T) {
	a := newAdapter()
	tok := "ghp_" + strings.Repeat("aB3dE5fG7h", 4)
	raw := payload("PostToolUse", map[string]any{
		"tool_name": "Write", "tool_use_id": "toolu_1", "prompt_id": "p",
		"tool_input":    map[string]any{"file_path": "/a.txt", "content": "SECRETFILE"},
		"tool_response": map[string]any{"stdout": "SECRETOUT " + tok},
		"future_key":    "keep structure " + tok,
		"prompt":        "SECRETPROMPT",
		"effort":        map[string]any{"level": "medium"},
	})
	out := a.StorableRaw("PostToolUse", raw)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("not JSON: %s", out)
	}
	s := string(out)
	for _, bad := range []string{"SECRETFILE", "SECRETOUT", "SECRETPROMPT", tok} {
		if strings.Contains(s, bad) {
			t.Errorf("%q stored: %s", bad, s)
		}
	}
	for _, key := range []string{"tool_name", "tool_use_id", "tool_input", "tool_response", "future_key", "prompt", "effort", "session_id"} {
		if _, ok := m[key]; !ok {
			t.Errorf("structure lost: %s missing", key)
		}
	}
	if !strings.Contains(s, "«dropped:") || !strings.Contains(s, `"file_path":"/a.txt"`) {
		t.Errorf("markers/kept fields: %s", s)
	}
	if got := a.StorableRaw("X", json.RawMessage(`garbage`)); !json.Valid(got) {
		t.Errorf("unparsable payload must still store as valid JSON: %s", got)
	}
}

// otherStrings collects every string value of a decoded payload except last_assistant_message itself.
func otherStrings(v any, skipKey string, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, e := range x {
			otherStrings(e, "", out)
		}
	case map[string]any:
		for k, e := range x {
			if k != skipKey {
				otherStrings(e, "", out)
			}
		}
	}
}

func TestOnlyTheMainTurnPreviewIsEverStoredInRawFrames(t *testing.T) {
	a := newAdapter() // default config: TurnPreviewChars = 200
	stop := string(a.StorableRaw("Stop", payload("Stop", map[string]any{"last_assistant_message": "main turn reply"})))
	if !strings.Contains(stop, "main turn reply") {
		t.Fatalf("Stop preview should be kept per config: %s", stop)
	}
	for _, hook := range []string{"SubagentStop", "StopFailure"} {
		out := string(a.StorableRaw(hook, payload(hook, map[string]any{"agent_id": "a", "last_assistant_message": "SECRETSUBAGENTOUTPUT"})))
		if strings.Contains(out, "SECRETSUBAGENTOUTPUT") || !strings.Contains(out, "«dropped:") {
			t.Errorf("%s: subagent/other output stored: %s", hook, out)
		}
	}
}

func FuzzNormalize(f *testing.F) {
	for _, h := range []string{"PreToolUse", "PermissionRequest", "Stop", "SubagentStop", "SessionStart", "Notification", "Nope"} {
		f.Add(h, `{"session_id":"s","tool_name":"Bash","tool_input":{"command":"ls"},"agent_id":"a","reason":"x","notification_type":"n","trigger":"t","new_cwd":"/b"}`)
	}
	f.Add("Stop", `{"session_id":"s","last_assistant_message":"SECRETFUZZMSG"}`)
	f.Fuzz(func(t *testing.T, hook, raw string) {
		a := newAdapter()
		res := a.Normalize(hook, json.RawMessage(raw), meta, nil)
		for _, e := range res.Events {
			if err := e.Validate(); err != nil {
				t.Fatalf("invalid event %s: %v", e.Type, err)
			}
			if _, err := json.Marshal(e.Envelope(1)); err != nil {
				t.Fatal(err)
			}
		}
		if st := a.StorableRaw(hook, json.RawMessage(raw)); !json.Valid(st) {
			t.Fatalf("StorableRaw produced invalid JSON: %q", st)
		}
		// With previews off, assistant text must not appear in events or facts unless the same text is also
		// legitimately kept from another field of the payload.
		if hook != "Stop" && hook != "SubagentStop" && hook != "StopFailure" {
			return // only these events carry the assistant's text
		}
		var src map[string]any
		if json.Unmarshal([]byte(raw), &src) != nil {
			return
		}
		msg, ok := src["last_assistant_message"].(string)
		if !ok || len(msg) < 8 {
			return
		}
		var others []string
		otherStrings(src, "last_assistant_message", &others)
		for _, o := range others {
			if strings.Contains(o, msg) || strings.Contains(msg, o) && len(o) > 0 {
				return
			}
		}
		r2 := claudehooks202610.New(adapter.Config{}).Normalize(hook, json.RawMessage(raw), meta, nil)
		if blob, _ := json.Marshal(snapshot(r2)); strings.Contains(string(blob), msg) {
			t.Fatalf("assistant text %q leaked with previews off: %s", msg, blob)
		}
	})
}
