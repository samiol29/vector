package minimize_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/samiol29/vector/internal/claude/minimize"
)

func detail(t *testing.T, r minimize.Result) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Detail, &m); err != nil {
		t.Fatalf("Detail is not a JSON object: %q (%v)", r.Detail, err)
	}
	return m
}

func TestMinimisationTable(t *testing.T) {
	long := strings.Repeat("x", 2500)
	cases := []struct {
		name, tool, in string
		wantDetail     map[string]any
		wantSummary    string
		absent         []string // strings that must not appear anywhere in the output
	}{
		{"bash keeps command, description, background flag", "Bash", `{"command":"npm test","description":"Run tests","run_in_background":true,"timeout":120000}`,
			map[string]any{"command": "npm test", "description": "Run tests", "run_in_background": true}, "npm test", nil},
		{"bash summary is the first line", "Bash", `{"command":"cd app\nnpm run build"}`, map[string]any{"command": "cd app\nnpm run build"}, "cd app", nil},
		{"bash command capped at 1000 chars", "Bash", `{"command":"` + long + `"}`, map[string]any{"command": strings.Repeat("x", 1000) + "…"}, strings.Repeat("x", 200) + "…", nil},
		{"powershell is treated like bash", "PowerShell", `{"command":"Get-ChildItem"}`, map[string]any{"command": "Get-ChildItem"}, "Get-ChildItem", nil},
		{"edit drops old/new strings", "Edit", `{"file_path":"/a/b.go","old_string":"SECRETOLD","new_string":"SECRETNEW","replace_all":true}`, map[string]any{"file_path": "/a/b.go"}, "/a/b.go", []string{"SECRETOLD", "SECRETNEW"}},
		{"write drops content", "Write", `{"file_path":"/a/c.txt","content":"SECRETBODY"}`, map[string]any{"file_path": "/a/c.txt"}, "/a/c.txt", []string{"SECRETBODY"}},
		{"multiedit drops edits", "MultiEdit", `{"file_path":"/a/d.go","edits":[{"old_string":"SECRETA","new_string":"SECRETB"}]}`, map[string]any{"file_path": "/a/d.go"}, "/a/d.go", []string{"SECRETA", "SECRETB"}},
		{"notebookedit drops cell source", "NotebookEdit", `{"notebook_path":"/n.ipynb","new_source":"SECRETCELL","cell_id":"c1"}`, map[string]any{"file_path": "/n.ipynb"}, "/n.ipynb", []string{"SECRETCELL"}},
		{"read keeps path and window", "Read", `{"file_path":"/a/e.go","offset":10,"limit":50}`, map[string]any{"file_path": "/a/e.go", "offset": json.Number("10"), "limit": json.Number("50")}, "/a/e.go", nil},
		{"grep keeps pattern path glob", "Grep", `{"pattern":"TODO","path":"src","glob":"*.go","-i":true,"output_mode":"content"}`, map[string]any{"pattern": "TODO", "path": "src", "glob": "*.go"}, "TODO", nil},
		{"glob keeps pattern and path", "Glob", `{"pattern":"**/*.ts","path":"web"}`, map[string]any{"pattern": "**/*.ts", "path": "web"}, "**/*.ts", nil},
		{"webfetch keeps host+path only", "WebFetch", `{"url":"https://user:pw@example.com/docs/page?token=SECRETQ&x=1#frag","prompt":"SECRETPROMPT summarize"}`, map[string]any{"url": "example.com/docs/page"}, "example.com/docs/page", []string{"SECRETQ", "SECRETPROMPT", "user", "pw", "https"}},
		{"websearch query capped at 120", "WebSearch", `{"query":"` + strings.Repeat("q", 300) + `"}`, map[string]any{"query": strings.Repeat("q", 120) + "…"}, strings.Repeat("q", 120) + "…", nil},
		{"agent drops prompt", "Agent", `{"subagent_type":"general-purpose","description":"find bugs","prompt":"SECRETINSTRUCTIONS"}`, map[string]any{"subagent_type": "general-purpose", "description": "find bugs"}, "general-purpose: find bugs", []string{"SECRETINSTRUCTIONS"}},
		{"task drops prompt", "Task", `{"description":"explore","prompt":"SECRETINSTRUCTIONS"}`, map[string]any{"description": "explore"}, "explore", []string{"SECRETINSTRUCTIONS"}},
		{"mcp: names and arg keys only", "mcp__github__create_issue", `{"title":"SECRETTITLE","body":"SECRETBODY","labels":["x"]}`, map[string]any{"server": "github", "tool": "create_issue", "arg_keys": []any{"body", "labels", "title"}}, "github/create_issue", []string{"SECRETTITLE", "SECRETBODY"}},
		{"mcp tool name may contain __", "mcp__srv__ns__tool", `{}`, map[string]any{"server": "srv", "tool": "ns__tool", "arg_keys": []any{}}, "srv/ns__tool", nil},
		{"unknown tool: top-level keys only", "FutureTool", `{"b":"SECRETV","a":{"nested":"SECRETN"}}`, map[string]any{"keys": []any{"a", "b"}}, "", []string{"SECRETV", "SECRETN"}},
	}
	for _, c := range cases {
		r := minimize.Input(c.tool, json.RawMessage(c.in))
		got := detail(t, r)
		if !reflect.DeepEqual(got, normalise(c.wantDetail)) {
			t.Errorf("%s: detail\n got %v\nwant %v", c.name, got, c.wantDetail)
		}
		if r.Summary != c.wantSummary {
			t.Errorf("%s: summary %q want %q", c.name, r.Summary, c.wantSummary)
		}
		all := string(r.Detail) + r.Summary
		for _, a := range c.absent {
			if strings.Contains(all, a) {
				t.Errorf("%s: %q leaked into %s", c.name, a, all)
			}
		}
		if !strings.HasPrefix(r.InputHash, "sha256:") || len(r.InputHash) != 71 {
			t.Errorf("%s: hash %q", c.name, r.InputHash)
		}
	}
}

// normalise round-trips expected values through JSON so numbers compare as decoded.
func normalise(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func TestSecretsAreRedactedInsideKeptFields(t *testing.T) {
	tok := "ghp_" + strings.Repeat("aB3dE5fG7h", 4)
	r := minimize.Input("Bash", json.RawMessage(`{"command":"git clone https://alice:hunter2hunter2@github.com/x/y # `+tok+`","description":"clone with token=`+tok+`"}`))
	for _, s := range []string{tok, "hunter2hunter2"} {
		if strings.Contains(string(r.Detail), s) || strings.Contains(r.Summary, s) {
			t.Fatalf("%q survived: %s / %s", s, r.Detail, r.Summary)
		}
	}
	// redaction happens before clipping, so a secret straddling the cut cannot leak its first half
	cmd := strings.Repeat("a", 990) + " ghp_" + strings.Repeat("Z9", 20)
	r = minimize.Input("Bash", json.RawMessage(`{"command":"`+cmd+`"}`))
	if strings.Contains(string(r.Detail), "ghp_") {
		t.Fatalf("partial secret leaked across the clip boundary: %s", r.Detail[len(r.Detail)-60:])
	}
}

func TestInputHashIsOverTheRawInputNotTheMinimisedView(t *testing.T) {
	a := minimize.Input("Write", json.RawMessage(`{"file_path":"/f","content":"one"}`))
	b := minimize.Input("Write", json.RawMessage(`{"content":"one","file_path":"/f"}`)) // same input, different key order and spacing
	c := minimize.Input("Write", json.RawMessage(`{"file_path":"/f","content":"two"}`)) // differs only in dropped content
	if a.InputHash != b.InputHash {
		t.Fatal("key order changed the hash")
	}
	if a.InputHash == c.InputHash {
		t.Fatal("hash ignores content that minimisation drops: a different Write would correlate as the same request")
	}
	// absent / null / non-object inputs still hash (correlation key must always exist) and never panic
	for _, in := range []string{``, `null`, `[1,2]`, `"str"`, `{`, `42`} {
		r := minimize.Input("Bash", json.RawMessage(in))
		if !strings.HasPrefix(r.InputHash, "sha256:") || string(r.Detail) != `{}` {
			t.Errorf("%q: hash=%q detail=%s", in, r.InputHash, r.Detail)
		}
	}
	if minimize.Input("Bash", nil).InputHash != minimize.Input("Bash", json.RawMessage(`{}`)).InputHash {
		t.Error("missing tool_input must hash like {}")
	}
}

func TestMatchingPermissionRequestAndPostToolUseInputsCorrelate(t *testing.T) {
	// E4 (OBSERVED): the PermissionRequest and the PostToolUse of the same call carry equal tool_input.
	req := minimize.Input("Bash", json.RawMessage(`{"command":"python3 -c \"open('e1-file.txt','w').write('x')\"","description":"Write 'x' to e1-file.txt"}`))
	post := minimize.Input("Bash", json.RawMessage(`{"description":"Write 'x' to e1-file.txt","command":"python3 -c \"open('e1-file.txt','w').write('x')\""}`))
	if req.InputHash != post.InputHash {
		t.Fatal("correlation key differs")
	}
}

func TestActivityLabel(t *testing.T) {
	if got := minimize.Activity("Bash", "npm test"); got != "Bash: npm test" {
		t.Fatal(got)
	}
	if got := minimize.Activity("FutureTool", ""); got != "FutureTool" {
		t.Fatal(got)
	}
}

func FuzzInput(f *testing.F) {
	f.Add("Bash", `{"command":"ls"}`)
	f.Add("Write", `{"file_path":"/a","content":"SECRETFUZZ"}`)
	f.Add("mcp__a__b", `{"k":1}`)
	f.Add("WebFetch", `{"url":"http://[::1"}`)
	f.Fuzz(func(t *testing.T, tool, in string) {
		r := minimize.Input(tool, json.RawMessage(in))
		var m map[string]any
		if err := json.Unmarshal(r.Detail, &m); err != nil {
			t.Fatalf("Detail invalid: %q", r.Detail)
		}
		// The dropped fields of write-like tools must never reappear in the minimised view.
		if tool != "Write" && tool != "Edit" {
			return
		}
		var src map[string]any
		if json.Unmarshal([]byte(in), &src) != nil {
			return
		}
		for _, k := range []string{"content", "old_string", "new_string"} {
			v, ok := src[k].(string)
			if !ok || len(v) < 4 {
				continue
			}
			if fp, _ := src["file_path"].(string); strings.Contains(fp, v) {
				continue // the same text legitimately appears in the kept path
			}
			if strings.Contains(string(r.Detail), v) {
				t.Fatalf("%s leaked: %s", k, r.Detail)
			}
		}
	})
}
