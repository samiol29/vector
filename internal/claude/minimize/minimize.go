// Package minimize implements the tool-input minimisation table of spec §9.3. It runs in the adapter,
// before anything is stored or sent: file contents, prompts, patches and MCP argument values never leave
// the process memory of the daemon's ingest path.
package minimize

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/samiol29/vector/internal/canonjson"
	"github.com/samiol29/vector/internal/redact"
)

// Limits from §9.3.
const (
	MaxCommandChars     = 1000
	MaxDescriptionChars = 300
	MaxQueryChars       = 120
	MaxAgentDescChars   = 120
	MaxSummaryChars     = 200
)

// Result is the minimised view of one tool call.
type Result struct {
	Tool      string          // tool name as Claude Code reported it
	Summary   string          // one redacted line: "npm test", "/src/a.go", "example.com/docs"
	Detail    json.RawMessage // minimised tool_input as a JSON object (never nil)
	InputHash string          // sha256 of the canonical RAW tool_input; correlates PermissionRequest to PostToolUse (§7.4)
}

// Input minimises the raw tool_input of tool. A nil/invalid/non-object input yields an empty Detail.
func Input(tool string, raw json.RawMessage) Result {
	r := Result{Tool: tool, Detail: json.RawMessage(`{}`), InputHash: hashInput(raw)}
	var in map[string]json.RawMessage
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &in) // not an object -> in stays nil
	}
	detail := map[string]any{}
	switch {
	case tool == "Bash" || tool == "PowerShell":
		if cmd, ok := str(in, "command"); ok {
			cmd = clip(redact.String(cmd), MaxCommandChars)
			detail["command"] = cmd
			r.Summary = firstLine(cmd)
		}
		if d, ok := str(in, "description"); ok {
			detail["description"] = clip(redact.String(d), MaxDescriptionChars)
		}
		if b, ok := boolean(in, "run_in_background"); ok {
			detail["run_in_background"] = b
		}
	case tool == "Edit" || tool == "Write" || tool == "MultiEdit":
		if p, ok := str(in, "file_path"); ok {
			p = redact.String(p)
			detail["file_path"] = p
			r.Summary = p
		}
	case tool == "NotebookEdit":
		for _, k := range []string{"notebook_path", "file_path"} {
			if p, ok := str(in, k); ok {
				p = redact.String(p)
				detail["file_path"] = p
				r.Summary = p
				break
			}
		}
	case tool == "Read":
		if p, ok := str(in, "file_path"); ok {
			p = redact.String(p)
			detail["file_path"] = p
			r.Summary = p
		}
		for _, k := range []string{"offset", "limit"} {
			if n, ok := number(in, k); ok {
				detail[k] = n
			}
		}
	case tool == "Grep" || tool == "Glob":
		for _, k := range []string{"pattern", "path", "glob"} {
			if v, ok := str(in, k); ok {
				detail[k] = clip(redact.String(v), MaxQueryChars*2)
			}
		}
		if p, ok := detail["pattern"].(string); ok {
			r.Summary = p
		}
	case tool == "WebFetch":
		if u, ok := str(in, "url"); ok {
			hp := hostAndPath(u)
			detail["url"] = hp
			r.Summary = hp
		}
	case tool == "WebSearch":
		if q, ok := str(in, "query"); ok {
			q = clip(redact.String(q), MaxQueryChars)
			detail["query"] = q
			r.Summary = q
		}
	case tool == "Agent" || tool == "Task":
		st, _ := str(in, "subagent_type")
		if st != "" {
			detail["subagent_type"] = redact.String(st)
		}
		if d, ok := str(in, "description"); ok {
			d = clip(redact.String(d), MaxAgentDescChars)
			detail["description"] = d
			r.Summary = strings.TrimSpace(joinNonEmpty(": ", st, d))
		}
	case strings.HasPrefix(tool, "mcp__"):
		server, name := splitMCP(tool)
		detail["server"], detail["tool"] = server, name
		detail["arg_keys"] = sortedKeys(in)
		r.Summary = server + "/" + name
	default:
		detail["keys"] = sortedKeys(in)
	}
	r.Summary = clip(r.Summary, MaxSummaryChars)
	b, err := json.Marshal(detail)
	if err == nil {
		r.Detail = b
	}
	return r
}

// Activity renders the session's `current_activity` label: "Bash: npm test" (§8 sessions).
func Activity(tool, summary string) string {
	if summary == "" {
		return tool
	}
	return tool + ": " + summary
}

func hashInput(raw json.RawMessage) string {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		raw = json.RawMessage(`{}`)
	}
	if h, err := canonjson.Hash(raw); err == nil {
		return h
	}
	sum := sha256.Sum256(raw) // unparseable: still gives a stable correlation key
	return "sha256:" + hex.EncodeToString(sum[:])
}

func str(m map[string]json.RawMessage, k string) (string, bool) {
	v, ok := m[k]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(v, &s) != nil {
		return "", false
	}
	return s, true
}

func boolean(m map[string]json.RawMessage, k string) (bool, bool) {
	v, ok := m[k]
	if !ok {
		return false, false
	}
	var b bool
	if json.Unmarshal(v, &b) != nil {
		return false, false
	}
	return b, true
}

func number(m map[string]json.RawMessage, k string) (json.Number, bool) {
	v, ok := m[k]
	if !ok {
		return "", false
	}
	var n json.Number
	if json.Unmarshal(v, &n) != nil {
		return "", false
	}
	return n, true
}

func sortedKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, redact.String(k))
	}
	sort.Strings(keys)
	return keys
}

// clip shortens s to at most n characters (not bytes), appending "…" when it cut.
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func joinNonEmpty(sep string, parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}

// hostAndPath keeps only host + path of a URL: no scheme, userinfo, query or fragment (§9.3).
func hostAndPath(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		// not a URL we can take apart: keep nothing that could carry a query or credentials
		s := raw
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i]
		}
		return clip(redact.String(s), MaxSummaryChars)
	}
	return clip(redact.String(u.Hostname()+u.EscapedPath()), MaxSummaryChars)
}

// splitMCP splits "mcp__server__tool" (tool names may contain further "__").
func splitMCP(name string) (server, tool string) {
	rest := strings.TrimPrefix(name, "mcp__")
	server, tool, ok := strings.Cut(rest, "__")
	if !ok {
		return rest, ""
	}
	return server, tool
}
