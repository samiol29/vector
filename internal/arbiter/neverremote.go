package arbiter

import (
	"encoding/json"
	"strings"
)

// NeverRemote matches the `never_remote` config list (§7.2, §18.1): requests that are never held, so the owner always
// answers them at the Mac. Patterns are `Tool` or `Tool(glob)`; `*` matches any run of characters. A pattern without
// parentheses is a glob on the tool name (`mcp__*`).
//
// Matching is deliberately generous, because a miss means a dangerous command can be approved from a phone: a Bash
// command matches if the whole command or any segment of it (split at && || ; | & newlines, subshell and backtick
// openers) matches, and a pattern ending in " *" also matches the bare command (`git push` for `git push *`).
type NeverRemote struct{ patterns []nrPattern }

type nrPattern struct {
	tool, glob string
	hasArg     bool
}

// NewNeverRemote parses the configured patterns; blank entries are ignored.
func NewNeverRemote(patterns []string) NeverRemote {
	var n NeverRemote
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if i := strings.IndexByte(p, '('); i > 0 && strings.HasSuffix(p, ")") {
			n.patterns = append(n.patterns, nrPattern{tool: p[:i], glob: p[i+1 : len(p)-1], hasArg: true})
		} else {
			n.patterns = append(n.patterns, nrPattern{tool: p})
		}
	}
	return n
}

// Matches reports whether the request (tool name and its minimised input) is on the list.
func (n NeverRemote) Matches(tool string, detail json.RawMessage) bool {
	var in map[string]json.RawMessage
	_ = json.Unmarshal(detail, &in)
	for _, p := range n.patterns {
		if !p.hasArg {
			if glob(p.tool, tool) {
				return true
			}
			continue
		}
		if !glob(p.tool, tool) {
			continue
		}
		for _, cand := range candidates(tool, in) {
			if glob(p.glob, cand) || (strings.HasSuffix(p.glob, " *") && cand == strings.TrimSuffix(p.glob, " *")) {
				return true
			}
		}
		if p.glob == "*" {
			return true
		}
	}
	return false
}

func str(in map[string]json.RawMessage, key string) string {
	var s string
	_ = json.Unmarshal(in[key], &s)
	return s
}

func candidates(tool string, in map[string]json.RawMessage) []string {
	if tool == "Bash" || tool == "PowerShell" {
		cmd := str(in, "command")
		if cmd == "" {
			return nil
		}
		return append([]string{strings.TrimSpace(cmd)}, segments(cmd)...)
	}
	for _, k := range []string{"file_path", "path", "pattern", "url", "query"} {
		if s := str(in, k); s != "" {
			return []string{s}
		}
	}
	return nil
}

var splitter = strings.NewReplacer("&&", "\n", "||", "\n", ";", "\n", "|", "\n", "&", "\n", "$(", "\n", "`", "\n", "(", "\n", ")", "\n", "{", "\n", "}", "\n")

func segments(cmd string) []string {
	var out []string
	for _, s := range strings.Split(splitter.Replace(cmd), "\n") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// glob matches s against pattern where `*` matches any run of characters (including none) and everything else is literal.
func glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}
