// Package redact removes secrets from every string Vector stores or sends (§9.3, §11.3). It is a leaf
// package: policy lives here and nowhere else, and callers apply it before anything is persisted, logged,
// shown on the phone, or encrypted into a push.
//
// Redaction is conservative on purpose: a false positive hides a harmless token, a false negative leaks a
// credential. It is idempotent (redacting redacted text changes nothing) and never panics on any input.
package redact

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Marker replaces every redacted value.
const Marker = "«redacted»"

type rule struct {
	re   *regexp.Regexp
	repl string
	// kv rules have two groups (key part, value) and leave an already-redacted value alone, which keeps
	// redaction idempotent even when the marker is followed by closing punctuation.
	kv bool
}

// The rule set. Order matters: multi-line PEM blocks first, then URLs, then key/value forms, then bare tokens.
// Patterns are written so that fake test secrets must be assembled at runtime (see the tests): the source
// never contains a string that secret scanners would flag.
func plain(re *regexp.Regexp, repl string) rule  { return rule{re: re, repl: repl} }
func kvRule(re *regexp.Regexp, repl string) rule { return rule{re: re, repl: repl, kv: true} }

var rules = []rule{
	// PEM / OpenSSH private key blocks (also truncated ones: "-----BEGIN ... PRIVATE KEY-----" with no END).
	plain(regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)`), Marker),
	plain(regexp.MustCompile(`(?s)-----BEGIN (?:PGP PRIVATE KEY BLOCK|CERTIFICATE|ENCRYPTED [A-Z ]+)-----.*?(?:-----END [A-Z0-9 ]+-----|$)`), Marker),
	// userinfo in URLs: scheme://user:pass@host  and scheme://token@host
	plain(regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/@:]+(?::[^\s/@]*)?@`), "${1}"+Marker+"@"),
	// Authorization headers and bearer tokens
	plain(regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*)(?:bearer|basic|token)?\s*[A-Za-z0-9._~+/=\-]{8,}`), "${1}"+Marker),
	plain(regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{12,}`), "${1} "+Marker),
	// key=value / key: value / "key": "value" for sensitive key names (value: quoted string or up to whitespace, quote, ; & ,).
	// Key names are matched as words: "author" or "monkey" must not match "auth" or "key".
	kvRule(regexp.MustCompile(`(?i)\b((?:[a-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|client[_\-]?secret|credentials?|authorization)[a-z0-9_.\-]*)["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"'&;,}\])]+)`), "${1}"+Marker),
	kvRule(regexp.MustCompile(`(?i)(\s--?(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|auth[_\-]?token|access[_\-]?token|client[_\-]?secret)(?:\s+|=))("[^"]*"|'[^']*'|[^\s"']+)`), "${1}"+Marker),
	// curl -u user:pass / --user user:pass
	plain(regexp.MustCompile(`(?i)(\bcurl\b[^\n|;&]*?\s(?:-u|--user)[\s=]+)[^\s]+`), "${1}"+Marker),
	// bare provider tokens
	plain(regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), Marker),
	plain(regexp.MustCompile(`\bASIA[0-9A-Z]{16}\b`), Marker),
	plain(regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`), Marker),
	plain(regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`), Marker),
	plain(regexp.MustCompile(`\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b`), Marker),
	plain(regexp.MustCompile(`\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b`), Marker),
	plain(regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9\-]{10,}\b`), Marker),
	plain(regexp.MustCompile(`\bxapp-[A-Za-z0-9\-]{10,}\b`), Marker),
	plain(regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/]+`), Marker),
	plain(regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{30,}\b`), Marker),
	plain(regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}\b`), Marker),
	plain(regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{16,}\b`), Marker),
	plain(regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`), Marker), // JWT
}

// String returns s with secrets replaced by Marker.
func String(s string) string {
	if s == "" || !mayContainSecret(s) {
		return s
	}
	for _, r := range rules {
		if r.kv {
			s = r.re.ReplaceAllStringFunc(s, func(m string) string {
				g := r.re.FindStringSubmatch(m)
				if strings.HasPrefix(g[2], Marker) {
					return m
				}
				return g[1] + Marker
			})
			continue
		}
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// mayContainSecret is a cheap pre-filter so ordinary strings (paths, short labels) skip the regex pass.
func mayContainSecret(s string) bool {
	if len(s) < 8 {
		return false
	}
	l := strings.ToLower(s)
	for _, k := range []string{"-----", "://", "bearer", "basic ", "authorization", "pass", "pwd", "secret", "token", "key", "auth", "akia", "asia", "gh", "github_pat", "sk-", "sk_", "rk_", "xox", "xapp", "hooks.slack", "aiza", "npm_", "glpat", "eyj"} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

// Strings redacts every element.
func Strings(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = String(s)
	}
	return out
}

// JSON redacts every string value (not keys) inside a JSON document and returns valid JSON. Invalid JSON
// is returned as a redacted JSON string so nothing unredacted can slip through a parse failure.
func JSON(raw []byte) []byte {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		b, _ := json.Marshal(String(string(raw)))
		return b
	}
	b, err := json.Marshal(Value(v))
	if err != nil {
		b, _ = json.Marshal(String(string(raw)))
	}
	return b
}

// Value redacts every string in a decoded JSON value in place and returns it.
func Value(v any) any {
	switch x := v.(type) {
	case string:
		return String(x)
	case []any:
		for i := range x {
			x[i] = Value(x[i])
		}
		return x
	case map[string]any:
		for k, e := range x {
			x[k] = Value(e)
		}
		return x
	default:
		return v
	}
}
