package gitc

import (
	"net/url"
	"strings"

	"github.com/samiol29/vector/internal/redact"
)

// RedactRemote strips credentials from a remote URL (§8 `remote_url_redacted`) and returns the host for the GitHub
// check. It understands https/http/ssh/git URLs, scp-style `user@host:path`, and local paths; the userinfo
// (`user:token@`) of a URL never survives, query strings and fragments are dropped, and the result also passes through
// the secret redactor as a last line of defence. ok is false for an empty or unparseable remote.
func RedactRemote(raw string) (redacted, host string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\x00\r\n") {
		return "", "", false
	}
	if i := strings.Index(raw, "://"); i > 0 {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			if u != nil && u.Scheme == "file" {
				return "file://" + u.Path, "", true
			}
			return "", "", false
		}
		path := strings.TrimSuffix(u.EscapedPath(), "/")
		out := u.Scheme + "://" + u.Host + path // userinfo is never kept in URL form
		return redact.String(out), strings.ToLower(u.Hostname()), true
	}
	// scp-like: [user@]host:path. Userinfo is whatever precedes the last '@' before the first '/'.
	head := raw
	if sl := strings.IndexByte(raw, '/'); sl >= 0 {
		head = raw[:sl]
	}
	user, rest := "", raw
	if at := strings.LastIndexByte(head, '@'); at >= 0 {
		user, rest = raw[:at], raw[at+1:]
		if strings.Contains(user, ":") { // user:password@: never keep any of it
			user = ""
		}
	}
	if c := strings.IndexByte(rest, ':'); c > 0 && !strings.Contains(rest[:c], "/") {
		out := rest
		if user != "" {
			out = user + "@" + rest
		}
		return redact.String(out), strings.ToLower(rest[:c]), true
	}
	return redact.String(raw), "", true // a local path remote
}
