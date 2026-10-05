package redact_test

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/samiol29/vector/internal/redact"
)

// secret builds a fake credential at runtime so the repository never contains a string a secret scanner
// would flag: prefix and body are only joined here.
func secret(prefix string, n int) string {
	const alpha = "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYzAbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; b.Len() < len(prefix)+n; i++ {
		b.WriteByte(alpha[(i*7+3)%len(alpha)])
	}
	return b.String()
}

func TestSecretsAreRemovedFromEveryContext(t *testing.T) {
	aws := "AKIA" + "IOSFODNN7EXAMPLE"
	pem := "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\nAAAAB3NzaC1lZDI1NTE5AAAAIA\n-----END " + "OPENSSH PRIVATE KEY-----"
	jwt := "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	cases := []struct{ name, in, secret string }{
		{"aws access key", "aws s3 ls --profile x # " + aws, aws},
		{"aws temp key", "export K=" + "ASIA" + "ABCDEFGHIJKLMNOP", "ASIA" + "ABCDEFGHIJKLMNOP"},
		{"github classic", "git clone https://x/y # " + secret("ghp_", 36), secret("ghp_", 36)},
		{"github oauth", secret("gho_", 36), secret("gho_", 36)},
		{"github app server", "token " + secret("ghs_", 36), secret("ghs_", 36)},
		{"github fine-grained", secret("github_pat_", 60), secret("github_pat_", 60)},
		{"openai/anthropic style", "export X=" + secret("sk-", 40), secret("sk-", 40)},
		{"anthropic style", secret("sk-ant-api03-", 50), secret("sk-ant-api03-", 50)},
		{"slack bot", secret("xoxb-", 40), secret("xoxb-", 40)},
		{"slack app", secret("xapp-", 30), secret("xapp-", 30)},
		{"slack webhook", "curl -X POST https://hooks.slack.com/services/" + "T000/B000/" + secret("", 24), "T000/B000/" + secret("", 24)},
		{"stripe live", secret("sk_live_", 28), secret("sk_live_", 28)},
		{"stripe restricted", secret("rk_test_", 28), secret("rk_test_", 28)},
		{"google api key", "key=" + secret("AIza", 35), secret("AIza", 35)},
		{"npm token", secret("npm_", 36), secret("npm_", 36)},
		{"gitlab", secret("glpat-", 24), secret("glpat-", 24)},
		{"jwt", "curl -H 'X-Token: " + jwt + "' https://api", jwt},
		{"pem block", "echo '" + pem + "' > key", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"},
		{"pem truncated", "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdef", "MIIEowIBAAKCAQEA1234567890abcdef"},
		{"url user:pass", "git clone https://alice:" + "hunter2hunter2" + "@github.com/org/repo.git", "hunter2hunter2"},
		{"url token only", "git remote add o https://" + secret("ghp_", 36) + "@github.com/x/y", secret("ghp_", 36)},
		{"url with port", "psql postgres://app:" + "s3cr3tPw" + "@db.internal:5432/app", "s3cr3tPw"},
		{"bearer header", `curl -H "Authorization: Bearer ` + secret("", 40) + `" https://api.example.com`, secret("", 40)},
		{"basic auth", "Authorization: Basic " + "dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA"},
		{"bare bearer", "got Bearer " + secret("", 30) + " back", secret("", 30)},
		{"password=", "mysql -u root password=" + "correct-horse-battery", "correct-horse-battery"},
		{"PASSWORD quoted", `PASSWORD="` + "my long pass phrase" + `" ./run`, "my long pass phrase"},
		{"token:", "token: " + secret("", 24), secret("", 24)},
		{"api_key env", "API_KEY=" + secret("", 32) + " node app.js", secret("", 32)},
		{"aws secret env", "AWS_SECRET_ACCESS_KEY=" + secret("", 40), secret("", 40)},
		{"client secret", "client_secret=" + secret("", 30), secret("", 30)},
		{"--password flag", "mysql --password " + "hunter2hunter2" + " -e 'select 1'", "hunter2hunter2"},
		{"--token= flag", "gh auth login --token=" + secret("", 30), secret("", 30)},
		{"curl -u", "curl -u admin:" + "p4ssw0rdp4ss" + " https://x", "p4ssw0rdp4ss"},
		{"curl --user", "curl --user admin:" + "p4ssw0rdp4ss" + " https://x", "p4ssw0rdp4ss"},
		{"json-ish", `{"access_key": "` + secret("", 30) + `"}`, secret("", 30)},
	}
	for _, c := range cases {
		out := redact.String(c.in)
		if strings.Contains(out, c.secret) {
			t.Errorf("%s: secret survived\n in: %s\nout: %s", c.name, c.in, out)
		}
		if !strings.Contains(out, redact.Marker) {
			t.Errorf("%s: no marker in %q", c.name, out)
		}
		if again := redact.String(out); again != out {
			t.Errorf("%s: not idempotent:\n1: %s\n2: %s", c.name, out, again)
		}
	}
}

func TestOrdinaryTextIsLeftAlone(t *testing.T) {
	for _, s := range []string{
		"npm test", "git push origin main", "git push -u origin feature/x", "ls -la /Users/me/tokens.txt", "echo key",
		"SELECT * FROM users WHERE token_count > 5", "docker run -e TOKEN myimage", "https://example.com/path?x=1&y=2",
		"7b9e0c3a-0d14-4f7c-9a3b-1c2d3e4f5a6b", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"d670460b4b4aece5915caf5c68d12f560a9fe3e4", "python3 -c \"print('hi')\"", "tail -f /var/log/system.log",
		"/Users/me/project/src/password_reset.go", "make release", "cat README.md", "authors list", "monkey patching",
		"short", "", "claude --version", "curl https://example.com/health", "rm -rf node_modules",
		"keyboard shortcuts", "git log --author=alice", "tokenizer.encode(text)", "Bash: npm install zod",
	} {
		if got := redact.String(s); got != s {
			t.Errorf("changed an innocent string:\n in: %q\nout: %q", s, got)
		}
	}
}

func TestKeyNamesStayVisibleSoTheRedactedCommandIsStillUseful(t *testing.T) {
	out := redact.String("deploy.sh --token=" + secret("", 24) + " --region us-east-1")
	if !strings.Contains(out, "--token="+redact.Marker) || !strings.Contains(out, "--region us-east-1") {
		t.Fatal(out)
	}
	out = redact.String("git clone https://alice:" + "hunter2hunter2" + "@github.com/org/repo.git")
	if !strings.Contains(out, "https://"+redact.Marker+"@github.com/org/repo.git") {
		t.Fatal(out)
	}
}

func TestJSONRedactsEveryStringAndKeepsStructure(t *testing.T) {
	tok := secret("ghp_", 36)
	in := `{"a":"x","b":["` + tok + `",1,true,null],"c":{"d":"Authorization: Bearer ` + secret("", 30) + `","n":12345678901234567890}}`
	out := redact.JSON([]byte(in))
	if strings.Contains(string(out), tok) || strings.Contains(string(out), secret("", 30)) {
		t.Fatal(string(out))
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("not valid JSON: %v", err)
	}
	if !strings.Contains(string(out), `"n":12345678901234567890`) {
		t.Fatalf("large number mangled: %s", out)
	}
	// invalid JSON never passes through unredacted
	bad := redact.JSON([]byte(`{"oops": "` + tok))
	if strings.Contains(string(bad), tok) || !json.Valid(bad) {
		t.Fatalf("invalid-JSON path leaked or produced invalid JSON: %s", bad)
	}
}

func FuzzString(f *testing.F) {
	for _, s := range []string{"", "password=x", "-----BEGIN PRIVATE KEY-----", "https://a:b@c", "Bearer abcdefghijklmnop", "\xff\xfe", strings.Repeat("a", 5000)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := redact.String(s)
		if utf8.ValidString(s) && !utf8.ValidString(out) {
			t.Fatalf("produced invalid UTF-8 from valid input %q", s)
		}
		if redact.String(out) != out {
			t.Fatalf("not idempotent for %q: %q -> %q", s, out, redact.String(out))
		}
	})
}

func BenchmarkTypicalCommand(b *testing.B) {
	cmd := "cd /Users/me/dev/app && npm run build -- --mode production && git status --porcelain"
	for i := 0; i < b.N; i++ {
		redact.String(cmd)
	}
}
