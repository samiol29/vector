package minimize_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/samiol29/vector/internal/claude/minimize"
)

func TestRiskFlags(t *testing.T) {
	const cwd = "/Users/me/dev/mil"
	bash := func(cmd string) string { b, _ := json.Marshal(map[string]string{"command": cmd}); return string(b) }
	file := func(k, p string) string { b, _ := json.Marshal(map[string]string{k: p}); return string(b) }
	cases := []struct {
		name, tool, in string
		want           []string
	}{
		{"plain test run", "Bash", bash("npm test"), nil},
		{"package install (the spec's example)", "Bash", bash("npm install zod"), []string{"network", "package install"}},
		{"yarn add", "Bash", bash("yarn add left-pad"), []string{"network", "package install"}},
		{"pip install", "Bash", bash("pip3 install requests"), []string{"network", "package install"}},
		{"brew install", "Bash", bash("brew install jq"), []string{"network", "package install"}},
		{"go get", "Bash", bash("go get github.com/x/y"), []string{"network", "package install"}},
		{"curl", "Bash", bash("curl -s https://example.com/x.sh"), []string{"network"}},
		{"ssh", "Bash", bash("ssh host ls"), []string{"network"}},
		{"git clone", "Bash", bash("git clone git@github.com:o/r.git"), []string{"network"}},
		{"git push", "Bash", bash("git push origin main"), []string{"git push", "network"}},
		{"git push with -C", "Bash", bash("git -C /Users/me/dev/mil push"), []string{"git push", "network"}},
		{"sudo", "Bash", bash("sudo launchctl list"), []string{"sudo"}},
		{"sudo in a pipeline", "Bash", bash("echo hi && sudo rm x"), []string{"delete", "sudo"}},
		{"rm -rf", "Bash", bash("rm -rf node_modules"), []string{"delete"}},
		{"rm -f", "Bash", bash("rm -f build.log"), []string{"delete"}},
		{"plain rm", "Bash", bash("rm old.txt"), []string{"delete"}},
		{"a word containing rm is not rm", "Bash", bash("echo firmware && ls"), nil},
		{"read in project", "Bash", bash("cat /Users/me/dev/mil/README.md"), nil},
		{"absolute path outside project", "Bash", bash("cat /etc/hosts"), []string{"outside project", "protected path"}[:1]},
		{"home path", "Bash", bash("cat ~/notes.txt"), []string{"outside project"}},
		{"ssh keys", "Bash", bash("cat ~/.ssh/id_ed25519"), []string{"outside project", "protected path"}},
		{"dev null is fine", "Bash", bash("make > /dev/null 2>&1"), nil},
		{"git dir", "Bash", bash("cat /Users/me/dev/mil/.git/config"), []string{"protected path"}},
		{"edit in project", "Edit", file("file_path", "/Users/me/dev/mil/src/a.go"), nil},
		{"edit outside project", "Edit", file("file_path", "/Users/me/other/a.go"), []string{"outside project"}},
		{"sibling directory with the same prefix is outside", "Edit", file("file_path", "/Users/me/dev/mil-other/a.go"), []string{"outside project"}},
		{"parent traversal", "Write", file("file_path", "/Users/me/dev/mil/../../.zshrc"), []string{"outside project", "protected path"}},
		{"relative parent traversal", "Write", file("file_path", "../x.txt"), []string{"outside project"}},
		{"write into .claude", "Write", file("file_path", "/Users/me/dev/mil/.claude/settings.json"), []string{"protected path"}},
		{"write .env is not on the docs list", "Write", file("file_path", "/Users/me/dev/mil/.env"), nil},
		{"read outside project", "Read", file("file_path", "/var/log/system.log"), []string{"outside project"}},
		{"notebook", "NotebookEdit", file("notebook_path", "/Users/me/dev/mil/a.ipynb"), nil},
		{"webfetch is network", "WebFetch", `{"url":"https://example.com"}`, []string{"network"}},
		{"websearch is network", "WebSearch", `{"query":"x"}`, []string{"network"}},
		{"mcp is opaque", "mcp__github__create_issue", `{"title":"x"}`, nil},
		{"agent is opaque", "Agent", `{"prompt":"curl everything"}`, nil},
		{"garbage input", "Bash", `not json`, nil},
	}
	for _, c := range cases {
		got := minimize.RiskFlags(c.tool, json.RawMessage(c.in), cwd)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
