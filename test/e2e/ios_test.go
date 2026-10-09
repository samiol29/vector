//go:build e2eios

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// TestIOSSimulator drives the real app in the iOS Simulator against the real daemon binary and fakeclaude (docs/ios.md, "End-to-end").
// Run it with: go test -tags e2eios -count=1 -run TestIOSSimulator ./test/e2e
func TestIOSSimulator(t *testing.T) {
	if _, err := exec.LookPath("xcodebuild"); err != nil {
		t.Skip("xcodebuild is not available")
	}
	d := startDaemon(t, opts{loopback: true})
	out, code := d.cli("pair", "--json", "--no-qr")
	var pc struct{ Code string }
	if code != 0 || json.Unmarshal([]byte(out), &pc) != nil {
		t.Fatalf("pair: %d %s", code, out)
	}
	shared, err := os.MkdirTemp("/tmp", "vector-e2e-ios")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shared) })

	// a live Claude session in a project the app will list by name
	proj := filepath.Join(t.TempDir(), "e2eproj")
	_ = os.MkdirAll(proj, 0o755)
	for _, args := range [][]string{{"init", "-q"}, {"-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "first"}} {
		c := exec.Command("git", append([]string{"-C", proj}, args...)...)
		c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git: %v %s", err, b)
		}
	}
	claudeProc := startClaude(t, d)
	sess := newSession(t, 1, proj)
	sess.start(claudeProc, "startup")

	root, _ := filepath.Abs("../..")
	cmd := exec.Command("xcodebuild", "test", "-project", "ios/Vector.xcodeproj", "-scheme", "Vector", "-destination", "platform=iOS Simulator,name=iPhone 17",
		"-only-testing:VectorUITests/VectorE2ETests/testPairSeeSessionsDenyAPermissionBackgroundAndRecover", "-derivedDataPath", "/tmp/vector-e2e-dd")
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("TEST_RUNNER_VECTOR_E2E_ENDPOINT=http://127.0.0.1:%d", d.port), "TEST_RUNNER_VECTOR_E2E_CODE="+pc.Code, "TEST_RUNNER_VECTOR_E2E_DIR="+shared)
	var xc bytes.Buffer
	cmd.Stdout, cmd.Stderr = &xc, &xc
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- cmd.Wait() }()
	fail := func(f string, a ...any) {
		_ = cmd.Process.Kill()
		if b, err := os.ReadFile(filepath.Join(shared, "ui-failure.txt")); err == nil {
			xc.WriteString("\n--- what the app showed ---\n" + tail(string(b), 3000))
		}
		t.Fatalf(f+"\n--- xcodebuild ---\n%s", append(a, tail(xc.String(), 9000))...)
	}
	waitFile := func(name string, d time.Duration) {
		deadline := time.Now().Add(d)
		for {
			if _, err := os.Stat(filepath.Join(shared, name)); err == nil {
				return
			}
			select {
			case err := <-finished:
				finished <- err
				if _, serr := os.Stat(filepath.Join(shared, name)); serr != nil {
					fail("xcodebuild ended before %q: %v", name, err)
				}
				return
			default:
			}
			if time.Now().After(deadline) {
				fail("timed out waiting for the app (%s)", name)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	waitFile("paired", 5*time.Minute) // build + install + launch + pair
	// the phone is paired and its stream is open: ask for permission through the real shim
	time.Sleep(2 * time.Second)
	reply := sess.permission(claudeProc, "Bash", map[string]any{"command": "echo e2e-deny-me"}, "", nil)
	var r reply2
	select {
	case rr := <-reply:
		r = reply2{rr.Stdout, rr.Exit}
	case <-time.After(2 * time.Minute):
		fail("the app never denied the request")
	}
	dec := decisionJSON(t, r.stdout)
	if r.exit != 0 || dec["behavior"] != "deny" {
		fail("the shim must print a deny decision, got %+v", r)
	}
	waitFile("denied", time.Minute)
	waitFile("foregrounded", 2*time.Minute)

	// the decision was verified by the daemon as a real signature
	if out, code := d.cli("audit", "verify"); code != 0 || !strings.Contains(out, "1 signed") {
		fail("audit verify: %d %s", code, out)
	}

	// restart the daemon under the app: it shows the quiet reconnecting banner and recovers on its own
	_ = os.WriteFile(filepath.Join(shared, "daemon-restarting"), nil, 0o644)
	d.stop()
	time.Sleep(6 * time.Second)
	d.restart()
	waitFile("recovered", 3*time.Minute)

	if err := <-finished; err != nil {
		t.Fatalf("the UI tests failed: %v\n%s", err, tail(xc.String(), 8000))
	}
	_ = contract.Scope("")
}

type reply2 struct {
	stdout string
	exit   int
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
