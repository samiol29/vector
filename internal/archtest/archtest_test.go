// Package archtest enforces the module-boundary rules from spec §17 and a few security invariants as
// ordinary tests, so a violation fails CI instead of surviving review. Rules for packages that do not
// exist yet are skipped; they start applying the moment the package is created.
package archtest

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const modulePath = "github.com/samiol29/vector/"

// repoRoot returns the repository root (two levels above this package).
func repoRoot(t testing.TB) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// importsOf returns the set of imports (non-test files only) of the package in dir.
func importsOf(t testing.TB, dir string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, im := range af.Imports {
			out[strings.Trim(im.Path.Value, `"`)] = true
		}
	}
	return out
}

func isStdlib(p string) bool { return !strings.Contains(strings.Split(p, "/")[0], ".") }

func exists(dir string) bool { st, err := os.Stat(dir); return err == nil && st.IsDir() }

type rule struct {
	pkg          string   // directory relative to internal/
	allowOnly    []string // if non-nil: imports must be stdlib or in this list (relative to internal/)
	forbid       []string // imports (relative to internal/ or full path) that must not appear
	noThirdParty bool     // stdlib (plus allowOnly and thirdPartyOK) only
	thirdPartyOK []string
	why          string
}

var rules = []rule{
	{pkg: "contract", noThirdParty: true, allowOnly: []string{}, why: "generated wire types depend on nothing internal"},
	{pkg: "events", allowOnly: []string{"contract"}, why: "events know only the wire types"},
	{pkg: "ipc", noThirdParty: true, thirdPartyOK: []string{"golang.org/x/sys/unix"}, allowOnly: []string{"contract"}, why: "frame codec is shared by the shim and the daemon; x/sys is already a dependency of the SQLite driver and supplies flock, kinfo_proc and LOCAL_PEERCRED"},
	{pkg: "hookshim", noThirdParty: true, thirdPartyOK: []string{}, allowOnly: []string{"ipc"}, why: "§17: hookshim imports only ipc frame types + stdlib (it runs on every hook event and must start fast)"},
	{pkg: "apns", forbid: []string{"events", "sessions", "store", "notify", "liveactivity", "arbiter", "api"}, why: "§17: apns knows nothing about events; notify and liveactivity hand it fully formed requests"},
	{pkg: "presence", noThirdParty: true, allowOnly: []string{}, why: "presence is a platform boundary (ioreg + marker file); the arbiter consumes it through an interface and it knows nothing about events, sessions or the API"},
	{pkg: "gitc", noThirdParty: true, thirdPartyOK: []string{"golang.org/x/sys/unix"}, forbid: []string{"api", "arbiter", "auth", "notify", "apns", "liveactivity", "ingest", "ipc"}, why: "the git collector is a read-only collector: it is called by the daemon and never by the API, auth or arbiter, and nothing a device sends reaches it"},
	{pkg: "checks", noThirdParty: true, forbid: []string{"api", "arbiter", "auth", "notify", "apns", "liveactivity", "ingest", "ipc", "sessions", "gitc"}, why: "the check runner is called with a check id only; it reads git state through the store and reports through its own Notifier interface, never through the API, auth or collectors"},
	{pkg: "notify", noThirdParty: true, forbid: []string{"api", "auth", "ipc", "ingest", "sessions", "gitc", "liveactivity"}, why: "notify is called through the arbiter and checks notifier seams and observes published events; it never reaches into the API, auth or collectors"},
	{pkg: "liveactivity", noThirdParty: true, forbid: []string{"api", "auth", "arbiter", "checks", "ipc", "ingest", "sessions", "gitc", "notify"}, why: "the Live Activity service reads the store and talks to apns only"},
	{pkg: "config", noThirdParty: true, thirdPartyOK: []string{"github.com/BurntSushi/toml"}, allowOnly: []string{"checks", "contract", "ipc"}, why: "configuration is decoded and validated here; subsystems adopt it through the Applier interface, never by being imported"},
	{pkg: "audit", noThirdParty: true, forbid: []string{"api", "arbiter", "notify", "apns", "liveactivity", "ingest", "sessions", "daemon"}, why: "the audit trail is written by everyone and depends on nobody above the store, auth keys and redaction"},
	{pkg: "health", noThirdParty: true, forbid: []string{"api", "arbiter", "auth", "notify", "apns", "liveactivity", "ingest", "sessions", "daemon"}, why: "health reads state and probes through injected functions; it does not reach into subsystems"},
	{pkg: "api", forbid: []string{"store/writer"}, why: "§17: api never imports store write methods; it calls arbiter, checks, auth and notify services"},
	{pkg: "auth/devicekey", forbid: []string{"store", "api", "arbiter"}, why: "signature verification is pure and testable without storage"},
	{pkg: "auth", noThirdParty: true, forbid: []string{"api", "arbiter", "notify", "apns", "liveactivity", "sessions", "ingest", "presence"}, why: "auth verifies and records; the API and arbiter call it, never the reverse"},
	{pkg: "auth/challenge", noThirdParty: true, allowOnly: []string{"contract", "events", "store"}, why: "challenges depend only on the store and wire types"},
	{pkg: "auth/tokens", noThirdParty: true, allowOnly: []string{"contract", "events", "store"}, why: "tokens depend only on the store and wire types"},
	{pkg: "auth/ratelimit", noThirdParty: true, allowOnly: []string{}, why: "rate limiting is a leaf"},
	{pkg: "sessions", noThirdParty: true, thirdPartyOK: []string{"golang.org/x/sys/unix"}, forbid: []string{"api", "arbiter", "notify", "apns", "liveactivity", "ingest"}, why: "sessions derive state from events; they know nothing about delivery, the API or the arbiter"},
	{pkg: "ingest", noThirdParty: true, forbid: []string{"api", "arbiter", "notify", "apns", "liveactivity"}, why: "ingest turns frames into stored events; alerts and the API react to its output through interfaces"},
	{pkg: "redact", noThirdParty: true, allowOnly: []string{}, why: "redaction is a leaf package applied everywhere"},
	{pkg: "canonjson", noThirdParty: true, allowOnly: []string{}, why: "canonical JSON is shared with the Swift client and must stay dependency-free"},
	{pkg: "claude/minimize", noThirdParty: true, allowOnly: []string{"canonjson", "redact"}, why: "minimisation is a pure function of the tool input"},
	{pkg: "platform/darwin", noThirdParty: true, allowOnly: []string{}, why: "the macOS boundary (launchd, Keychain, Tailscale CLI) is stdlib-only and knows nothing of events, sessions, the store or the API; the daemon and CLI inject it"},
	{pkg: "qr", noThirdParty: true, allowOnly: []string{}, why: "the QR encoder is a stdlib-only leaf used by the pairing command"},
	{pkg: "runlock", noThirdParty: true, thirdPartyOK: []string{"golang.org/x/sys/unix"}, allowOnly: []string{}, why: "the single-instance lock is a leaf shared by the daemon and the CLI"},
	{pkg: "claude/settings", noThirdParty: true, allowOnly: []string{}, why: "the settings merge edits one JSON file and depends on nothing else"},
	{pkg: "claude/adapter", noThirdParty: true, allowOnly: []string{"claude/minimize", "events", "ipc"}, why: "the adapter interface sees only events, minimised input and shim metadata"},
	{pkg: "claude/adapter/claudehooks202610", noThirdParty: true, allowOnly: []string{"claude/adapter", "claude/minimize", "contract", "events", "ipc", "redact"}, why: "an adapter is a pure function of the payload; it never touches storage, the network or the daemon"},
}

func TestModuleBoundaries(t *testing.T) {
	root := repoRoot(t)
	for _, r := range rules {
		dir := filepath.Join(root, "internal", filepath.FromSlash(r.pkg))
		if !exists(dir) {
			continue
		}
		imps := importsOf(t, dir)
		var bad []string
		for imp := range imps {
			if isStdlib(imp) {
				continue
			}
			if !strings.HasPrefix(imp, modulePath) {
				if r.noThirdParty {
					ok := false
					for _, a := range r.thirdPartyOK {
						ok = ok || imp == a
					}
					if !ok {
						bad = append(bad, imp)
					}
				}
				continue
			}
			rel := strings.TrimPrefix(strings.TrimPrefix(imp, modulePath), "internal/")
			if r.allowOnly != nil {
				allowed := false
				for _, a := range r.allowOnly {
					if rel == a {
						allowed = true
					}
				}
				if !allowed {
					bad = append(bad, imp)
				}
			}
			for _, f := range r.forbid {
				if rel == f || strings.HasPrefix(rel, f+"/") {
					bad = append(bad, imp)
				}
			}
		}
		if len(bad) > 0 {
			sort.Strings(bad)
			t.Errorf("internal/%s must not import %v\n  rule: %s", r.pkg, bad, r.why)
		}
	}
}

// §17: "Only store/writer opens a write connection." A package may call sql.Open only if it is
// internal/store/writer, or the file demonstrably opens read-only connections (mode=ro).
func TestOnlyStoreWriterOpensWriteConnections(t *testing.T) {
	root := repoRoot(t)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() && (strings.HasPrefix(rel, "spike") || strings.HasPrefix(rel, "ios") || rel == ".git" || strings.HasPrefix(rel, "test/fixtures")) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, _ := os.ReadFile(p)
		s := string(b)
		if !strings.Contains(s, "sql.Open(") || strings.HasPrefix(rel, "internal/store/writer/") {
			return nil
		}
		if !strings.Contains(s, "mode=ro") {
			t.Errorf("%s opens a database outside internal/store/writer without mode=ro", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// §11.2 / §7.1: nothing may spawn a shell, send keystrokes, or capture the screen.
func TestNoShellOrControlSurfaces(t *testing.T) {
	root := repoRoot(t)
	forbidden := []string{`"os/exec"`}
	allowExec := []string{"internal/gitc/", "internal/checks/", "internal/presence/", "internal/platform/", "internal/sessions/", "internal/health/", "internal/claude/settings/", "cmd/", "tools/", "internal/archtest/"}
	banned := []string{"osascript", "CGEventPost", "screencapture", "/usr/bin/script", "TIOCSTI", "forkpty", "openpty"}
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		b, _ := os.ReadFile(p)
		s := string(b)
		for _, bn := range banned {
			if strings.Contains(s, bn) && !strings.HasPrefix(rel, "internal/archtest/") {
				t.Errorf("%s references %q, which the spec forbids", rel, bn)
			}
		}
		for _, f := range forbidden {
			if strings.Contains(s, f) {
				ok := false
				for _, a := range allowExec {
					if strings.HasPrefix(rel, a) {
						ok = true
					}
				}
				if !ok {
					t.Errorf("%s imports %s outside the packages allowed to run fixed commands", rel, f)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestGeneratedContractsAreUpToDate(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	cmd := exec.Command("go", "run", "./tools/contractgen", "-check")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated contracts are stale (run `make contracts`):\n%s", out)
	}
}

// The daemon package composes everything; nothing below it may import it (no global wiring, no cycles).
func TestNothingImportsTheDaemonPackage(t *testing.T) {
	root := repoRoot(t)
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() || strings.HasSuffix(p, "internal/daemon") {
			return err
		}
		for imp := range importsOf(t, p) {
			if imp == modulePath+"internal/daemon" || imp == modulePath+"/internal/daemon" {
				t.Errorf("%s imports the daemon package", p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Phase 14: no shell is ever spawned by Vector's own code (hooks run as direct exec, launchd runs a direct exec).
func TestNoShellInvocation(t *testing.T) {
	root := repoRoot(t)
	bad := []string{`"/bin/sh"`, `"/bin/bash"`, `"/bin/zsh", "-c"`, `"sh", "-c"`, `"bash", "-c"`}
	_ = filepath.WalkDir(filepath.Join(root, "internal", "platform"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, x := range bad {
			if strings.Contains(string(b), x) {
				t.Errorf("%s references %s", p, x)
			}
		}
		return nil
	})
}

// §11.3: no code path writes a permission `destination` other than "session" and none emits `setMode` other than acceptEdits. The only
// producers are the arbiter's decision mapper and the shim-side output validator; any other mention in non-test code fails here.
func TestPermissionUpdatesAreSessionScopedAndAcceptEditsOnly(t *testing.T) {
	root := repoRoot(t)
	producers := map[string]bool{"internal/arbiter/decision.go": true, "internal/ipc/output.go": true}
	_ = filepath.WalkDir(filepath.Join(root, "internal"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, "_gen.go") {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		b, _ := os.ReadFile(p)
		src := string(b)
		for _, lit := range []string{`"destination"`, `"setMode"`, `"updatedPermissions"`} {
			if strings.Contains(src, lit) && !producers[rel] && !strings.HasPrefix(rel, "internal/claude/") && !strings.HasPrefix(rel, "internal/archtest/") {
				t.Errorf("%s mentions %s outside the arbiter and the output validator", rel, lit)
			}
		}
		if producers[rel] {
			for _, bad := range []string{`"destination": "userSettings"`, `"destination": "localSettings"`, `"destination": "projectSettings"`, `"mode": "bypassPermissions"`, `"mode": "dontAsk"`, `"mode": "plan"`} {
				if strings.Contains(src, bad) {
					t.Errorf("%s contains %s", rel, bad)
				}
			}
		}
		return nil
	})
}
