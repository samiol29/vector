package darwin

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRunner records every call and answers from a function.
type fakeRunner struct {
	mu    sync.Mutex
	calls []Cmd
	fn    func(Cmd) (Result, error)
}

func (f *fakeRunner) Run(_ context.Context, c Cmd) (Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	return f.fn(c)
}

// ---------------------------------------------------------------- runner

func TestValidateExecutable(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "tool")
	if err := os.WriteFile(ok, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	noexec := filepath.Join(dir, "plain")
	_ = os.WriteFile(noexec, nil, 0o644)
	for _, tc := range []struct {
		path string
		ok   bool
	}{
		{ok, true},
		{noexec, false},
		{dir, false},
		{filepath.Join(dir, "missing"), false},
		{"tool", false},
		{"", false},
		{dir + "/../" + filepath.Base(dir) + "/tool", false}, // not clean
		{ok + "\n", false},
		{ok + "\x00x", false},
	} {
		err := ValidateExecutable(tc.path)
		if (err == nil) != tc.ok {
			t.Errorf("ValidateExecutable(%q) = %v, want ok=%v", tc.path, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			t.Errorf("error for %q does not wrap ErrNotFound: %v", tc.path, err)
		}
	}
}

func TestExecRunnerBoundsOutputTimeoutAndEnvironment(t *testing.T) {
	t.Setenv("VECTOR_TEST_SECRET", "hunter2")
	r := ExecRunner{}
	ctx := context.Background()

	// the child gets a minimal environment: no inherited secret
	res, err := r.Run(ctx, Cmd{Path: "/usr/bin/env"})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("env: %v %+v", err, res)
	}
	if strings.Contains(string(res.Stdout), "hunter2") || strings.Contains(string(res.Stdout), "VECTOR_TEST_SECRET") {
		t.Fatalf("the child inherited the environment:\n%s", res.Stdout)
	}

	// output is bounded, not failed
	res, err = r.Run(ctx, Cmd{Path: "/usr/bin/yes", Timeout: 300 * time.Millisecond, MaxOut: 1000})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("yes: err = %v, want ErrTimeout", err)
	}
	if len(res.Stdout) != 1000 || !res.Truncated {
		t.Fatalf("stdout = %d bytes, truncated=%v; want 1000, true", len(res.Stdout), res.Truncated)
	}

	// a slow child is killed
	start := time.Now()
	_, err = r.Run(ctx, Cmd{Path: "/bin/sleep", Args: []string{"30"}, Timeout: 200 * time.Millisecond})
	if !errors.Is(err, ErrTimeout) || time.Since(start) > 5*time.Second {
		t.Fatalf("sleep: err = %v after %s", err, time.Since(start))
	}

	// cancellation is honoured
	cctx, cancel := context.WithCancel(ctx)
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	if _, err = r.Run(cctx, Cmd{Path: "/bin/sleep", Args: []string{"30"}, Timeout: 20 * time.Second}); err == nil {
		t.Fatal("a cancelled context did not stop the child")
	}

	// stdin reaches the child and argv stays free of it
	res, err = r.Run(ctx, Cmd{Path: "/bin/cat", Stdin: []byte("via stdin")})
	if err != nil || string(res.Stdout) != "via stdin" {
		t.Fatalf("cat: %v %q", err, res.Stdout)
	}

	// exit codes are reported, not turned into errors
	res, err = r.Run(ctx, Cmd{Path: "/usr/bin/false"})
	if err != nil || res.ExitCode != 1 {
		t.Fatalf("false: %v %+v", err, res)
	}

	// a NUL in an argument and a bad path are refused before anything runs
	if _, err := r.Run(ctx, Cmd{Path: "/bin/echo", Args: []string{"a\x00b"}}); err == nil {
		t.Fatal("NUL argument accepted")
	}
	if _, err := r.Run(ctx, Cmd{Path: "echo"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("relative path: %v", err)
	}
}

// ---------------------------------------------------------------- launchd

func TestPlistMatchesSpec(t *testing.T) {
	b, err := Plist(PlistParams{Binary: "/usr/local/bin/vector", LogDir: "/Users/a b/Library/Logs/Vector"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"<key>Label</key>\n\t<string>dev.vector.daemon</string>",
		"<array>\n\t\t<string>/usr/local/bin/vector</string>\n\t\t<string>daemon</string>\n\t</array>",
		"<key>RunAtLoad</key>\n\t<true/>", "<key>KeepAlive</key>\n\t<true/>",
		"<key>ThrottleInterval</key>\n\t<integer>5</integer>", "<key>ProcessType</key>\n\t<string>Background</string>",
		"/Users/a b/Library/Logs/Vector/daemon.out.log", "/Users/a b/Library/Logs/Vector/daemon.err.log",
		"<key>PATH</key>\n\t\t<string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("plist lacks %q:\n%s", want, s)
		}
	}
	for _, bad := range []string{"/bin/sh", "/bin/zsh", "-c", "VECTOR_HOME", "VECTOR_CONFIG", "TOKEN", "SECRET", "KEY"} {
		if strings.Contains(s, bad) {
			t.Errorf("plist must not contain %q:\n%s", bad, s)
		}
	}
	// non-default home/config are carried; XML metacharacters are escaped
	b, err = Plist(PlistParams{Binary: "/opt/v&<>/vector", LogDir: "/l", Home: "/h", Config: "/c/config.toml"})
	if err != nil {
		t.Fatal(err)
	}
	s = string(b)
	if !strings.Contains(s, "/opt/v&amp;&lt;&gt;/vector") || !strings.Contains(s, "<key>VECTOR_HOME</key>\n\t\t<string>/h</string>") || !strings.Contains(s, "<key>VECTOR_CONFIG</key>") {
		t.Errorf("escaping or env wrong:\n%s", s)
	}
	for _, p := range []PlistParams{
		{Binary: "vector", LogDir: "/l"}, {Binary: "/b/../vector", LogDir: "/l"}, {Binary: "/b/vector\n", LogDir: "/l"}, {Binary: "", LogDir: "/l"},
		{Binary: "/b/vector", LogDir: "rel"}, {Binary: "/b/vector", LogDir: "/l", Home: "rel"}, {Binary: "/b/vector", LogDir: "/l", Config: "/c/../d"},
	} {
		if _, err := Plist(p); err == nil {
			t.Errorf("Plist(%+v) accepted", p)
		}
	}
}

func launchctl(loaded *bool, log *[]string) *fakeRunner {
	return &fakeRunner{fn: func(c Cmd) (Result, error) {
		*log = append(*log, strings.Join(c.Args, " "))
		if c.Path != LaunchctlPath {
			panic("wrong executable " + c.Path)
		}
		switch c.Args[0] {
		case "print":
			if !*loaded {
				return Result{ExitCode: 113, Stderr: []byte("Could not find service \"dev.vector.daemon\" in domain for user gui: 501\n")}, nil
			}
			return Result{Stdout: []byte("gui/501/dev.vector.daemon = {\n\tactive count = 1\n\tpath = /x/dev.vector.daemon.plist\n\tstate = running\n\n\tprogram = /usr/local/bin/vector\n\tpid = 4242\n\tevent triggers = {\n\t\tstate = other\n\t}\n}\n")}, nil
		case "bootstrap":
			*loaded = true
		case "bootout":
			*loaded = false
		}
		return Result{}, nil
	}}
}

func TestLaunchdLifecycleIsIdempotent(t *testing.T) {
	loaded := false
	var log []string
	l := Launchd{Run: launchctl(&loaded, &log), UID: 501}
	ctx := context.Background()

	st, err := l.Print(ctx)
	if err != nil || st.Loaded {
		t.Fatalf("not loaded: %+v %v", st, err)
	}
	if err := l.Bootout(ctx); err != nil { // not loaded: nothing to do, no launchctl bootout
		t.Fatal(err)
	}
	if err := l.Bootstrap(ctx, "/x/dev.vector.daemon.plist"); err != nil {
		t.Fatal(err)
	}
	if err := l.Bootstrap(ctx, "/x/dev.vector.daemon.plist"); err != nil { // second time: no second bootstrap
		t.Fatal(err)
	}
	st, _ = l.Print(ctx)
	if !st.Loaded || !st.Running || st.PID != 4242 || st.State != "running" || st.Path != "/x/dev.vector.daemon.plist" {
		t.Fatalf("parsed state wrong (the first state/pid/path wins): %+v", st)
	}
	if err := l.Kickstart(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.Bootout(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"print gui/501/dev.vector.daemon", "print gui/501/dev.vector.daemon",
		"print gui/501/dev.vector.daemon", "bootstrap gui/501 /x/dev.vector.daemon.plist",
		"print gui/501/dev.vector.daemon",
		"print gui/501/dev.vector.daemon", "kickstart -k gui/501/dev.vector.daemon",
		"print gui/501/dev.vector.daemon", "bootout gui/501/dev.vector.daemon",
	}
	// the first Print (not loaded) and the Bootout-when-absent check are the two leading prints
	if strings.Join(log, "|") != strings.Join(want, "|") {
		t.Fatalf("launchctl calls:\n got  %q\n want %q", log, want)
	}
}

func TestLaunchdSurfacesRealFailures(t *testing.T) {
	l := Launchd{Run: &fakeRunner{fn: func(c Cmd) (Result, error) {
		return Result{ExitCode: 5, Stderr: []byte("Input/output error\nsecond line")}, nil
	}}, UID: 501}
	if _, err := l.Print(context.Background()); err == nil || !strings.Contains(err.Error(), "Input/output error") || strings.Contains(err.Error(), "second line") {
		t.Fatalf("print error = %v", err)
	}
	if err := l.Kickstart(context.Background()); err == nil {
		t.Fatal("kickstart failure hidden")
	}
}

func TestPlistFilesAreOwnedOrRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "LaunchAgents", "dev.vector.daemon.plist")
	content, _ := Plist(PlistParams{Binary: "/usr/local/bin/vector", LogDir: "/l"})
	changed, err := WritePlist(path, content)
	if err != nil || !changed {
		t.Fatalf("first write: %v %v", changed, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %o", st.Mode().Perm())
	}
	if changed, err := WritePlist(path, content); err != nil || changed {
		t.Fatalf("identical rewrite: %v %v", changed, err)
	}
	other, _ := Plist(PlistParams{Binary: "/opt/vector", LogDir: "/l"})
	if changed, err := WritePlist(path, other); err != nil || !changed {
		t.Fatalf("update: %v %v", changed, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
	// a file that is not Vector's is never overwritten or removed
	foreign := filepath.Join(dir, "foreign.plist")
	_ = os.WriteFile(foreign, []byte("<plist><string>com.example.other</string></plist>"), 0o644)
	if _, err := WritePlist(foreign, content); !errors.Is(err, ErrPlistForeign) {
		t.Fatalf("overwrite foreign: %v", err)
	}
	if _, err := RemovePlist(foreign); !errors.Is(err, ErrPlistForeign) {
		t.Fatalf("remove foreign: %v", err)
	}
	if b, _ := os.ReadFile(foreign); !strings.Contains(string(b), "com.example.other") {
		t.Fatal("foreign file was modified")
	}
	if gone, err := RemovePlist(path); err != nil || !gone {
		t.Fatalf("remove: %v %v", gone, err)
	}
	if gone, err := RemovePlist(path); err != nil || gone {
		t.Fatalf("remove twice: %v %v", gone, err)
	}
}

// ---------------------------------------------------------------- keychain

// fakeSecurity emulates /usr/bin/security for the three operations Vector uses.
type fakeSecurity struct {
	mu    sync.Mutex
	items map[string]string // service/account -> stored password text
	argv  [][]string
	stdin []string
}

func (f *fakeSecurity) Run(_ context.Context, c Cmd) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.items == nil {
		f.items = map[string]string{}
	}
	f.argv = append(f.argv, c.Args)
	f.stdin = append(f.stdin, string(c.Stdin))
	if c.Path != SecurityPath {
		panic("wrong executable")
	}
	flag := func(args []string, name string) string {
		for i, a := range args {
			if a == name && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	switch c.Args[0] {
	case "-i":
		fields := strings.Fields(string(c.Stdin))
		if len(fields) < 1 || fields[0] != "add-generic-password" {
			return Result{Stderr: []byte("unknown command")}, nil
		}
		f.items[flag(fields, "-s")+"/"+flag(fields, "-a")] = flag(fields, "-w")
	case "find-generic-password":
		v, ok := f.items[flag(c.Args, "-s")+"/"+flag(c.Args, "-a")]
		if !ok {
			return Result{ExitCode: 44, Stderr: []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n")}, nil
		}
		return Result{Stdout: []byte(v + "\n")}, nil
	case "delete-generic-password":
		k := flag(c.Args, "-s") + "/" + flag(c.Args, "-a")
		if _, ok := f.items[k]; !ok {
			return Result{ExitCode: 44}, nil
		}
		delete(f.items, k)
	}
	return Result{}, nil
}

func TestKeychainRoundTripKeepsSecretsOutOfArgv(t *testing.T) {
	fs := &fakeSecurity{}
	kc := Keychain{Run: fs, Service: "dev.vector.daemon"}
	secret := []byte("-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49\n-----END PRIVATE KEY-----\n")
	if err := kc.Put("apns/production/ABCDE12345", secret); err != nil {
		t.Fatal(err)
	}
	got, err := kc.Get("apns/production/ABCDE12345")
	if err != nil || string(got) != string(secret) {
		t.Fatalf("round trip: %q %v", got, err)
	}
	if err := kc.Put("apns/production/ABCDE12345", []byte("replaced")); err != nil {
		t.Fatal(err)
	}
	if got, _ := kc.Get("apns/production/ABCDE12345"); string(got) != "replaced" {
		t.Fatalf("replace: %q", got)
	}
	if _, err := kc.Get("nope"); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("missing: %v", err)
	}
	if err := kc.Delete("apns/production/ABCDE12345"); err != nil {
		t.Fatal(err)
	}
	if err := kc.Delete("apns/production/ABCDE12345"); err != nil { // already gone
		t.Fatal(err)
	}
	// nothing secret ever appears in an argument vector, and the stored text is hex, not the secret
	for _, argv := range fs.argv {
		for _, a := range argv {
			if strings.Contains(a, "PRIVATE") || strings.Contains(a, hex.EncodeToString(secret)) || strings.Contains(a, "replaced") {
				t.Fatalf("a secret reached argv: %q", argv)
			}
		}
	}
	if !strings.Contains(fs.stdin[0], hex.EncodeToString(secret)) {
		t.Fatalf("the secret did not travel on stdin: %q", fs.stdin[0])
	}
}

func TestKeychainRejectsAnythingThatCouldInjectCommands(t *testing.T) {
	fs := &fakeSecurity{}
	kc := Keychain{Run: fs, Service: "dev.vector.daemon"}
	for _, ref := range []string{"", "a b", "a\nb", "a;b", "a\"b", "$(x)", "a'b", strings.Repeat("a", 257), "a\x00b"} {
		if err := kc.Put(ref, []byte("x")); err == nil {
			t.Errorf("Put(%q) accepted", ref)
		}
		if _, err := kc.Get(ref); err == nil {
			t.Errorf("Get(%q) accepted", ref)
		}
		if err := kc.Delete(ref); err == nil {
			t.Errorf("Delete(%q) accepted", ref)
		}
	}
	if err := (Keychain{Run: fs, Service: "bad service\n"}).Put("ok", []byte("x")); err == nil {
		t.Error("bad service accepted")
	}
	if err := kc.Put("ok", nil); err == nil {
		t.Error("empty secret accepted")
	}
	if err := kc.Put("ok", make([]byte, maxSecret+1)); err == nil {
		t.Error("oversized secret accepted")
	}
	if len(fs.argv) != 0 {
		t.Errorf("security was run for invalid input: %v", fs.argv)
	}
}

func TestKeychainReportsFailureWithoutLeaking(t *testing.T) {
	secretHex := hex.EncodeToString([]byte("super secret key material"))
	kc := Keychain{Run: &fakeRunner{fn: func(c Cmd) (Result, error) {
		return Result{ExitCode: 0, Stderr: []byte("security: failure while processing " + secretHex + "\nmore")}, nil
	}}, Service: "dev.vector.daemon"}
	err := kc.Put("ref", []byte("x"))
	if err == nil || strings.Contains(err.Error(), secretHex) || strings.Contains(err.Error(), "more") {
		t.Fatalf("error = %v", err)
	}
	// a non-Vector item (not hex) is not returned as a secret
	kc = Keychain{Run: &fakeRunner{fn: func(c Cmd) (Result, error) { return Result{Stdout: []byte("not hex!\n")}, nil }}, Service: "s"}
	if _, err := kc.Get("ref"); err == nil {
		t.Fatal("non-hex item accepted")
	}
}

func TestKeychainServiceIsScopedToTheDataDirectory(t *testing.T) {
	def := "/Users/a/Library/Application Support/Vector"
	if got := KeychainService(def, def); got != "dev.vector.daemon" {
		t.Fatal(got)
	}
	if got := KeychainService("", def); got != "dev.vector.daemon" {
		t.Fatal(got)
	}
	a, b := KeychainService("/tmp/one", def), KeychainService("/tmp/two", def)
	if a == b || a == "dev.vector.daemon" || !svcRE.MatchString(a) {
		t.Fatalf("services: %q %q", a, b)
	}
}

func TestCachedKeychain(t *testing.T) {
	fs := &fakeSecurity{}
	now := time.Unix(0, 0)
	c := &CachedKeychain{KC: Keychain{Run: fs, Service: "s"}, TTL: time.Minute, Now: func() time.Time { return now }}
	if err := c.Put("k", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	reads := func() int {
		n := 0
		for _, a := range fs.argv {
			if a[0] == "find-generic-password" {
				n++
			}
		}
		return n
	}
	for i := 0; i < 3; i++ {
		if v, err := c.Get("k"); err != nil || string(v) != "v1" {
			t.Fatalf("%q %v", v, err)
		}
	}
	if reads() != 0 {
		t.Fatalf("a freshly written secret was read back from the Keychain %d times", reads())
	}
	now = now.Add(2 * time.Minute)
	_, _ = c.Get("k")
	_, _ = c.Get("k")
	if reads() != 1 {
		t.Fatalf("expired entry: %d reads, want 1", reads())
	}
	// delete writes through at once
	if err := c.Delete("k"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("k"); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("after delete: %v", err)
	}
	// callers cannot corrupt the cache
	_ = c.Put("k2", []byte("abc"))
	v, _ := c.Get("k2")
	v[0] = 'X'
	if v2, _ := c.Get("k2"); string(v2) != "abc" {
		t.Fatalf("cache aliased: %q", v2)
	}
}

type memStore map[string][]byte

func (m memStore) Get(r string) ([]byte, error) {
	if v, ok := m[r]; ok {
		return v, nil
	}
	return nil, ErrNoSecret
}
func (m memStore) Put(r string, v []byte) error { m[r] = v; return nil }
func (m memStore) Delete(r string) error        { delete(m, r); return nil }

func TestMigrationMovesVerifiesThenDeletes(t *testing.T) {
	from := memStore{"kc:a": []byte("A"), "kc:b": []byte("B"), "stranger": []byte("S")}
	to := memStore{"kc:c": []byte("C")}
	res := FileSecretMigration{Refs: []string{"kc:a", "kc:b", "kc:c", "kc:gone"}, From: from, Del: from, To: to}.Migrate()
	if res.Moved != 2 || res.AlreadyThere != 1 || res.Missing != 1 || len(res.Failed) != 0 {
		t.Fatalf("%+v", res)
	}
	if string(to["kc:a"]) != "A" || string(to["kc:b"]) != "B" {
		t.Fatalf("destination: %v", to)
	}
	if _, ok := from["kc:a"]; ok {
		t.Fatal("moved secret still in the old store")
	}
	if _, ok := from["stranger"]; !ok {
		t.Fatal("a secret nobody asked about was touched")
	}
	// a destination that cannot be written leaves the source alone
	bad := failingPut{}
	src := memStore{"kc:a": []byte("A")}
	res = FileSecretMigration{Refs: []string{"kc:a"}, From: src, Del: src, To: bad}.Migrate()
	if res.Moved != 0 || len(res.Failed) != 1 || string(src["kc:a"]) != "A" {
		t.Fatalf("failed move must keep the file: %+v %v", res, src)
	}
}

type failingPut struct{}

func (failingPut) Put(string, []byte) error   { return errors.New("locked") }
func (failingPut) Get(string) ([]byte, error) { return nil, ErrNoSecret }
