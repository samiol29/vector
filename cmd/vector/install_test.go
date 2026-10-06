package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/claude/settings"
	"github.com/samiol29/vector/internal/platform/darwin"
	"github.com/samiol29/vector/internal/runlock"
)

func TestInstallEndToEndAndIdempotent(t *testing.T) {
	r := newRig(t)
	r.writeConfig("") // an existing config is the authority and is never rewritten
	cfgBefore, _ := os.ReadFile(filepath.Join(r.data, "config.toml"))
	_ = os.MkdirAll(filepath.Dir(r.settingsPath()), 0o755)
	_ = os.WriteFile(r.settingsPath(), []byte(`{"theme":"dark","hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/bin/say"}]}]}}`), 0o600)

	code, out, errs := r.install()
	if code != 0 {
		t.Fatalf("install = %d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "install output", out, "kept existing", "hooks merged", "LaunchAgent installed and started", "Tailscale Serve: https://"+tsDNS, "daemon running")
	mustNotContain(t, "install output", out, "PRIVATE", "token")

	if !runlock.Read(r.data).Running {
		t.Fatal("the daemon is not running after install")
	}
	if cfgAfter, _ := os.ReadFile(filepath.Join(r.data, "config.toml")); string(cfgAfter) != string(cfgBefore) {
		t.Fatal("install rewrote an existing config.toml")
	}
	// data directory is private
	if st, _ := os.Stat(r.data); st.Mode().Perm() != 0o700 {
		t.Fatalf("data dir mode %o", st.Mode().Perm())
	}
	// the LaunchAgent: spec shape, direct exec, no secrets, VECTOR_HOME carried (non-default home)
	plist, err := os.ReadFile(r.app.plistPath())
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, "plist", string(plist), "<string>"+r.bin+"</string>", "<string>daemon</string>", "<key>KeepAlive</key>", "<key>VECTOR_HOME</key>", "<string>"+r.data+"</string>")
	mustNotContain(t, "plist", string(plist), "/bin/sh", "-c<", "secret", "token", "password")
	if st, _ := os.Stat(r.app.plistPath()); st.Mode().Perm() != 0o644 {
		t.Fatalf("plist mode %o", st.Mode().Perm())
	}
	// hooks: ours merged, the user's own kept
	have, _ := settings.Present(r.settingsPath(), r.bin)
	if len(have) != len(settings.Events) {
		t.Fatalf("hooks: %d of %d", len(have), len(settings.Events))
	}
	if b, _ := os.ReadFile(r.settingsPath()); !strings.Contains(string(b), "/usr/bin/say") || !strings.Contains(string(b), `"theme": "dark"`) {
		t.Fatalf("the user's settings were damaged:\n%s", b)
	}
	// Tailscale Serve points at the loopback listener only
	if !strings.Contains(r.sys.tsServe, `"Proxy":"`+r.target()+`"`) {
		t.Fatalf("serve: %s", r.sys.tsServe)
	}
	for _, c := range r.sys.calls {
		if strings.Contains(c, "funnel") {
			t.Fatalf("Funnel was touched: %s", c)
		}
	}
	if r.sys.count("launchctl bootstrap") != 1 {
		t.Fatalf("bootstrap calls: %d", r.sys.count("launchctl bootstrap"))
	}

	// again: nothing duplicated, the job is restarted rather than loaded twice
	code, out, errs = r.install()
	if code != 0 {
		t.Fatalf("reinstall = %d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "reinstall output", out, "hooks already installed", "LaunchAgent unchanged; daemon restarted", "Tailscale Serve already points")
	if r.sys.count("launchctl bootstrap") != 1 || r.sys.count("launchctl kickstart -k") != 1 {
		t.Fatalf("calls: %v", r.sys.calls)
	}
	if n := r.sys.count("tailscale serve --bg"); n != 1 {
		t.Fatalf("serve configured %d times", n)
	}
	if !runlock.Read(r.data).Running {
		t.Fatal("daemon not running after reinstall")
	}
	if matches, _ := filepath.Glob(r.settingsPath() + ".vector-backup-*"); len(matches) != 1 {
		t.Fatalf("backups: %v", matches)
	}
}

func TestInstallCreatesConfigFromTailscaleIdentity(t *testing.T) {
	r := newRig(t)
	// the generated config uses the default port, which may be taken here: only the file is checked, so do not wait for the daemon
	r.app.settle = 200 * time.Millisecond
	_, out, errs := r.install()
	b, err := os.ReadFile(filepath.Join(r.data, "config.toml"))
	if err != nil {
		t.Fatalf("no config written: %v\n%s\n%s", err, out, errs)
	}
	mustContain(t, "config.toml", string(b), `owner_login = "`+tsLogin+`"`, `listen = "127.0.0.1:7317"`, `public_host = "`+tsDNS+`"`)
	if st, _ := os.Stat(filepath.Join(r.data, "config.toml")); st.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %o", st.Mode().Perm())
	}
}

func TestInstallWithoutAnIdentityAsksForOne(t *testing.T) {
	r := newRig(t)
	r.app.settle = 200 * time.Millisecond
	r.sys.tsDown = true
	code, _, errs := r.install()
	if code != exitUsage || !strings.Contains(errs, "--owner") {
		t.Fatalf("%d %s", code, errs)
	}
	if r.sys.count("launchctl bootstrap") != 0 {
		t.Fatal("launchd was touched with no configuration")
	}
	if _, err := os.Stat(filepath.Join(r.data, "config.toml")); err == nil {
		t.Fatal("a config was written without an owner")
	}
	if code, _, errs := r.install("--owner", "someone@example.com"); code == exitUsage || strings.Contains(errs, "--owner") {
		t.Fatalf("--owner not honoured: %d %s", code, errs)
	}
	b, _ := os.ReadFile(filepath.Join(r.data, "config.toml"))
	mustContain(t, "config.toml", string(b), `owner_login = "someone@example.com"`)
	mustNotContain(t, "config.toml", string(b), "public_host")
}

func TestInstallRefusals(t *testing.T) {
	// an invalid existing config stops everything before launchd is involved
	r := newRig(t)
	_ = os.MkdirAll(r.data, 0o700)
	_ = os.WriteFile(filepath.Join(r.data, "config.toml"), []byte("owner_login = \nlisten = \"0.0.0.0:7317\"\n"), 0o600)
	if code, _, errs := r.install(); code != exitUsage || !strings.Contains(errs, "config") {
		t.Fatalf("%d %s", code, errs)
	}
	if r.sys.count("launchctl") != 0 {
		t.Fatalf("launchd touched: %v", r.sys.calls)
	}
	if _, err := os.Stat(r.settingsPath()); err == nil {
		t.Fatal("hooks were merged despite an invalid config")
	}

	// disableAllHooks: refuse, leave the file and launchd alone
	r = newRig(t)
	r.writeConfig("")
	_ = os.MkdirAll(filepath.Dir(r.settingsPath()), 0o755)
	_ = os.WriteFile(r.settingsPath(), []byte(`{"disableAllHooks": true}`), 0o600)
	code, _, errs := r.install()
	if code != exitFail || !strings.Contains(errs, "disableAllHooks") {
		t.Fatalf("%d %s", code, errs)
	}
	if b, _ := os.ReadFile(r.settingsPath()); string(b) != `{"disableAllHooks": true}` {
		t.Fatal("settings changed")
	}
	if r.sys.count("launchctl bootstrap") != 0 || runlock.Read(r.data).Running {
		t.Fatal("a daemon was started although hooks are disabled")
	}

	// bad --binary values
	r = newRig(t)
	r.writeConfig("")
	for _, bad := range []string{"vector", "/nonexistent/vector", filepath.Dir(r.bin) + "/../bin/vector", r.bin + "x", filepath.Dir(r.bin)} {
		if code, _, _ := r.do((*app).cmdInstall, "--binary", bad); code != exitUsage {
			t.Errorf("--binary %q accepted (%d)", bad, code)
		}
	}
	if r.sys.count("launchctl") != 0 {
		t.Fatal("launchd touched for a bad binary")
	}
	// the plain command with no flag refuses a temporary executable
	r.app.exe = func() (string, error) {
		return filepath.Join(os.TempDir(), "go-build123", "b001", "exe", "vector"), nil
	}
	if code, _, errs := r.do((*app).cmdInstall); code != exitUsage || !strings.Contains(errs, "temporary") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, _ := r.do((*app).cmdInstall, "stray"); code != exitUsage {
		t.Fatal("stray argument accepted")
	}
}

func TestInstallSurvivesTailscaleTrouble(t *testing.T) {
	for name, mod := range map[string]func(*sys){
		"service down": func(s *sys) { s.tsDown = true },
		"disconnected": func(s *sys) { s.tsBackend = "NeedsLogin" },
		"foreign route": func(s *sys) {
			s.tsServe = `{"TCP":{"443":{"HTTPS":true}},"Web":{"` + tsDNS + `:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3000"}}}}}`
		},
		"funnel on": func(s *sys) {
			s.tsServe = `{"TCP":{"443":{"HTTPS":true}},"Web":{"` + tsDNS + `:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3000"}}}}}`
			s.tsFunnel = true
		},
		"foreign control plane": func(s *sys) { s.tsControl = "https://headscale.example.com" },
	} {
		r := newRig(t)
		r.writeConfig("")
		mod(r.sys)
		before := r.sys.tsServe
		code, out, errs := r.install()
		if code != 0 {
			t.Errorf("%s: install = %d\n%s\n%s", name, code, out, errs)
			continue
		}
		mustContain(t, name, out, "Tailscale Serve not configured", "daemon works locally", "daemon running")
		if !runlock.Read(r.data).Running {
			t.Errorf("%s: the local daemon is not running", name)
		}
		if r.sys.tsServe != before {
			t.Errorf("%s: Serve configuration changed: %s", name, r.sys.tsServe)
		}
		if r.sys.count("tailscale serve --bg") != 0 {
			t.Errorf("%s: serve was written", name)
		}
	}
}

func TestInstallMigratesPlaintextSecretsIntoTheKeychain(t *testing.T) {
	r := newRig(t)
	r.writeConfig("")
	// a database with a device whose push key sits in the old plaintext directory
	st, _, _ := openAdmin(t, r)
	insertDevice(t, st, "dev1", "kc:dev1")
	insertDevice(t, st, "dev2", "kc:dev2")
	_ = st.Close()
	files := authFileSecrets(filepath.Join(r.data, "secrets"))
	_ = files.Put("kc:dev1", []byte("0123456789abcdef0123456789abcdef"))
	_ = files.Put("kc:dev2", []byte("fedcba9876543210fedcba9876543210"))
	stray := filepath.Join(r.data, "secrets", "stray.txt")
	_ = os.WriteFile(stray, []byte("not ours"), 0o600)

	code, out, errs := r.install()
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "install output", out, "moved 2 push key(s) into the Keychain", "does not recognise")
	for ref, want := range map[string]string{"kc:dev1": "0123456789abcdef0123456789abcdef", "kc:dev2": "fedcba9876543210fedcba9876543210"} {
		if got, err := r.sys.mem.Get(ref); err != nil || string(got) != want {
			t.Errorf("%s: %q %v", ref, got, err)
		}
		if _, err := files.Get(ref); err == nil {
			t.Errorf("%s: the plaintext file is still there", ref)
		}
	}
	if _, err := os.Stat(stray); err != nil {
		t.Fatal("a file Vector does not own was deleted")
	}
	mustNotContain(t, "output", out+errs, "0123456789abcdef", "fedcba98")

	// with nothing foreign left the old directory disappears
	_ = os.Remove(stray)
	code, _, _ = r.install()
	if code != 0 {
		t.Fatal(code)
	}
	if _, err := os.Stat(filepath.Join(r.data, "secrets")); err == nil {
		t.Fatal("the empty plaintext directory was kept")
	}
}

func TestPlistBinaryRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.plist")
	b, _ := darwin.Plist(darwin.PlistParams{Binary: "/opt/a&b/vector", LogDir: "/l"})
	_ = os.WriteFile(p, b, 0o644)
	if got := plistBinary(p); got != "/opt/a&b/vector" {
		t.Fatalf("%q", got)
	}
	_ = os.WriteFile(p, []byte("<plist><key>ProgramArguments</key><array><string>/evil</string></array></plist>"), 0o644)
	if got := plistBinary(p); got != "" {
		t.Fatalf("a plist that is not Vector's gave %q", got)
	}
	if plistBinary(filepath.Join(dir, "none")) != "" {
		t.Fatal("missing file")
	}
}

// ---------------------------------------------------------------- uninstall

func TestUninstallReversesInstallAndKeepsData(t *testing.T) {
	r := newRig(t)
	r.writeConfig("")
	_ = os.MkdirAll(filepath.Dir(r.settingsPath()), 0o755)
	foreign := `{"theme":"dark","hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/bin/say"}]}],"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/opt/audit.sh"}]}]}}`
	_ = os.WriteFile(r.settingsPath(), []byte(foreign), 0o600)
	if code, out, errs := r.install(); code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	_ = r.sys.mem.Put("kc:keep", []byte("secret"))

	code, out, errs := r.do((*app).cmdUninstall, "--binary", r.bin)
	if code != 0 {
		t.Fatalf("uninstall = %d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "uninstall output", out, "LaunchAgent unloaded", "removed 15 Vector hook entries", "removed "+r.app.plistPath(), "Tailscale Serve route", "Kept "+r.data)
	if runlock.Read(r.data).Running {
		t.Fatal("daemon still running")
	}
	if _, err := os.Stat(r.app.plistPath()); err == nil {
		t.Fatal("plist remains")
	}
	if r.sys.tsServe != "" {
		t.Fatalf("serve route remains: %s", r.sys.tsServe)
	}
	have, _ := settings.Present(r.settingsPath(), r.bin)
	if len(have) != 0 {
		t.Fatalf("hooks remain: %v", have)
	}
	b, _ := os.ReadFile(r.settingsPath())
	var got, want map[string]any
	_ = json.Unmarshal(b, &got)
	_ = json.Unmarshal([]byte(foreign), &want)
	gb, _ := json.Marshal(got)
	wb, _ := json.Marshal(want)
	if string(gb) != string(wb) {
		t.Fatalf("settings.json is not what the user had:\n got  %s\n want %s", gb, wb)
	}
	if _, err := os.Stat(filepath.Join(r.data, "config.toml")); err != nil {
		t.Fatal("data was deleted without --purge")
	}
	if _, err := os.Stat(filepath.Join(r.data, "vector.db")); err != nil {
		t.Fatal("database was deleted without --purge")
	}
	if v, err := r.sys.mem.Get("kc:keep"); err != nil || string(v) != "secret" {
		t.Fatal("a Keychain item was deleted without --purge")
	}

	// uninstall again: safe, nothing to do
	if code, out, errs := r.do((*app).cmdUninstall, "--binary", r.bin); code != 0 {
		t.Fatalf("second uninstall = %d\n%s\n%s", code, out, errs)
	}
	// and a reinstall works cleanly afterwards
	if code, out, errs := r.install(); code != 0 {
		t.Fatalf("reinstall = %d\n%s\n%s", code, out, errs)
	}
	if !runlock.Read(r.data).Running {
		t.Fatal("not running after reinstall")
	}
}

func TestUninstallWhenNeverInstalled(t *testing.T) {
	r := newRig(t)
	code, out, errs := r.do((*app).cmdUninstall)
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "output", out, "no Vector hook entries to remove")
	for _, p := range []string{r.settingsPath(), r.data, r.app.plistPath()} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("uninstall created %s", p)
		}
	}
	if r.sys.count("launchctl bootout") != 0 {
		t.Fatal("bootout for a job that is not loaded")
	}
}

func TestUninstallDoesNotRemoveAForeignPlistOrForeignServeRoute(t *testing.T) {
	r := newRig(t)
	r.writeConfig("")
	_ = os.MkdirAll(filepath.Dir(r.app.plistPath()), 0o755)
	_ = os.WriteFile(r.app.plistPath(), []byte("<plist><string>com.example.other</string></plist>"), 0o644)
	r.sys.tsServe = `{"TCP":{"443":{"HTTPS":true}},"Web":{"` + tsDNS + `:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3000"}}}}}`
	before := r.sys.tsServe
	code, _, errs := r.do((*app).cmdUninstall)
	if code != exitFail || !strings.Contains(errs+"", "") {
		t.Fatalf("%d", code)
	}
	if _, err := os.Stat(r.app.plistPath()); err != nil {
		t.Fatal("a plist that is not Vector's was removed")
	}
	if r.sys.tsServe != before {
		t.Fatal("a foreign Serve route was removed")
	}
}

func TestPurgeRemovesVectorsFilesAndKeychainItemsOnly(t *testing.T) {
	r := newRig(t)
	r.writeConfig("[apns]\nteam_id = \"ABCDE12345\"\nbundle_id = \"dev.example.vector\"\nsandbox_key_id = \"KEY7654321\"\n")
	if code, out, errs := r.install(); code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	st, _, _ := openAdmin(t, r)
	insertDevice(t, st, "devX", "kc:devX")
	_ = st.Close()
	_ = r.sys.mem.Put("kc:devX", []byte("pushkey"))
	_ = r.sys.mem.Put("apns/sandbox/KEY7654321", []byte("pem"))
	_ = r.sys.mem.Put("unrelated", []byte("keep me"))

	// something in the data directory that Vector did not create, and a symlink out of the spool
	sentinelDir := t.TempDir()
	sentinel := filepath.Join(sentinelDir, "precious.txt")
	_ = os.WriteFile(sentinel, []byte("precious"), 0o600)
	if err := os.Symlink(sentinelDir, filepath.Join(r.data, "spool", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, filepath.Join(r.data, "logs", "link.log")); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(r.data, "my-notes.txt"), []byte("mine"), 0o600)

	code, out, errs := r.do((*app).cmdUninstall, "--binary", r.bin, "--purge")
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "output", out, "removed 2 Keychain item(s)", "did not create")
	for _, gone := range []string{"config.toml", "vector.db", "vector.db-wal", "vector.lock", "settings.json"} {
		if _, err := os.Stat(filepath.Join(r.data, gone)); err == nil {
			t.Errorf("%s survived the purge", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(r.data, "my-notes.txt")); err != nil {
		t.Fatal("a file Vector did not create was deleted")
	}
	if b, err := os.ReadFile(sentinel); err != nil || string(b) != "precious" {
		t.Fatal("purge followed a symlink out of the data directory")
	}
	if _, err := r.sys.mem.Get("kc:devX"); err == nil {
		t.Fatal("device push key survived")
	}
	if _, err := r.sys.mem.Get("apns/sandbox/KEY7654321"); err == nil {
		t.Fatal("APNs key survived")
	}
	if v, err := r.sys.mem.Get("unrelated"); err != nil || string(v) != "keep me" {
		t.Fatal("a Keychain item that is not Vector's was deleted")
	}
}

func TestPurgeRefusesDangerousTargets(t *testing.T) {
	home := "/Users/tester"
	for name, target := range map[string]string{
		"root": "/", "home": home, "parent of home": "/Users", "relative": "data", "dotdot": home + "/Library/../Documents", "empty": "",
		"trailing slash": home + "/Library/Application Support/Vector/", "double slash": home + "//x",
	} {
		if err := safePurgeTarget(target, home); err == nil {
			t.Errorf("%s: %q accepted", name, target)
		}
	}
	// a directory that does not look like Vector's is refused; an empty or Vector-looking one is fine
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "family-photos.zip"), []byte("x"), 0o600)
	if err := safePurgeTarget(dir, home); err == nil {
		t.Error("an unrelated directory was accepted")
	}
	empty := t.TempDir()
	if err := safePurgeTarget(empty, home); err != nil {
		t.Errorf("empty dir: %v", err)
	}
	vec := t.TempDir()
	_ = os.WriteFile(filepath.Join(vec, "vector.db"), []byte("x"), 0o600)
	if err := safePurgeTarget(vec, home); err != nil {
		t.Errorf("vector dir: %v", err)
	}
	file := filepath.Join(t.TempDir(), "afile")
	_ = os.WriteFile(file, nil, 0o600)
	if err := safePurgeTarget(file, home); err == nil {
		t.Error("a file was accepted")
	}
	// a data directory that is a symlink is not followed
	link := filepath.Join(t.TempDir(), "linked")
	_ = os.Symlink(vec, link)
	if err := safePurgeTarget(link, home); err == nil {
		t.Error("a symlinked data directory was accepted")
	}
}

func TestPurgeThroughTheCommandRefusesUnrelatedDirectories(t *testing.T) {
	r := newRig(t)
	_ = os.MkdirAll(r.data, 0o700)
	_ = os.WriteFile(filepath.Join(r.data, "thesis.docx"), []byte("x"), 0o600)
	code, _, errs := r.do((*app).cmdUninstall, "--purge")
	if code != exitFail || !strings.Contains(errs, "does not look like a Vector data directory") {
		t.Fatalf("%d %s", code, errs)
	}
	if _, err := os.Stat(filepath.Join(r.data, "thesis.docx")); err != nil {
		t.Fatal("a foreign file was deleted")
	}
	// and with VECTOR_HOME pointed at the user's home directory
	r2 := newRig(t)
	r2.sys.data = r2.home
	r2.app.env = func(k string) string {
		if k == "VECTOR_HOME" {
			return r2.home
		}
		return ""
	}
	if code, _, errs := r2.do((*app).cmdUninstall, "--purge"); code != exitFail || !strings.Contains(errs, "home directory") {
		t.Fatalf("%d %s", code, errs)
	}
}

func TestRemoveFilesThenDirNeverRecurses(t *testing.T) {
	root := t.TempDir()
	d := filepath.Join(root, "spool")
	_ = os.MkdirAll(filepath.Join(d, "sub", "deeper"), 0o700)
	_ = os.WriteFile(filepath.Join(d, "a.frame"), nil, 0o600)
	_ = os.WriteFile(filepath.Join(d, "sub", "keep.txt"), []byte("k"), 0o600)
	if err := removeFilesThenDir(d); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d, "a.frame")); err == nil {
		t.Fatal("a regular file was kept")
	}
	if _, err := os.Stat(filepath.Join(d, "sub", "keep.txt")); err != nil {
		t.Fatal("a sub-directory was descended into")
	}
	if err := removeFilesThenDir(filepath.Join(root, "missing")); err != nil {
		t.Fatalf("missing dir: %v", err)
	}
}
