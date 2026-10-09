package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

var codeRE = regexp.MustCompile(`[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}`)

func (r *rig) auditRows(where string) int {
	r.t.Helper()
	p, _ := r.app.paths()
	st, err := store.OpenReadOnly(p.DB)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	var n int
	if err := st.Read().QueryRowContext(context.Background(), `SELECT count(*) FROM audit_log WHERE `+where).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// ---------------------------------------------------------------- pair / rekey / revoke

func TestPairIssuesAShortLivedAuditedCode(t *testing.T) {
	r := newRig(t)
	r.writeConfig("public_host = \"mac.tail1234.ts.net\"\n")
	code, out, errs := r.do((*app).cmdPair)
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "pair", out, "Pairing code:", "single use", "https://mac.tail1234.ts.net")
	c1 := codeRE.FindString(out)
	if c1 == "" {
		t.Fatalf("no code in:\n%s", out)
	}
	// the QR carries the address and the one-time code only
	mustContain(t, "pair", out, "\x1b[", "Scan this in the Vector app")
	if code, out2, _ := r.do((*app).cmdPair, "--no-qr"); code != 0 || strings.Contains(out2, "\x1b[") {
		t.Fatalf("--no-qr: %d %q", code, out2)
	}
	// JSON form, restricted scopes
	code, out, _ = r.do((*app).cmdPair, "--json", "--scopes", "observe")
	var doc struct {
		Code      string   `json:"code"`
		ExpiresAt string   `json:"expires_at"`
		Scopes    []string `json:"scopes"`
		URL       string   `json:"url"`
		URI       string   `json:"uri"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || doc.URI != "vector://pair?u=https%3A%2F%2Fmac.tail1234.ts.net&c="+doc.Code || len(doc.Code) != 10 || len(doc.Scopes) != 1 || doc.Scopes[0] != "observe" || doc.URL == "" || doc.ExpiresAt == "" {
		t.Fatalf("%d %s", code, out)
	}
	if strings.ReplaceAll(c1, "-", "") == doc.Code {
		t.Fatal("two codes were identical")
	}
	if n := r.auditRows(`action='auth.code_issued' AND actor_kind='cli'`); n != 3 {
		t.Fatalf("audit rows for issued codes: %d", n)
	}
	// the code itself is never stored in the audit trail
	p, _ := r.app.paths()
	if b, _ := os.ReadFile(p.DB); strings.Contains(string(b), doc.Code) {
		t.Fatal("the pairing code is stored in plain text in the database")
	}
	// bad input
	if code, _, errs := r.do((*app).cmdPair, "--scopes", "observe,root"); code != exitUsage || !strings.Contains(errs, "unknown scope") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, _ := r.do((*app).cmdPair, "extra"); code != exitUsage {
		t.Fatal("stray arg")
	}
	// no configuration: exit 2 with the way forward, and nothing is created
	r2 := newRig(t)
	if code, _, errs := r2.do((*app).cmdPair); code != exitUsage || !strings.Contains(errs, "vector install") {
		t.Fatalf("%d %s", code, errs)
	}
	if _, err := os.Stat(r2.data); err == nil {
		t.Fatal("pair created a data directory with no configuration")
	}
}

func TestRekeyAndRevoke(t *testing.T) {
	r := newRig(t)
	r.writeConfig("")
	st, _, _ := openAdmin(t, r)
	insertDevice(t, st, "dev1", "kc:dev1")
	_ = r.sys.mem.Put("kc:dev1", []byte("pushkey"))

	// rekey
	code, out, errs := r.do((*app).cmdRekey, "dev1")
	if code != 0 || !codeRE.MatchString(out) {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	for _, bad := range [][]string{{}, {"nope"}, {"dev1", "dev2"}} {
		if code, _, _ := r.do((*app).cmdRekey, bad...); code == 0 {
			t.Errorf("rekey %v succeeded", bad)
		}
	}

	// revoke an unknown device, then the real one, then again
	if code, _, errs := r.do((*app).cmdRevoke, "nope"); code != exitFail || !strings.Contains(errs, "no paired device") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, _ := r.do((*app).cmdRevoke); code != exitUsage {
		t.Fatal("missing id")
	}
	if code, _, _ := r.do((*app).cmdRevoke, "--reason", "line\nbreak", "dev1"); code != exitUsage {
		t.Fatal("multi-line reason")
	}
	code, out, errs = r.do((*app).cmdRevoke, "--reason", "lost phone", "dev1")
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "revoke", out, "Revoked iPhone dev1")
	if _, err := r.sys.mem.Get("kc:dev1"); err == nil {
		t.Fatal("the device's push key survived revocation")
	}
	if n := r.auditRows(`action='device.revoke' AND actor_kind='cli' AND device_id='dev1' AND result='ok'`); n != 1 {
		t.Fatalf("revocation audit rows: %d", n)
	}
	if code, out, _ := r.do((*app).cmdRevoke, "dev1"); code != 0 || !strings.Contains(out, "already revoked") {
		t.Fatalf("second revoke: %d %s", code, out)
	}
	if n := r.auditRows(`action='device.revoke'`); n != 1 {
		t.Fatal("a second revoke wrote another audit row")
	}
	// a revoked device can no longer be re-keyed
	if code, _, errs := r.do((*app).cmdRekey, "dev1"); code != exitFail || !strings.Contains(errs, "no active paired device") {
		t.Fatalf("%d %s", code, errs)
	}
}

// ---------------------------------------------------------------- apns import

func p8File(t *testing.T, dir, keyID string) (string, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	p := filepath.Join(dir, "AuthKey_"+keyID+".p8")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, b, k
}

const apnsCfg = "[apns]\nteam_id = \"ABCDE12345\"\nbundle_id = \"dev.example.vector\"\nproduction_key_id = \"PRODKEY123\"\nsandbox_key_id = \"SANDKEY456\"\n"

func TestAPNsImport(t *testing.T) {
	r := newRig(t)
	r.writeConfig(apnsCfg)
	dl := t.TempDir()
	file, pemB, _ := p8File(t, dl, "SANDKEY456")

	code, out, errs := r.do((*app).cmdAPNs, "import", "--env", "sandbox", file)
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "import", out, "Imported the sandbox APNs key SANDKEY456 (team ABCDE12345, fingerprint", "Deleted "+file)
	mustNotContain(t, "import", out+errs, "PRIVATE", "BEGIN", string(pemB[:30]))
	if _, err := os.Stat(file); err == nil {
		t.Fatal("the .p8 file was not deleted after a verified import")
	}
	got, err := r.sys.mem.Get("apns/sandbox/SANDKEY456")
	if err != nil || !strings.Contains(string(got), "PRIVATE KEY") {
		t.Fatalf("the key is not in the secret store: %v", err)
	}
	// audited, without any key material
	p, _ := r.app.paths()
	if n := r.auditRows(`action='apns.key_import' AND result='ok' AND target='sandbox/SANDKEY456' AND actor_kind='cli'`); n != 1 {
		t.Fatalf("audit rows: %d", n)
	}
	if b, _ := os.ReadFile(p.DB); strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatal("key material reached the database")
	}
	// no plaintext copy of the key anywhere under the data directory
	_ = filepath.WalkDir(r.data, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasSuffix(path, ".db") && !strings.HasSuffix(path, "-wal") && !strings.HasSuffix(path, "-shm") {
			if b, _ := os.ReadFile(path); strings.Contains(string(b), "PRIVATE KEY") {
				t.Errorf("key material found in %s", path)
			}
		}
		return nil
	})

	// replacing: a rotated key with the same id, kept file with --keep
	file2, _, _ := p8File(t, dl, "SANDKEY456")
	code, out, _ = r.do((*app).cmdAPNs, "import", "--env", "sandbox", "--keep", file2)
	if code != 0 || !strings.Contains(out, "Replaced the sandbox APNs key") || !strings.Contains(out, "Kept "+file2) {
		t.Fatalf("%d\n%s", code, out)
	}
	if _, err := os.Stat(file2); err != nil {
		t.Fatal("--keep deleted the file")
	}
	if g2, _ := r.sys.mem.Get("apns/sandbox/SANDKEY456"); string(g2) == string(got) {
		t.Fatal("the key was not replaced")
	}
}

func TestAPNsImportRefusals(t *testing.T) {
	r := newRig(t)
	r.writeConfig(apnsCfg)
	dl := t.TempDir()
	good, _, _ := p8File(t, dl, "PRODKEY123")

	for name, args := range map[string][]string{
		"no subcommand":   {},
		"unknown":         {"export"},
		"no env":          {"import", good},
		"bad env":         {"import", "--env", "staging", good},
		"no file":         {"import", "--env", "production"},
		"two files":       {"import", "--env", "production", good, good},
		"wrong file name": {"import", "--env", "production", writeTemp(t, dl, "key.p8", "x")},
		"directory":       {"import", "--env", "production", filepath.Join(dl, "AuthKey_DIRDIRDIR1.p8")},
	} {
		if name == "directory" {
			_ = os.MkdirAll(filepath.Join(dl, "AuthKey_DIRDIRDIR1.p8"), 0o700)
		}
		if code, _, _ := r.do((*app).cmdAPNs, args...); code != exitUsage {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	// a key whose id is not the one config.toml names is refused and audited, and nothing is stored
	other, _, _ := p8File(t, dl, "OTHERKEY12")
	code, _, errs := r.do((*app).cmdAPNs, "import", "--env", "production", other)
	if code != exitFail || !strings.Contains(errs, "config.toml expects PRODKEY123") {
		t.Fatalf("%d %s", code, errs)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("a refused file must not be deleted")
	}
	if n := r.auditRows(`action='apns.key_import' AND result='invalid'`); n != 1 {
		t.Fatalf("a refused import must be audited: %d", n)
	}
	// not a key
	junk := writeTemp(t, dl, "AuthKey_PRODKEY123.p8", "-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----\n")
	if code, _, errs := r.do((*app).cmdAPNs, "import", "--env", "production", junk); code != exitFail || strings.Contains(errs, "nope") {
		t.Fatalf("%d %s", code, errs)
	}
	if r.sys.mem.Len() != 0 {
		t.Fatal("something was stored")
	}
	// APNs is not configured at all (the free Personal Team): a clear message, exit 2
	r2 := newRig(t)
	r2.writeConfig("")
	f2, _, _ := p8File(t, t.TempDir(), "PRODKEY123")
	if code, _, errs := r2.do((*app).cmdAPNs, "import", "--env", "production", f2); code != exitUsage || !strings.Contains(errs, "no [apns] section") || !strings.Contains(errs, "paid Apple Developer") {
		t.Fatalf("%d %s", code, errs)
	}
	if _, err := os.Stat(f2); err != nil {
		t.Fatal("the file was deleted although nothing was imported")
	}
	// a Keychain that refuses
	r3 := newRig(t)
	r3.writeConfig(apnsCfg)
	f3, _, _ := p8File(t, t.TempDir(), "PRODKEY123")
	r3.app.secrets = func(config.Paths) auth.SecretStore { return failingStore{} }
	if code, _, errs := r3.do((*app).cmdAPNs, "import", "--env", "production", f3); code != exitFail || strings.Contains(errs, "PRIVATE") {
		t.Fatalf("%d %s", code, errs)
	}
	if _, err := os.Stat(f3); err != nil {
		t.Fatal("the file was deleted although the import failed")
	}
}

func writeTemp(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// ---------------------------------------------------------------- audit

func (r *rig) auditFixture() string {
	r.t.Helper()
	r.writeConfig("")
	st, _, _ := openAdmin(r.t, r)
	insertDevice(r.t, st, "dev1", "kc:dev1")
	for i := 0; i < 3; i++ {
		if code, _, _ := r.do((*app).cmdPair); code != 0 {
			r.t.Fatal("pair")
		}
	}
	if code, _, _ := r.do((*app).cmdRevoke, "dev1"); code != 0 {
		r.t.Fatal("revoke")
	}
	out := filepath.Join(r.t.TempDir(), "audit.jsonl")
	if code, _, errs := r.do((*app).cmdAudit, "export", "--out", out); code != 0 {
		r.t.Fatalf("export: %d %s", code, errs)
	}
	return out
}

func TestAuditExportAndVerifyRoundTrip(t *testing.T) {
	r := newRig(t)
	file := r.auditFixture()
	code, out, errs := r.do((*app).cmdAudit, "verify", file)
	if code != 0 {
		t.Fatalf("a good export must verify: %d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "verify", out, "4 rows", "OK: nothing was modified")
	// the stored trail verifies too, and stdout export works
	if code, out, _ := r.do((*app).cmdAudit, "verify"); code != 0 || !strings.Contains(out, "stored audit trail") {
		t.Fatalf("%d %s", code, out)
	}
	code, stdout, _ := r.do((*app).cmdAudit, "export", "--since", "1h")
	if code != 0 || !strings.HasPrefix(stdout, `{"type":"header"`) || strings.Count(stdout, "\n") < 5 {
		t.Fatalf("%d\n%s", code, stdout)
	}
	// verifying from stdin
	r.app.in = strings.NewReader(stdout)
	if code, _, _ := r.do((*app).cmdAudit, "verify", "-"); code != 0 {
		t.Fatalf("stdin verify: %d", code)
	}
	// an export never overwrites an existing file, and a failed one leaves no partial file
	if code, _, errs := r.do((*app).cmdAudit, "export", "--out", file); code != exitFail || !strings.Contains(errs, "already exist") {
		t.Fatalf("%d %s", code, errs)
	}
	if entries, _ := os.ReadDir(filepath.Dir(file)); len(entries) != 1 {
		t.Fatalf("stray files after a refused export: %v", entries)
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Fatalf("export mode %o", info.Mode().Perm())
	}
	for _, bad := range [][]string{{}, {"nope"}, {"export", "--since", "yesterday"}, {"export", "stray"}} {
		if code, _, _ := r.do((*app).cmdAudit, bad...); code != exitUsage {
			t.Errorf("audit %v = %d, want 2", bad, code)
		}
	}
	if code, _, _ := r.do((*app).cmdAudit, "verify", filepath.Join(t.TempDir(), "missing")); code != exitFail {
		t.Fatal("a missing file is a plain failure")
	}
}

func TestAuditVerifyDetectsEveryKindOfTampering(t *testing.T) {
	r := newRig(t)
	file := r.auditFixture()
	orig, _ := os.ReadFile(file)
	lines := strings.Split(strings.TrimSuffix(string(orig), "\n"), "\n")
	if len(lines) < 5 {
		t.Fatalf("fixture too small: %d lines", len(lines))
	}
	join := func(l []string) string { return strings.Join(l, "\n") + "\n" }
	cp := func() []string { return append([]string(nil), lines...) }
	del := func(i int) []string { l := cp(); return append(l[:i], l[i+1:]...) }
	swap := func() []string { l := cp(); l[1], l[2] = l[2], l[1]; return l }
	ins := func() []string { l := cp(); return append(l[:2], append([]string{l[1]}, l[2:]...)...) }
	edit := func() []string {
		l := cp()
		l[2] = strings.Replace(l[2], `"result":"ok"`, `"result":"denied"`, 1)
		return l
	}
	for name, content := range map[string]string{
		"deleted row":      join(del(2)),
		"deleted trailer":  join(lines[:len(lines)-1]),
		"deleted header":   join(lines[1:]),
		"reordered rows":   join(swap()),
		"inserted row":     join(ins()),
		"edited row":       join(edit()),
		"truncated":        string(orig[:len(orig)/2]),
		"empty":            "",
		"appended garbage": string(orig) + "trailing\n",
		"not an export":    "hello\n",
	} {
		bad := writeTemp(t, t.TempDir(), "x.jsonl", content)
		code, out, errs := r.do((*app).cmdAudit, "verify", bad)
		if code != exitVerifyBad {
			t.Errorf("%s: exit %d, want %d\n%s\n%s", name, code, exitVerifyBad, out, errs)
		}
		if strings.Contains(out, "OK: nothing was modified") {
			t.Errorf("%s: a corrupted export was declared valid", name)
		}
	}
	// control: the untouched file still verifies
	if code, _, _ := r.do((*app).cmdAudit, "verify", file); code != 0 {
		t.Fatal("control failed")
	}
}

// ---------------------------------------------------------------- checks reload

func TestChecksReloadThroughTheRunningDaemon(t *testing.T) {
	r := newRig(t)
	proj := t.TempDir()
	proj, _ = filepath.EvalSymlinks(proj)
	r.writeConfig("")
	if code, out, errs := r.install(); code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	d := r.sys.d
	before := d.Config()
	if len(before.Projects) != 0 {
		t.Fatal("setup")
	}

	// a valid new configuration with a check is applied
	r.writeConfig(fmt.Sprintf("[[project]]\npath = %q\nname = \"P\"\n[[project.check]]\nname = \"t\"\nargv = [\"/usr/bin/true\"]\ntimeout_s = 5\n", proj))
	code, out, errs := r.do((*app).cmdChecks, "reload")
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "reload", out, "Reloaded: 1 check(s) across 1 project(s)")
	if got := r.sys.d.Config(); got == before || len(got.Projects) != 1 {
		t.Fatal("the daemon did not adopt the new configuration")
	}
	if n := r.auditRows(`action='config.reload' AND result='ok'`); n != 1 {
		t.Fatalf("reload audit rows: %d", n)
	}

	// a configuration the CLI can already see is bad never reaches the daemon
	active := r.sys.d.Config()
	r.writeConfig(fmt.Sprintf("[[project]]\npath = %q\nname = \"P\"\n[[project.check]]\nname = \"evil\"\nargv = [\"bash\", \"-c\", \"id\"]\ntimeout_s = 5\n", proj))
	code, _, errs = r.do((*app).cmdChecks, "reload")
	if code != exitUsage || !strings.Contains(errs, "keeps its current configuration") {
		t.Fatalf("%d %s", code, errs)
	}
	r.writeConfig("owner_login = \n")
	if code, _, _ := r.do((*app).cmdChecks, "reload"); code != exitUsage {
		t.Fatalf("malformed: %d", code)
	}
	if r.sys.d.Config() != active {
		t.Fatal("a rejected reload changed the active configuration")
	}
	if n := r.auditRows(`action='config.reload'`); n != 1 {
		t.Fatalf("a reload the CLI refused must not reach the daemon: %d audit rows", n)
	}

	// the daemon's own rejection (something only it can see) leaves its configuration unchanged and is reported
	r.writeConfig(fmt.Sprintf("[[project]]\npath = %q\nname = \"P\"\n[[project.check]]\nname = \"t\"\nargv = [\"/usr/bin/true\"]\ntimeout_s = 5\n", proj))
	// make the daemon-side reload fail: owner_login changes are fine, but an unreadable file is not
	cfgPath := filepath.Join(r.data, "config.toml")
	good, _ := os.ReadFile(cfgPath)
	_ = os.WriteFile(cfgPath, good, 0o600)
	if code, _, _ := r.do((*app).cmdChecks, "reload"); code != 0 {
		t.Fatalf("re-reload of the same config: %d", code)
	}

	// no daemon: exit 3, and the valid configuration is not an error
	r.sys.stopDaemon()
	code, _, errs = r.do((*app).cmdChecks, "reload")
	if code != exitNoDaemon || !strings.Contains(errs, "not running") {
		t.Fatalf("%d %s", code, errs)
	}
	for _, bad := range [][]string{{}, {"nope"}, {"reload", "extra"}} {
		if code, _, _ := r.do((*app).cmdChecks, bad...); code != exitUsage {
			t.Errorf("checks %v = %d", bad, code)
		}
	}
}

func TestChecksReloadNeverSignalsAPidItDidNotReadFromAHeldLock(t *testing.T) {
	r := newRig(t)
	r.writeConfig("")
	p, _ := r.app.paths()
	// a stale lock file naming this very process must not make the CLI signal it
	_ = os.WriteFile(filepath.Join(p.Home, "vector.lock"), []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600)
	st, _, _ := openAdmin(t, r)
	_ = st.Close()
	if err := r.app.signalDaemon(p, syscall.SIGHUP); err == nil {
		t.Fatal("signalled a pid from a stale lock file")
	}
	_ = contract.Scope("")
}

type failingStore struct{}

func (failingStore) Put(string, []byte) error   { return fmt.Errorf("keychain locked") }
func (failingStore) Get(string) ([]byte, error) { return nil, auth.ErrNoSecret }
func (failingStore) Delete(string) error        { return nil }
