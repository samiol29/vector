package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/test/fakeapns"
)

func TestStatusWhenNothingIsInstalled(t *testing.T) {
	r := newRig(t)
	code, out, errs := r.do((*app).cmdStatus, "--json")
	if code != exitNoDaemon {
		t.Fatalf("status of a stopped daemon = %d, want %d\n%s", code, exitNoDaemon, errs)
	}
	var doc statusDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if doc.Daemon.Running || doc.Config.Valid || doc.Launchd.PlistInstalled || doc.Hooks.Installed != 0 || doc.Hooks.Expected != 15 || len(doc.Hooks.Missing) != 15 {
		t.Fatalf("%+v", doc)
	}
	if doc.Components["daemon"].State != "unavailable" || doc.Components["ipc"].State != "unavailable" {
		t.Fatalf("components: %+v", doc.Components)
	}
	if doc.Config.Error == "" {
		t.Fatal("a missing config must be explained")
	}
	// with a valid configuration but no daemon, nothing answers on the API port either
	r.writeConfig("")
	_, out, _ = r.do((*app).cmdStatus, "--json")
	_ = json.Unmarshal([]byte(out), &doc)
	if !doc.Config.Valid || doc.Daemon.API != "down" || doc.Components["api"].State != "unavailable" {
		t.Fatalf("%+v", doc)
	}
	_ = os.RemoveAll(r.data)
	if _, err := os.Stat(r.data); err == nil {
		t.Fatal("status created the data directory")
	}
	if code, out, _ := r.do((*app).cmdStatus); code != exitNoDaemon || !strings.Contains(out, "NOT running") || !strings.Contains(out, "not installed") {
		t.Fatalf("%d\n%s", code, out)
	}
}

func TestStatusAfterInstallShowsSafeStateOnly(t *testing.T) {
	r := newRig(t)
	r.writeConfig("")
	if code, out, errs := r.install(); code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	st, _, _ := openAdmin(t, r)
	insertDevice(t, st, "dev1", "kc:dev1")
	_ = r.sys.mem.Put("kc:dev1", []byte("SUPERSECRETPUSHKEY"))

	code, out, errs := r.do((*app).cmdStatus, "--json")
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	var doc statusDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Daemon.Running || doc.Daemon.Socket != "listening" || doc.Daemon.API != "listening" || !doc.Config.Valid || !doc.Launchd.Loaded || !doc.Launchd.Running {
		t.Fatalf("%+v", doc)
	}
	if doc.Hooks.Installed != 15 || len(doc.Hooks.Missing) != 0 {
		t.Fatalf("hooks: %+v", doc.Hooks)
	}
	if doc.Tailscale.State != "healthy" || doc.Tailscale.Serve != "ok" || doc.Tailscale.Funnel || doc.Tailscale.Host != tsDNS {
		t.Fatalf("tailscale: %+v", doc.Tailscale)
	}
	if doc.APNs.Configured || len(doc.Devices) != 1 || doc.Devices[0].ID != "dev1" || doc.Devices[0].Revoked {
		t.Fatalf("%+v %+v", doc.APNs, doc.Devices)
	}
	for _, c := range []string{"store", "ipc", "api", "audit", "devices", "tailscale", "hooks", "apns", "config"} {
		if _, ok := doc.Components[c]; !ok && c != "config" {
			t.Errorf("component %s missing", c)
		}
	}
	if doc.Components["apns"].State != "unsupported" {
		t.Fatalf("apns on the free team: %+v", doc.Components["apns"])
	}
	// nothing secret is ever in the output
	mustNotContain(t, "status", out, "SUPERSECRET", "kc:dev1", "PRIVATE", "token", "kc:")
	code, human, _ := r.do((*app).cmdStatus)
	if code != 0 {
		t.Fatal(code)
	}
	mustContain(t, "status", human, "running (pid", "15 of 15 installed", "1 paired", "dev1", "not configured (normal on a free Apple Personal Team)", "components:")
}

func TestDoctorAllGreenAndEveryFailureIsActionable(t *testing.T) {
	r := newRig(t)
	r.writeConfig("")
	if code, _, _ := r.install(); code != 0 {
		t.Fatal(code)
	}
	code, out, errs := r.do((*app).cmdDoctor)
	if code != 0 {
		t.Fatalf("a healthy install must pass doctor: %d\n%s\n%s", code, out, errs)
	}
	mustContain(t, "doctor", out, "All checks passed", "[ok  ] keychain", "[ok  ] control plane", "[ok  ] serve", "[ok  ] funnel", "[ok  ] apns")
	mustContain(t, "doctor", out, "free Apple Personal Team")

	type brk struct {
		name   string
		break_ func()
		want   []string
	}
	for _, b := range []brk{
		{"funnel", func() { r.sys.tsFunnel = true }, []string{"[FAIL] funnel", "tailscale funnel reset"}},
		{"control plane", func() { r.sys.tsControl = "https://headscale.example.com" }, []string{"[FAIL] control plane", "controlplane.tailscale.com"}},
		{"tailscale down", func() { r.sys.tsDown = true }, []string{"[FAIL] tailscale", "open the Tailscale app"}},
		{"disconnected", func() { r.sys.tsBackend = "NeedsLogin" }, []string{"[FAIL] tailscale", "not connected (NeedsLogin)"}},
		{"no certs", func() { r.sys.tsCerts = false }, []string{"[FAIL] https cert"}},
		{"serve gone", func() { r.sys.tsServe = "" }, []string{"[FAIL] serve", "vector install"}},
		{"hook removed", func() {
			_, _ = os.Stat(r.settingsPath())
			b, _ := os.ReadFile(r.settingsPath())
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			delete(m["hooks"].(map[string]any), "PermissionRequest")
			nb, _ := json.Marshal(m)
			_ = os.WriteFile(r.settingsPath(), nb, 0o600)
		}, []string{"[FAIL] hooks", "14 of 15", "vector install"}},
		{"hooks disabled", func() { _ = os.WriteFile(r.settingsPath(), []byte(`{"disableAllHooks": true}`), 0o600) }, []string{"[FAIL] hooks", "disableAllHooks"}},
		{"data dir open to others", func() { _ = os.Chmod(r.data, 0o755) }, []string{"[FAIL] data directory", "chmod 700"}},
		{"plaintext secrets", func() {
			_ = os.MkdirAll(filepath.Join(r.data, "secrets"), 0o700)
			_ = os.WriteFile(filepath.Join(r.data, "secrets", "x.key"), []byte("k"), 0o600)
		}, []string{"[FAIL] plaintext secrets", "Keychain"}},
		{"invalid config", func() { _ = os.WriteFile(filepath.Join(r.data, "config.toml"), []byte("owner_login = \"\"\n"), 0o600) }, []string{"[FAIL] config", "owner_login"}},
		{"daemon stopped", func() { r.sys.stopDaemon() }, []string{"[FAIL] daemon", "not running"}},
	} {
		// start each case from a healthy install
		r = newRig(t)
		r.writeConfig("")
		if code, o, e := r.install(); code != 0 {
			t.Fatalf("%s: setup %d\n%s\n%s", b.name, code, o, e)
		}
		b.break_()
		code, out, _ := r.do((*app).cmdDoctor)
		if code != exitFail {
			t.Errorf("%s: doctor = %d, want 1\n%s", b.name, code, out)
		}
		mustContain(t, b.name, out, b.want...)
		mustContain(t, b.name, out, "fix:")
		// the same facts are available as JSON with a stable shape
		_, js, _ := r.do((*app).cmdDoctor, "--json")
		var doc struct {
			OK       bool          `json:"ok"`
			Failures int           `json:"failures"`
			Checks   []checkResult `json:"checks"`
		}
		if err := json.Unmarshal([]byte(js), &doc); err != nil || doc.OK || doc.Failures == 0 || len(doc.Checks) == 0 {
			t.Errorf("%s: json %v %+v", b.name, err, doc)
		}
	}
}

func TestDoctorChecksTheAPNsKeyAgainstApple(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	pemB := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	fake := fakeapns.New()
	t.Cleanup(fake.Close)
	fake.Trust("SANDKEY456", "ABCDE12345", &priv.PublicKey)

	newR := func() *rig {
		r := newRig(t)
		r.writeConfig("[apns]\nteam_id = \"ABCDE12345\"\nbundle_id = \"dev.example.vector\"\nsandbox_key_id = \"SANDKEY456\"\n")
		r.app.apnsURL = func(contract.PushEnvironment) string { return fake.URL }
		r.app.apnsHTTP = fake.Client()
		return r
	}
	// no key imported yet: configured-but-missing is a failure with the exact command to run
	r := newR()
	code, out, _ := r.do((*app).cmdDoctor)
	if code != exitFail {
		t.Fatal(code)
	}
	mustContain(t, "doctor", out, "[FAIL] apns sandbox", "configured but not imported", "vector apns import --env sandbox AuthKey_SANDKEY456.p8")

	// imported and trusted by Apple
	_ = r.sys.mem.Put("apns/sandbox/SANDKEY456", pemB)
	_, out, _ = r.do((*app).cmdDoctor)
	mustContain(t, "doctor", out, "[ok  ] apns sandbox", "signs a token Apple accepts")
	if len(fake.Accepted()) == 0 {
		t.Fatal("doctor never contacted the (fake) provider")
	}
	mustNotContain(t, "doctor", out, "PRIVATE")

	// Apple rejects the key
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oder, _ := x509.MarshalPKCS8PrivateKey(other)
	_ = r.sys.mem.Put("apns/sandbox/SANDKEY456", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: oder}))
	r2 := newR()
	r2.sys.mem = r.sys.mem
	r2.app.secrets = r.app.secrets
	code, out, _ = r2.do((*app).cmdDoctor)
	if code != exitFail {
		t.Fatalf("a rejected key must fail doctor: %d\n%s", code, out)
	}
	mustContain(t, "doctor", out, "[FAIL] apns sandbox", "rejected the provider key")

	// a junk value stored in the Keychain
	_ = r.sys.mem.Put("apns/sandbox/SANDKEY456", []byte("junk"))
	_, out, _ = r.do((*app).cmdDoctor)
	mustContain(t, "doctor", out, "[FAIL] apns sandbox", "not a usable provider key")
}
