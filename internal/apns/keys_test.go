package apns_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/contract"
)

type secrets struct {
	mu      sync.Mutex
	m       map[string][]byte
	gets    int
	putFail bool
}

func (s *secrets) Get(ref string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	if v, ok := s.m[ref]; ok {
		return append([]byte(nil), v...), nil
	}
	return nil, errors.New("not found")
}
func (s *secrets) Put(ref string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.putFail {
		return errors.New("keychain locked")
	}
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[ref] = append([]byte(nil), v...)
	return nil
}
func (s *secrets) Delete(ref string) error { delete(s.m, ref); return nil }

func p8(t *testing.T) (pemBytes []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), k
}

var ident = apns.Identity{TeamID: "ABCDE12345", ProductionKeyID: "PRODKEY123", SandboxKeyID: "SANDKEY456"}

func TestKeyIDFromFileName(t *testing.T) {
	for in, want := range map[string]string{"AuthKey_ABCDE12345.p8": "ABCDE12345", "/dl/AuthKey_PRODKEY123.p8": "PRODKEY123"} {
		if got, ok := apns.KeyIDFromFileName(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"key.p8", "AuthKey_short.p8", "AuthKey_ABCDE12345.pem", "AuthKey_abcde12345.p8", "AuthKey_ABCDE12345.p8.txt", "AuthKey_ABCDE1234;.p8", "AuthKey_.p8", ""} {
		if _, ok := apns.KeyIDFromFileName(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestImportStoresValidatesAndReplaces(t *testing.T) {
	st := &secrets{}
	pemB, _ := p8(t)
	res, err := apns.ImportKey(st, ident, contract.PushEnvironmentProduction, "PRODKEY123", pemB)
	if err != nil {
		t.Fatal(err)
	}
	if res.Replaced || res.Ref != "apns/production/PRODKEY123" || res.TeamID != "ABCDE12345" || len(res.Fingerprint) != 16 {
		t.Fatalf("%+v", res)
	}
	if strings.Contains(res.Fingerprint+res.Ref, "PRIVATE") {
		t.Fatal("key material in the result")
	}
	if _, ok := st.m[res.Ref]; !ok {
		t.Fatal("not stored")
	}
	// replacing the same key id (a rotated or re-downloaded file)
	pem2, _ := p8(t)
	res2, err := apns.ImportKey(st, ident, contract.PushEnvironmentProduction, "PRODKEY123", pem2)
	if err != nil || !res2.Replaced || res2.Fingerprint == res.Fingerprint {
		t.Fatalf("%+v %v", res2, err)
	}
	// surrounding junk around the PEM is not stored
	noisy := append([]byte("# downloaded\n"), append(pem2, []byte("\ntrailing junk")...)...)
	if _, err := apns.ImportKey(st, ident, contract.PushEnvironmentSandbox, "SANDKEY456", noisy); err != nil {
		t.Fatal(err)
	}
	if got := string(st.m["apns/sandbox/SANDKEY456"]); strings.Contains(got, "junk") || strings.Contains(got, "downloaded") {
		t.Fatalf("stored more than the key: %q", got)
	}
}

func TestImportRefusals(t *testing.T) {
	good, _ := p8(t)
	rsaLike := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a key")})
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der384, _ := x509.MarshalPKCS8PrivateKey(p384)
	for name, tc := range map[string]struct {
		env   contract.PushEnvironment
		keyID string
		body  []byte
		id    apns.Identity
	}{
		"key id differs from config": {contract.PushEnvironmentProduction, "OTHERKEY12", good, ident},
		"wrong environment":          {contract.PushEnvironment("staging"), "PRODKEY123", good, ident},
		"env not configured":         {contract.PushEnvironmentSandbox, "SANDKEY456", good, apns.Identity{TeamID: "ABCDE12345", ProductionKeyID: "PRODKEY123"}},
		"not pem":                    {contract.PushEnvironmentProduction, "PRODKEY123", []byte("hello"), ident},
		"garbage der":                {contract.PushEnvironmentProduction, "PRODKEY123", rsaLike, ident},
		"wrong curve":                {contract.PushEnvironmentProduction, "PRODKEY123", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der384}), ident},
		"bad team id":                {contract.PushEnvironmentProduction, "PRODKEY123", good, apns.Identity{TeamID: "x", ProductionKeyID: "PRODKEY123"}},
		"empty":                      {contract.PushEnvironmentProduction, "PRODKEY123", nil, ident},
	} {
		st := &secrets{}
		if _, err := apns.ImportKey(st, tc.id, tc.env, tc.keyID, tc.body); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(st.m) != 0 {
			t.Errorf("%s: something was stored", name)
		}
	}
	// a Keychain failure leaves the previous key untouched and says so without key material
	st := &secrets{}
	old, _ := p8(t)
	_, _ = apns.ImportKey(st, ident, contract.PushEnvironmentProduction, "PRODKEY123", old)
	before := string(st.m["apns/production/PRODKEY123"])
	st.putFail = true
	_, err := apns.ImportKey(st, ident, contract.PushEnvironmentProduction, "PRODKEY123", good)
	if err == nil || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("%v", err)
	}
	if string(st.m["apns/production/PRODKEY123"]) != before {
		t.Fatal("the previous key was lost")
	}
}

func TestStoreKeysStatesAndCaching(t *testing.T) {
	st := &secrets{}
	now := time.Unix(1000, 0)
	configured := true
	k := &apns.StoreKeys{Secrets: st, Now: func() time.Time { return now }, Identity: func() (apns.Identity, bool) { return ident, configured }}

	env := contract.PushEnvironmentProduction
	if k.Status(env) != apns.KeyMissing {
		t.Fatalf("no key imported: %s", k.Status(env))
	}
	if _, ok := k.Key(env); ok {
		t.Fatal("Key reported ok without a key")
	}
	st.m = map[string][]byte{"apns/production/PRODKEY123": []byte("junk")}
	k.Invalidate()
	if k.Status(env) != apns.KeyInvalid {
		t.Fatalf("junk: %s", k.Status(env))
	}
	pemB, priv := p8(t)
	_ = st.Put("apns/production/PRODKEY123", pemB)
	k.Invalidate()
	key, ok := k.Key(env)
	if !ok || key.ID != "PRODKEY123" || key.TeamID != "ABCDE12345" || !key.Private.Equal(priv) {
		t.Fatalf("%+v %v", key, ok)
	}
	gets := st.gets
	for i := 0; i < 20; i++ {
		k.Key(env)
	}
	if st.gets != gets {
		t.Fatalf("the secret store was read %d more times inside the cache window", st.gets-gets)
	}
	now = now.Add(time.Minute)
	k.Key(env)
	if st.gets != gets+1 {
		t.Fatal("cache did not expire")
	}
	// sandbox has a key id in config but nothing stored
	if k.Status(contract.PushEnvironmentSandbox) != apns.KeyMissing {
		t.Fatal("sandbox")
	}
	// no [apns] section at all
	configured = false
	k.Invalidate()
	if k.Status(env) != apns.KeyNotConfigured {
		t.Fatalf("no config: %s", k.Status(env))
	}
	if _, ok := (*apns.StoreKeys)(nil).Key(env); ok {
		t.Fatal("nil source")
	}
}
