package devicekey_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/samiol29/vector/internal/auth/devicekey"
)

type seVectors struct {
	DevicePub   string `json:"device_pub_x963"`
	ApprovalPub string `json:"approval_pub_x963"`
	Vectors     []struct {
		Key    string `json:"key"`
		Msg    string `json:"msg"`
		SigDer string `json:"sig_der"`
	} `json:"vectors"`
}

func loadSE(t testing.TB) seVectors {
	t.Helper()
	b, err := os.ReadFile("../../../test/fixtures/statements/se-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v seVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// 103 signatures produced by a real iPhone 12 Secure Enclave in Phase 0 (E11): 100 device key, 3 Face-ID-gated approval key.
func TestRealSecureEnclaveSignaturesVerify(t *testing.T) {
	v := loadSE(t)
	dev, _, err := devicekey.ParsePublicKeyBase64(v.DevicePub)
	if err != nil {
		t.Fatal(err)
	}
	app, _, err := devicekey.ParsePublicKeyBase64(v.ApprovalPub)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]*ecdsa.PublicKey{"device": dev, "approval": app}
	highS, n := 0, 0
	for _, e := range v.Vectors {
		msg, _ := base64.StdEncoding.DecodeString(e.Msg)
		sig, _ := base64.StdEncoding.DecodeString(e.SigDer)
		if !devicekey.Verify(keys[e.Key], msg, sig) {
			t.Fatalf("real %s-key signature rejected", e.Key)
		}
		n++
		// a signature never verifies for another key, another message, or after any bit flip
		other := dev
		if e.Key == "device" {
			other = app
		}
		if devicekey.Verify(other, msg, sig) {
			t.Fatal("signature verified under the wrong key")
		}
		if devicekey.Verify(keys[e.Key], append(append([]byte{}, msg...), ' '), sig) {
			t.Fatal("signature verified over a modified message")
		}
		flipped := append([]byte{}, sig...)
		flipped[len(flipped)-1] ^= 1
		if devicekey.Verify(keys[e.Key], msg, flipped) {
			t.Fatal("bit-flipped signature verified")
		}
		var parsed struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(sig, &parsed); err == nil && parsed.S.Cmp(new(big.Int).Rsh(elliptic.P256().Params().N, 1)) > 0 {
			highS++
		}
	}
	if n != 103 || highS == 0 {
		t.Fatalf("n=%d highS=%d: the Secure Enclave's high-S signatures must be exercised and accepted", n, highS)
	}
}

func TestSoftwareKeysLowAndHighS(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	msg := []byte(`{"v":1}`)
	h := sha256.Sum256(msg)
	r, s, _ := ecdsa.Sign(rand.Reader, priv, h[:])
	n := elliptic.P256().Params().N
	low, high := s, s
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		low = new(big.Int).Sub(n, s)
	} else {
		high = new(big.Int).Sub(n, s)
	}
	pub := &priv.PublicKey
	for name, sv := range map[string]*big.Int{"low-S": low, "high-S": high} {
		der, _ := asn1.Marshal(struct{ R, S *big.Int }{r, sv})
		if !devicekey.Verify(pub, msg, der) {
			t.Errorf("%s signature rejected", name)
		}
	}
	// malformed DER
	good, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	for name, sig := range map[string][]byte{
		"empty": {}, "nil": nil, "truncated": good[:len(good)-3], "trailing garbage": append(append([]byte{}, good...), 0x00),
		"oversize": make([]byte, 200), "zero r and s": mustDER(big.NewInt(0), big.NewInt(0)), "r = n": mustDER(n, s), "negative": mustDER(big.NewInt(-1), s),
	} {
		if devicekey.Verify(pub, msg, sig) {
			t.Errorf("%s accepted", name)
		}
	}
	if devicekey.Verify(nil, msg, good) {
		t.Error("nil key accepted")
	}
	// base64 variants
	if !devicekey.VerifyBase64(pub, msg, base64.StdEncoding.EncodeToString(good)) || devicekey.VerifyBase64(pub, msg, "!!!notbase64") {
		t.Error("VerifyBase64")
	}
}

func mustDER(r, s *big.Int) []byte {
	b, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	return b
}

func TestParsePublicKeyRejectsEverythingButAnOnCurveUncompressedPoint(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good, _ := priv.PublicKey.Bytes()
	if _, err := devicekey.ParsePublicKey(good); err != nil {
		t.Fatal(err)
	}
	compressed := append([]byte{0x02 | good[64]&1}, good[1:33]...) // SEC1 compressed form: parity of Y, then X
	offCurve := append([]byte{}, good...)
	offCurve[64] ^= 0x01
	zero := append([]byte{0x04}, make([]byte, 64)...)
	for name, b := range map[string][]byte{
		"empty": {}, "short": good[:64], "long": append(good, 0), "compressed": compressed, "off curve": offCurve, "point at zero": zero,
		"wrong tag": append([]byte{0x05}, good[1:]...), "raw xy without tag": good[1:],
	} {
		if _, err := devicekey.ParsePublicKey(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, _, err := devicekey.ParsePublicKeyBase64("%%%"); err == nil {
		t.Error("bad base64 accepted")
	}
}

func TestSignedMessageFormats(t *testing.T) {
	dev, app := []byte{1, 2, 3}, []byte{4, 5, 6}
	sum := sha256.Sum256([]byte{1, 2, 3, 4, 5, 6})
	want := "vector-pair-v1|ABCDE12345|" + hexs(sum[:])
	if got := string(devicekey.PairingMessage("ABCDE12345", dev, app)); got != want {
		t.Fatalf("pairing message %q", got)
	}
	if got := string(devicekey.SessionMessage("01JD", "chal", 1759650000)); got != "vector-session-v1|01JD|chal|1759650000" {
		t.Fatalf("session message %q", got)
	}
	rs := sha256.Sum256(app)
	if got := string(devicekey.RekeyMessage("CODE", app)); got != "vector-rekey-v1|CODE|"+hexs(rs[:]) {
		t.Fatalf("rekey message %q", got)
	}
	if devicekey.NoteHash("hi") != "sha256:8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4" {
		t.Fatal("note hash")
	}
}

func hexs(b []byte) string {
	const h = "0123456789abcdef"
	var sb strings.Builder
	for _, x := range b {
		sb.WriteByte(h[x>>4])
		sb.WriteByte(h[x&15])
	}
	return sb.String()
}

const chal = "q8ZrAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // 43 base64url chars
const hash = "sha256:9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c"

func decisionJSON(mod func(map[string]any)) []byte {
	m := map[string]any{"v": 1, "typ": "vector.decision", "device_id": "01JBDEVICE", "key": "approval", "request_id": "01JAREQ", "kind": "allow_once",
		"input_hash": hash, "note_sha256": nil, "challenge": chal, "issued_at": 1759650000}
	if mod != nil {
		mod(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func TestDecisionStatementParsing(t *testing.T) {
	s, err := devicekey.ParseDecisionStatement(decisionJSON(nil))
	if err != nil || s.RequestID != "01JAREQ" || s.Kind != "allow_once" || s.Key != "approval" || s.IssuedAt != 1759650000 {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := devicekey.ParseDecisionStatement(decisionJSON(func(m map[string]any) { m["note_sha256"] = hash })); err != nil {
		t.Fatalf("note hash: %v", err)
	}
	bad := map[string]func(map[string]any){
		"wrong version":      func(m map[string]any) { m["v"] = 2 },
		"wrong typ":          func(m map[string]any) { m["typ"] = "vector.admin" },
		"old product typ":    func(m map[string]any) { m["typ"] = "mc.decision" },
		"missing device":     func(m map[string]any) { m["device_id"] = "" },
		"missing request":    func(m map[string]any) { delete(m, "request_id") },
		"unknown key":        func(m map[string]any) { m["key"] = "root" },
		"unknown kind":       func(m map[string]any) { m["kind"] = "allow_forever" },
		"bad input hash":     func(m map[string]any) { m["input_hash"] = "md5:abc" },
		"uppercase hash":     func(m map[string]any) { m["input_hash"] = strings.ToUpper(hash) },
		"bad note hash":      func(m map[string]any) { m["note_sha256"] = "x" },
		"short challenge":    func(m map[string]any) { m["challenge"] = "abc" },
		"challenge charset":  func(m map[string]any) { m["challenge"] = strings.Repeat("+", 43) },
		"zero issued_at":     func(m map[string]any) { m["issued_at"] = 0 },
		"negative issued_at": func(m map[string]any) { m["issued_at"] = -5 },
		"extra member":       func(m map[string]any) { m["bypass"] = true },
		"string issued_at":   func(m map[string]any) { m["issued_at"] = "1759650000" },
	}
	for name, mod := range bad {
		if _, err := devicekey.ParseDecisionStatement(decisionJSON(mod)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	raw := string(decisionJSON(nil))
	for name, in := range map[string]string{
		"duplicate member":        strings.Replace(raw, `"v":1`, `"v":1,"v":1`, 1),
		"duplicate with new kind": strings.Replace(raw, `"kind":"allow_once"`, `"kind":"deny","kind":"allow_once"`, 1),
		"trailing data":           raw + `{}`,
		"trailing garbage":        raw + "x",
		"empty":                   "",
		"array":                   "[]",
		"huge":                    `{"v":1,"pad":"` + strings.Repeat("a", 5000) + `"}`,
	} {
		if _, err := devicekey.ParseDecisionStatement([]byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAdminStatementParsing(t *testing.T) {
	ok := map[string]any{"v": 1, "typ": "vector.admin", "device_id": "D", "key": "approval", "action": "device.revoke", "target": "D2", "params_sha256": hash, "challenge": chal, "issued_at": 1759650000}
	enc := func(mod func(map[string]any)) []byte {
		m := map[string]any{}
		for k, v := range ok {
			m[k] = v
		}
		if mod != nil {
			mod(m)
		}
		b, _ := json.Marshal(m)
		return b
	}
	if _, err := devicekey.ParseAdminStatement(enc(nil)); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(map[string]any){
		"device key": func(m map[string]any) { m["key"] = "device" }, "decision typ": func(m map[string]any) { m["typ"] = "vector.decision" },
		"no action": func(m map[string]any) { m["action"] = "" }, "no target": func(m map[string]any) { delete(m, "target") },
		"bad params hash": func(m map[string]any) { m["params_sha256"] = "x" }, "extra": func(m map[string]any) { m["x"] = 1 },
	} {
		if _, err := devicekey.ParseAdminStatement(enc(mod)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestStatementTransportEncoding(t *testing.T) {
	raw := decisionJSON(nil)
	enc := base64.RawURLEncoding.EncodeToString(raw)
	for _, s := range []string{enc, enc + "=="} {
		got, err := devicekey.DecodeStatementB64URL(s)
		if err != nil || string(got) != string(raw) {
			t.Fatalf("%v", err)
		}
	}
	if _, err := devicekey.DecodeStatementB64URL("not base64!"); err == nil {
		t.Fatal("accepted")
	}
}

func FuzzParseDecisionStatement(f *testing.F) {
	f.Add(decisionJSON(nil))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"v":1,"v":2}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		s, err := devicekey.ParseDecisionStatement(in)
		if err != nil {
			return
		}
		if s.V != 1 || s.Typ != "vector.decision" || !s.Kind.Valid() || s.DeviceID == "" || s.RequestID == "" || s.IssuedAt <= 0 {
			t.Fatalf("accepted an invalid statement: %+v from %q", s, in)
		}
	})
}

// The bytes the iOS app produces (VectorKit `Statements.decision`) must parse under the strict server parser.
func TestSwiftDecisionStatementsParse(t *testing.T) {
	b, err := os.ReadFile("../../../test/fixtures/statements/swift-decisions.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for name, stmt := range m {
		st, err := devicekey.ParseDecisionStatement([]byte(stmt))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if st.RequestID != "p1" || st.DeviceID != "dev1" || st.Challenge != strings.Repeat("A", 43) || st.IssuedAt != 1790000000 {
			t.Errorf("%s: %+v", name, st)
		}
	}
}
