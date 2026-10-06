package notify

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/samiol29/vector/internal/contract"
)

var update = flag.Bool("update", false, "rewrite test/fixtures/push/vectors.json")

// Go-produced vectors for the Swift Notification Service Extension's decrypt tests (spec §20.1: "push payload decrypt
// against Go-encrypted vectors"). The nonce is fixed so the file is stable; production nonces are random.
func TestPushVectorsFixture(t *testing.T) {
	type vec struct {
		Name      string                 `json:"name"`
		KeyHex    string                 `json:"key_hex"`
		DeviceID  string                 `json:"device_id"`
		Plaintext contract.PushPlaintext `json:"plaintext"`
		Envelope  contract.PushEnvelope  `json:"envelope"`
	}
	key := bytes.Repeat([]byte{0x42}, PushKeyBytes)
	link := "vector://permissions/01JA9Z6Q0Y6S8M3K2B1V7T4XQH"
	rid := "01JA9Z6Q0Y6S8M3K2B1V7T4XQH"
	cases := []struct {
		name string
		dev  string
		p    contract.PushPlaintext
	}{
		{"permission_needed", "01JB0000000000000000000001", contract.PushPlaintext{K: "permission_needed", T: "Permission needed · MIL", B: "Bash: npm install zod", U: &link, Rid: &rid, Counts: contract.PushCounts{Working: 1, Awaiting: 1}}},
		{"redacted_body", "01JB0000000000000000000001", contract.PushPlaintext{K: "turn_failed", T: "Turn failed", B: "MIL", Counts: contract.PushCounts{}}},
		{"unicode", "01JB0000000000000000000002", contract.PushPlaintext{K: "check_failed", T: "Check failed · Ünï", B: "日本語 test failed", Counts: contract.PushCounts{Working: 2}}},
	}
	var vecs []vec
	for i, c := range cases {
		nonce := bytes.Repeat([]byte{byte(i + 1)}, 12)
		env, err := sealWith(key, nonce, c.dev, c.p)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(key, c.dev, env)
		if err != nil || got.T != c.p.T || got.B != c.p.B {
			t.Fatalf("round trip: %v %+v", err, got)
		}
		vecs = append(vecs, vec{c.name, "4242424242424242424242424242424242424242424242424242424242424242", c.dev, c.p, env})
	}
	out, _ := json.MarshalIndent(map[string]any{"description": "AES-256-GCM, AAD = vector-push-v1|<device_id>; envelope n = base64 nonce, c = base64 ciphertext||tag", "vectors": vecs}, "", "  ")
	out = append(out, '\n')
	const path = "../../test/fixtures/push/vectors.json"
	if *update {
		if err := os.WriteFile(path, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	have, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(have, out) {
		t.Fatalf("test/fixtures/push/vectors.json is stale or missing: run `go test ./internal/notify -run PushVectors -update` (%v)", err)
	}
}
