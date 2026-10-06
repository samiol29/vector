package notify

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/samiol29/vector/internal/contract"
)

// PushKeyBytes is the AES-256 key length (§13.2).
const PushKeyBytes = 32

// Placeholder is the only plaintext Apple sees (§13.2, §11.3): if the extension cannot decrypt, this is what shows.
const (
	PlaceholderTitle = "Vector"
	PlaceholderBody  = "New update"
)

// AAD binds a ciphertext to its device so a payload cannot be replayed to another phone's extension.
func AAD(deviceID string) []byte { return []byte("vector-push-v1|" + deviceID) }

type alert struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

type aps struct {
	Alert             alert  `json:"alert"`
	MutableContent    int    `json:"mutable-content"`
	Category          string `json:"category"`
	ThreadID          string `json:"thread-id,omitempty"`
	InterruptionLevel string `json:"interruption-level"`
	Badge             int    `json:"badge"`
}

type wire struct {
	Aps    aps                   `json:"aps"`
	Vector contract.PushEnvelope `json:"vector"`
}

// Seal encrypts the plaintext for one device (AES-256-GCM, random 96-bit nonce, AAD = vector-push-v1|device id).
func Seal(key []byte, deviceID string, p contract.PushPlaintext) (contract.PushEnvelope, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return contract.PushEnvelope{}, err
	}
	return sealWith(key, nonce, deviceID, p)
}

func sealWith(key, nonce []byte, deviceID string, p contract.PushPlaintext) (contract.PushEnvelope, error) {
	if len(key) != PushKeyBytes {
		return contract.PushEnvelope{}, errors.New("notify: push key must be 32 bytes")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return contract.PushEnvelope{}, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return contract.PushEnvelope{}, err
	}
	pt, err := json.Marshal(p)
	if err != nil {
		return contract.PushEnvelope{}, err
	}
	ct := gcm.Seal(nil, nonce, pt, AAD(deviceID))
	return contract.PushEnvelope{V: 1, N: base64.StdEncoding.EncodeToString(nonce), C: base64.StdEncoding.EncodeToString(ct)}, nil
}

// Open decrypts an envelope (the Swift extension's job; here for the Go-produced test vectors the iOS tests consume).
func Open(key []byte, deviceID string, e contract.PushEnvelope) (contract.PushPlaintext, error) {
	var out contract.PushPlaintext
	if e.V != 1 {
		return out, fmt.Errorf("notify: unsupported envelope version %d", e.V)
	}
	nonce, err1 := base64.StdEncoding.DecodeString(e.N)
	ct, err2 := base64.StdEncoding.DecodeString(e.C)
	if err1 != nil || err2 != nil {
		return out, errors.New("notify: malformed envelope")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return out, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return out, err
	}
	if len(nonce) != gcm.NonceSize() {
		return out, errors.New("notify: bad nonce")
	}
	pt, err := gcm.Open(nil, nonce, ct, AAD(deviceID))
	if err != nil {
		return out, errors.New("notify: cannot decrypt")
	}
	return out, json.Unmarshal(pt, &out)
}

// Payload builds the APNs body: a placeholder alert Apple can read, `mutable-content` so the extension runs, and the
// sealed content. Nothing about the event appears outside the ciphertext except the category, the thread id (an opaque
// session id), the interruption level and the badge.
func Payload(in Intent, plain contract.PushPlaintext, key []byte, deviceID, lvl string, badge int) ([]byte, error) {
	env, err := Seal(key, deviceID, plain)
	if err != nil {
		return nil, err
	}
	w := wire{Aps: aps{Alert: alert{PlaceholderTitle, PlaceholderBody}, MutableContent: 1, Category: in.Kind.category(), ThreadID: in.SessionID, InterruptionLevel: lvl, Badge: badge}, Vector: env}
	return json.Marshal(w)
}
