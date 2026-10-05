// Package devicekey is the pure cryptographic core of Vector's device identity (§7.3.1, §11.2): parsing the
// X9.63 public keys the Secure Enclave exports, verifying DER ECDSA P-256 signatures, and strictly parsing
// the signed statements. It touches no storage: keys come in through the KeyResolver interface.
//
// The server never trusts a client-reported "Face ID succeeded". It only believes a signature that verifies
// against the public key registered at pairing; the Secure Enclave refuses to produce an approval-key
// signature without a matching face.
package devicekey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/samiol29/vector/internal/contract"
)

// Errors returned by parsing and verification.
var (
	ErrBadKey       = errors.New("devicekey: invalid public key")
	ErrBadSignature = errors.New("devicekey: signature does not verify")
	ErrBadStatement = errors.New("devicekey: invalid statement")
)

// ParsePublicKey parses a P-256 public key in X9.63 uncompressed form: 0x04 || X(32) || Y(32), the 65 bytes
// CryptoKit's `x963Representation` produces. The point must be on the curve.
func ParsePublicKey(x963 []byte) (*ecdsa.PublicKey, error) {
	if len(x963) != 65 || x963[0] != 0x04 {
		return nil, fmt.Errorf("%w: want 65 bytes starting 0x04, got %d bytes", ErrBadKey, len(x963))
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), x963)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadKey, err)
	}
	return pub, nil
}

// ParsePublicKeyBase64 decodes standard base64 (as sent by the app) then parses.
func ParsePublicKeyBase64(s string) (*ecdsa.PublicKey, []byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: base64: %w", ErrBadKey, err)
	}
	pub, err := ParsePublicKey(b)
	return pub, b, err
}

// Verify checks a DER ECDSA signature over SHA-256(msg). High-S signatures are accepted: the Secure
// Enclave produces them (OBSERVED: 48 of 100) and ECDSA does not require low-S.
func Verify(pub *ecdsa.PublicKey, msg, sigDER []byte) bool {
	if pub == nil || len(sigDER) == 0 || len(sigDER) > 80 {
		return false
	}
	h := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(pub, h[:], sigDER)
}

// VerifyBase64 is Verify with a standard-base64 DER signature.
func VerifyBase64(pub *ecdsa.PublicKey, msg []byte, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	return Verify(pub, msg, sig)
}

// Message builders for the signed strings of §10.1.

// PairingMessage is what each pairing proof signs: "vector-pair-v1|" + code + "|" + sha256hex(devicePub ‖ approvalPub).
func PairingMessage(code string, devicePub, approvalPub []byte) []byte {
	sum := sha256.Sum256(append(append([]byte{}, devicePub...), approvalPub...))
	return []byte("vector-pair-v1|" + code + "|" + hex.EncodeToString(sum[:]))
}

// SessionMessage is what a session request signs: "vector-session-v1|" + device_id + "|" + challenge + "|" + issued_at.
func SessionMessage(deviceID, challenge string, issuedAt int64) []byte {
	return []byte(fmt.Sprintf("vector-session-v1|%s|%s|%d", deviceID, challenge, issuedAt))
}

// RekeyMessage is what the new approval key signs when re-keying: "vector-rekey-v1|" + code + "|" + sha256hex(newApprovalPub).
func RekeyMessage(code string, approvalPub []byte) []byte {
	sum := sha256.Sum256(approvalPub)
	return []byte("vector-rekey-v1|" + code + "|" + hex.EncodeToString(sum[:]))
}

// ---------------------------------------------------------------- statements

var (
	hashRe      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	challengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`) // 32 random bytes, base64url without padding
)

// NoteHash returns the note_sha256 value for a note: "sha256:" + lowercase hex of its UTF-8 bytes.
func NoteHash(note string) string {
	sum := sha256.Sum256([]byte(note))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseDecisionStatement strictly parses the signed bytes of a vector.decision statement. The server parses
// the very bytes that were signed, so there is no canonicalisation step to disagree about; strictness
// closes the remaining gaps: unknown members, duplicate members and trailing data are all rejected.
func ParseDecisionStatement(raw []byte) (contract.DecisionStatement, error) {
	var s contract.DecisionStatement
	if err := decodeStrict(raw, &s); err != nil {
		return s, fmt.Errorf("%w: %w", ErrBadStatement, err)
	}
	switch {
	case s.V != 1:
		return s, fmt.Errorf("%w: unsupported version %d", ErrBadStatement, s.V)
	case s.Typ != "vector.decision":
		return s, fmt.Errorf("%w: typ %q", ErrBadStatement, s.Typ)
	case s.DeviceID == "" || s.RequestID == "":
		return s, fmt.Errorf("%w: missing device_id or request_id", ErrBadStatement)
	case s.Key != contract.KeyPurposeDevice && s.Key != contract.KeyPurposeApproval:
		return s, fmt.Errorf("%w: key %q", ErrBadStatement, s.Key)
	case !s.Kind.Valid():
		return s, fmt.Errorf("%w: kind %q", ErrBadStatement, s.Kind)
	case !hashRe.MatchString(s.InputHash):
		return s, fmt.Errorf("%w: input_hash format", ErrBadStatement)
	case s.NoteSHA256 != nil && !hashRe.MatchString(*s.NoteSHA256):
		return s, fmt.Errorf("%w: note_sha256 format", ErrBadStatement)
	case !challengeRe.MatchString(s.Challenge):
		return s, fmt.Errorf("%w: challenge format", ErrBadStatement)
	case s.IssuedAt <= 0:
		return s, fmt.Errorf("%w: issued_at", ErrBadStatement)
	}
	return s, nil
}

// ParseAdminStatement strictly parses a vector.admin statement.
func ParseAdminStatement(raw []byte) (contract.AdminStatement, error) {
	var s contract.AdminStatement
	if err := decodeStrict(raw, &s); err != nil {
		return s, fmt.Errorf("%w: %w", ErrBadStatement, err)
	}
	switch {
	case s.V != 1:
		return s, fmt.Errorf("%w: unsupported version %d", ErrBadStatement, s.V)
	case s.Typ != "vector.admin":
		return s, fmt.Errorf("%w: typ %q", ErrBadStatement, s.Typ)
	case s.DeviceID == "" || s.Action == "" || s.Target == "":
		return s, fmt.Errorf("%w: missing device_id, action or target", ErrBadStatement)
	case s.Key != contract.KeyPurposeApproval:
		return s, fmt.Errorf("%w: admin statements require the approval key", ErrBadStatement)
	case !hashRe.MatchString(s.ParamsSHA256):
		return s, fmt.Errorf("%w: params_sha256 format", ErrBadStatement)
	case !challengeRe.MatchString(s.Challenge):
		return s, fmt.Errorf("%w: challenge format", ErrBadStatement)
	case s.IssuedAt <= 0:
		return s, fmt.Errorf("%w: issued_at", ErrBadStatement)
	}
	return s, nil
}

// decodeStrict decodes exactly one JSON object into v, rejecting unknown members, duplicate members at any
// depth, and anything after the object.
func decodeStrict(raw []byte, v any) error {
	if len(raw) == 0 || len(raw) > 4096 {
		return errors.New("statement must be 1..4096 bytes")
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the statement")
	}
	return nil
}

func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func(depth int) error
	walk = func(depth int) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		if depth > 8 {
			return errors.New("nesting too deep")
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, _ := kt.(string)
				if seen[k] {
					return fmt.Errorf("duplicate member %q", k)
				}
				seen[k] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case '[':
			for dec.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	return walk(0)
}

// DecodeStatementB64URL decodes the base64url (padding tolerated) statement member of a request body.
func DecodeStatementB64URL(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, fmt.Errorf("%w: base64url: %w", ErrBadStatement, err)
	}
	return b, nil
}
