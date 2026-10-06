package apns

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// SecretReader is the part of a secret store the key source needs (auth.SecretStore satisfies it).
type SecretReader interface {
	Get(ref string) ([]byte, error)
}

// SecretWriter is what importing a key needs.
type SecretWriter interface {
	Put(ref string, secret []byte) error
	Delete(ref string) error
}

// KeyRef is the secret-store reference of an imported provider key. It names the environment and the Key ID, never the key.
func KeyRef(env contract.PushEnvironment, keyID string) string {
	return "apns/" + string(env) + "/" + keyID
}

var idRE = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// ValidID reports whether s looks like an Apple Team ID or Key ID.
func ValidID(s string) bool { return idRE.MatchString(s) }

// KeyIDFromFileName extracts XXXXXXXXXX from `AuthKey_XXXXXXXXXX.p8`.
func KeyIDFromFileName(name string) (string, bool) {
	name = name[strings.LastIndexByte(name, '/')+1:]
	if !strings.HasPrefix(name, "AuthKey_") || !strings.HasSuffix(name, ".p8") {
		return "", false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(name, "AuthKey_"), ".p8")
	return id, ValidID(id)
}

// Identity names the keys config.toml expects (`[apns]`).
type Identity struct {
	TeamID          string
	ProductionKeyID string
	SandboxKeyID    string
}

// KeyID returns the configured Key ID for env.
func (i Identity) KeyID(env contract.PushEnvironment) string {
	if env == contract.PushEnvironmentSandbox {
		return i.SandboxKeyID
	}
	return i.ProductionKeyID
}

// Import is the outcome of ImportKey: safe metadata only, never key material.
type Import struct {
	Env         contract.PushEnvironment
	KeyID       string
	TeamID      string
	Ref         string
	Fingerprint string // first 16 hex digits of SHA-256 over the public key (SPKI DER); identifies the key without revealing it
	Replaced    bool
}

// ValidateKey parses a .p8 and proves it can sign a provider token that verifies under its own public key.
func ValidateKey(p8 []byte, keyID, teamID string) (*ecdsa.PrivateKey, error) {
	if !ValidID(keyID) {
		return nil, errors.New("apns: the Key ID must be 10 letters/digits (it is the XXXXXXXXXX of AuthKey_XXXXXXXXXX.p8)")
	}
	if !ValidID(teamID) {
		return nil, errors.New("apns: the Team ID must be 10 letters/digits")
	}
	k, err := ParseP8(p8)
	if err != nil {
		return nil, err
	}
	tok, err := signJWT(Key{ID: keyID, TeamID: teamID, Private: k}, time.Now())
	if err != nil {
		return nil, err
	}
	if kid, iss, _, err := VerifyJWT(tok, &k.PublicKey); err != nil || kid != keyID || iss != teamID {
		return nil, errors.New("apns: the key failed its signing self-test")
	}
	return k, nil
}

// ImportKey validates a .p8 and stores it under KeyRef in the secret store. It refuses a key whose Key ID is not the one
// config.toml names for env, so a stray file can never silently become the provider key. Importing the same Key ID again
// replaces the stored key (a re-downloaded or rotated file); a failure leaves the previous key untouched.
func ImportKey(w interface {
	SecretReader
	SecretWriter
}, id Identity, env contract.PushEnvironment, keyID string, p8 []byte) (Import, error) {
	if env != contract.PushEnvironmentProduction && env != contract.PushEnvironmentSandbox {
		return Import{}, fmt.Errorf("apns: environment must be production or sandbox, not %q", env)
	}
	want := id.KeyID(env)
	if want == "" {
		return Import{}, fmt.Errorf("apns: config.toml has no [apns] %s_key_id; add it first", env)
	}
	if keyID != want {
		return Import{}, fmt.Errorf("apns: this key is %s but config.toml expects %s for %s; fix the config or use the matching key", keyID, want, env)
	}
	k, err := ValidateKey(p8, keyID, id.TeamID)
	if err != nil {
		return Import{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return Import{}, err
	}
	sum := sha256.Sum256(der)
	ref := KeyRef(env, keyID)
	_, getErr := w.Get(ref)
	// normalise: store exactly the PEM block, not whatever surrounded it
	blk, _ := pem.Decode(p8)
	canonical := pem.EncodeToMemory(blk)
	if err := w.Put(ref, canonical); err != nil {
		return Import{}, fmt.Errorf("apns: storing the key: %w", err)
	}
	back, err := w.Get(ref)
	if err != nil || string(back) != string(canonical) {
		return Import{}, errors.New("apns: the stored key did not read back; the import is not usable")
	}
	return Import{Env: env, KeyID: keyID, TeamID: id.TeamID, Ref: ref, Fingerprint: fmt.Sprintf("%x", sum[:8]), Replaced: getErr == nil}, nil
}

// KeyStatus is why an environment has, or lacks, a usable key.
type KeyStatus string

// Key states, from least to most ready.
const (
	KeyNotConfigured KeyStatus = "not_configured" // config.toml names no key for this environment
	KeyMissing       KeyStatus = "key_missing"    // configured, but nothing imported (or the secret store cannot be read)
	KeyInvalid       KeyStatus = "key_invalid"    // something is stored but it is not a usable key
	KeyUsable        KeyStatus = "usable"
)

// StoreKeys is the daemon's KeySource: keys named by config.toml, read from the secret store (the macOS Keychain).
type StoreKeys struct {
	Secrets  SecretReader
	Identity func() (Identity, bool) // false = no [apns] section
	Now      func() time.Time

	mu    sync.Mutex
	cache map[contract.PushEnvironment]cached
}

type cached struct {
	key    Key
	status KeyStatus
	at     time.Time
}

const keyCacheTTL = 30 * time.Second

func (s *StoreKeys) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Invalidate drops cached lookups (after an import, or a configuration reload).
func (s *StoreKeys) Invalidate() {
	s.mu.Lock()
	s.cache = nil
	s.mu.Unlock()
}

// Status reports whether env has a usable key, and why not.
func (s *StoreKeys) Status(env contract.PushEnvironment) KeyStatus {
	_, st := s.lookup(env)
	return st
}

// Key implements KeySource.
func (s *StoreKeys) Key(env contract.PushEnvironment) (Key, bool) {
	k, st := s.lookup(env)
	return k, st == KeyUsable
}

func (s *StoreKeys) lookup(env contract.PushEnvironment) (Key, KeyStatus) {
	if s == nil || s.Secrets == nil || s.Identity == nil {
		return Key{}, KeyNotConfigured
	}
	s.mu.Lock()
	if c, ok := s.cache[env]; ok && s.now().Sub(c.at) < keyCacheTTL {
		s.mu.Unlock()
		return c.key, c.status
	}
	s.mu.Unlock()

	k, st := s.load(env)
	s.mu.Lock()
	if s.cache == nil {
		s.cache = map[contract.PushEnvironment]cached{}
	}
	s.cache[env] = cached{key: k, status: st, at: s.now()}
	s.mu.Unlock()
	return k, st
}

func (s *StoreKeys) load(env contract.PushEnvironment) (Key, KeyStatus) {
	id, ok := s.Identity()
	if !ok || id.KeyID(env) == "" {
		return Key{}, KeyNotConfigured
	}
	raw, err := s.Secrets.Get(KeyRef(env, id.KeyID(env)))
	if err != nil {
		return Key{}, KeyMissing
	}
	pk, err := ParseP8(raw)
	if err != nil {
		return Key{}, KeyInvalid
	}
	return Key{ID: id.KeyID(env), TeamID: id.TeamID, Private: pk}, KeyUsable
}

// Raw returns the stored PEM for env (the doctor's signing self-test). It is never logged or printed.
func (s *StoreKeys) Raw(env contract.PushEnvironment) ([]byte, bool) {
	if s == nil || s.Secrets == nil || s.Identity == nil {
		return nil, false
	}
	id, ok := s.Identity()
	if !ok || id.KeyID(env) == "" {
		return nil, false
	}
	b, err := s.Secrets.Get(KeyRef(env, id.KeyID(env)))
	return b, err == nil
}
