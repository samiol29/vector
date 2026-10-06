package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// FileSecrets keeps per-device push keys in 0600 files under a 0700 directory in the Vector home. It is the SecretStore
// the daemon runs with until the macOS Keychain wrapper arrives with the installer (phase 14, spec §17
// `platform/darwin`); the interface is the same, so nothing else changes. The keys it holds only decrypt the content of
// Vector's own alert payloads on one phone; they are not signing keys and never leave the Mac except once, to the phone,
// at pairing.
type FileSecrets struct{ Dir string }

func (f FileSecrets) path(ref string) (string, error) {
	if ref == "" || len(ref) > 256 {
		return "", errors.New("auth: bad secret reference")
	}
	sum := sha256.Sum256([]byte(ref))
	return filepath.Join(f.Dir, hex.EncodeToString(sum[:])+".key"), nil
}

// Put stores a secret, replacing any previous value atomically.
func (f FileSecrets) Put(ref string, secret []byte) error {
	p, err := f.path(ref)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(f.Dir, 0o700); err != nil { //nolint:gosec // a directory: 0700 is the intended owner-only mode
		return err
	}
	tmp, err := os.CreateTemp(f.Dir, ".put-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(secret); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Get returns a secret; a missing one is an error.
func (f FileSecrets) Get(ref string) ([]byte, error) {
	p, err := f.path(ref)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("auth: secret not found: %w", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("auth: secret file is readable by others; refusing to use it")
	}
	return os.ReadFile(p)
}

// Delete removes a secret; deleting a missing one is not an error.
func (f FileSecrets) Delete(ref string) error {
	p, err := f.path(ref)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
