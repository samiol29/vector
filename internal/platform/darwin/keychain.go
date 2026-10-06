package darwin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ErrNoSecret is returned by Get for a reference that has no Keychain item.
var ErrNoSecret = errors.New("keychain: no such secret")

// KeychainService returns the Keychain service name for a data directory. The default directory uses the plain
// "dev.vector.daemon"; any other (a test, a second install) gets a suffix derived from its path, so two data directories
// can never read or overwrite each other's secrets.
func KeychainService(home, defaultHome string) string {
	if home == "" || home == defaultHome {
		return LaunchdLabel
	}
	sum := sha256.Sum256([]byte(home))
	return LaunchdLabel + "." + hex.EncodeToString(sum[:4])
}

// Keychain stores secrets as generic-password items in the login Keychain through /usr/bin/security. Items are created
// and read by `security` itself, so no access prompt ever appears for the daemon. Secrets travel to `security` on stdin
// (`security -i`), never in argv, and are hex-encoded so any byte string round-trips. Account names are validated to a
// small alphabet, which makes the stdin commands injection-proof.
//
// It implements auth.SecretStore (Put, Get, Delete by reference).
type Keychain struct {
	Run     Runner
	Service string
	Timeout time.Duration
}

var acctRE = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,256}$`)
var svcRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// maxSecret bounds one item; the largest thing Vector stores is a .p8 (about 250 bytes). security -i reads a line at a
// time, so the hex form must stay far below any line-length limit.
const maxSecret = 1024

func (k Keychain) check(ref string) error {
	if !svcRE.MatchString(k.Service) {
		return errors.New("keychain: bad service name")
	}
	if !acctRE.MatchString(ref) {
		return errors.New("keychain: bad secret reference")
	}
	return nil
}

func (k Keychain) runner() Runner {
	if k.Run != nil {
		return k.Run
	}
	return ExecRunner{}
}

func (k Keychain) exec(stdin string, args ...string) (Result, error) {
	t := k.Timeout
	if t <= 0 {
		t = 5 * time.Second
	}
	var in []byte
	if stdin != "" {
		in = []byte(stdin)
	}
	return k.runner().Run(context.Background(), Cmd{Path: SecurityPath, Args: args, Stdin: in, Timeout: t, MaxOut: 16 << 10})
}

// Put stores or replaces a secret.
func (k Keychain) Put(ref string, secret []byte) error {
	if err := k.check(ref); err != nil {
		return err
	}
	if len(secret) == 0 || len(secret) > maxSecret {
		return errors.New("keychain: secret is empty or too large")
	}
	line := fmt.Sprintf("add-generic-password -U -a %s -s %s -w %s\n", ref, k.Service, hex.EncodeToString(secret))
	r, err := k.exec(line, "-i")
	if err != nil {
		return fmt.Errorf("keychain: %w", err)
	}
	// `security -i` reports a failed command on stderr and still exits 0
	if r.ExitCode != 0 || len(r.Stderr) > 0 {
		return fmt.Errorf("keychain: could not store the secret: %s", scrub(r.Stderr))
	}
	return nil
}

// Get returns a secret, or ErrNoSecret.
func (k Keychain) Get(ref string) ([]byte, error) {
	if err := k.check(ref); err != nil {
		return nil, err
	}
	r, err := k.exec("", "find-generic-password", "-a", ref, "-s", k.Service, "-w")
	if err != nil {
		return nil, fmt.Errorf("keychain: %w", err)
	}
	if r.ExitCode == 44 { // errSecItemNotFound
		return nil, ErrNoSecret
	}
	if r.ExitCode != 0 {
		return nil, fmt.Errorf("keychain: could not read the secret (exit %d): %s", r.ExitCode, scrub(r.Stderr))
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(r.Stdout)))
	if err != nil || len(b) == 0 {
		return nil, errors.New("keychain: the stored item is not a Vector secret")
	}
	return b, nil
}

// Delete removes a secret; a missing one is not an error.
func (k Keychain) Delete(ref string) error {
	if err := k.check(ref); err != nil {
		return err
	}
	r, err := k.exec("", "delete-generic-password", "-a", ref, "-s", k.Service)
	if err != nil {
		return fmt.Errorf("keychain: %w", err)
	}
	if r.ExitCode != 0 && r.ExitCode != 44 {
		return fmt.Errorf("keychain: could not delete the secret (exit %d): %s", r.ExitCode, scrub(r.Stderr))
	}
	return nil
}

// scrub keeps an error message from `security` short and free of anything that looks like key material.
func scrub(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return hexRun.ReplaceAllString(s, "<redacted>")
}

var hexRun = regexp.MustCompile(`[0-9a-fA-F]{24,}`)

// CachedKeychain avoids a subprocess per read: push keys are read on every alert. Entries expire, and Put/Delete write
// through, so a revoked device's key is gone at once.
type CachedKeychain struct {
	KC  Keychain
	TTL time.Duration
	Now func() time.Time

	mu sync.Mutex
	m  map[string]cacheEntry
}

type cacheEntry struct {
	v   []byte
	at  time.Time
	nil bool
}

func (c *CachedKeychain) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Put implements auth.SecretStore.
func (c *CachedKeychain) Put(ref string, secret []byte) error {
	if err := c.KC.Put(ref, secret); err != nil {
		return err
	}
	c.mu.Lock()
	c.set(ref, cacheEntry{v: append([]byte(nil), secret...), at: c.now()})
	c.mu.Unlock()
	return nil
}

// Get implements auth.SecretStore.
func (c *CachedKeychain) Get(ref string) ([]byte, error) {
	ttl := c.TTL
	if ttl <= 0 {
		ttl = time.Minute
	}
	c.mu.Lock()
	if e, ok := c.m[ref]; ok && c.now().Sub(e.at) < ttl {
		c.mu.Unlock()
		if e.nil {
			return nil, ErrNoSecret
		}
		return append([]byte(nil), e.v...), nil
	}
	c.mu.Unlock()
	v, err := c.KC.Get(ref)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case err == nil:
		c.set(ref, cacheEntry{v: append([]byte(nil), v...), at: c.now()})
	case errors.Is(err, ErrNoSecret):
		c.set(ref, cacheEntry{nil: true, at: c.now()})
	}
	return v, err
}

// Delete implements auth.SecretStore.
func (c *CachedKeychain) Delete(ref string) error {
	err := c.KC.Delete(ref)
	c.mu.Lock()
	delete(c.m, ref)
	c.mu.Unlock()
	return err
}

func (c *CachedKeychain) set(ref string, e cacheEntry) {
	if c.m == nil {
		c.m = map[string]cacheEntry{}
	}
	c.m[ref] = e
}

// FileSecretMigration moves secrets from the pre-Keychain per-device files into the Keychain.
type FileSecretMigration struct {
	Refs []string // the references to move (the devices' push_key_ref values)
	From interface{ Get(string) ([]byte, error) }
	Del  interface{ Delete(string) error }
	To   interface {
		Put(string, []byte) error
		Get(string) ([]byte, error)
	}
}

// MigrationResult counts what happened; it never contains secret material.
type MigrationResult struct {
	Moved, AlreadyThere, Missing int
	Failed                       []string // references that could not be moved; their files are left in place
}

// Migrate copies each listed secret into the Keychain, reads it back, and only then deletes the file. It is explicit
// (the caller names the references) and never touches files it was not asked about.
func (m FileSecretMigration) Migrate() MigrationResult {
	var res MigrationResult
	for _, ref := range m.Refs {
		v, err := m.From.Get(ref)
		if err != nil {
			if _, kerr := m.To.Get(ref); kerr == nil {
				res.AlreadyThere++
			} else {
				res.Missing++
			}
			continue
		}
		if err := m.To.Put(ref, v); err != nil {
			res.Failed = append(res.Failed, ref)
			continue
		}
		back, err := m.To.Get(ref)
		if err != nil || string(back) != string(v) {
			res.Failed = append(res.Failed, ref)
			continue
		}
		if err := m.Del.Delete(ref); err != nil {
			res.Failed = append(res.Failed, ref)
			continue
		}
		res.Moved++
	}
	return res
}

// RemoveEmptyDir removes dir only if it is empty (the old secrets directory after a complete migration).
func RemoveEmptyDir(dir string) bool { return os.Remove(dir) == nil }
