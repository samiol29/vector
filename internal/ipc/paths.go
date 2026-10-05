package ipc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// MaxSocketPath is the longest Unix socket path Vector will use. macOS rejects paths over 104 bytes with
// "bind: invalid argument" (OBSERVED, spec §18.2); 100 leaves headroom.
const MaxSocketPath = 100

// ErrSocketPathTooLong is returned when an explicit VECTOR_SOCKET exceeds MaxSocketPath.
var ErrSocketPathTooLong = errors.New("ipc: unix socket path exceeds 100 bytes")

// Env is the environment lookup used for path resolution (os.Getenv in production, a map in tests).
type Env func(key string) string

// Home returns the Vector data directory: $VECTOR_HOME, else ~/Library/Application Support/Vector.
func Home(env Env) string {
	if h := env("VECTOR_HOME"); h != "" {
		return h
	}
	if u, err := os.UserHomeDir(); err == nil {
		return filepath.Join(u, "Library", "Application Support", "Vector")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("vector-%d", os.Getuid()))
}

// SocketPath resolves the daemon socket. The shim and the daemon call this with the same inputs and must
// get the same answer: $VECTOR_SOCKET if set (an error if too long), else <home>/vector.sock, falling back
// to a short per-user directory under $TMPDIR when <home>/vector.sock would be too long.
func SocketPath(env Env) (string, error) {
	if p := env("VECTOR_SOCKET"); p != "" {
		if len(p) > MaxSocketPath {
			return "", fmt.Errorf("%w: %s", ErrSocketPathTooLong, p)
		}
		return p, nil
	}
	p := filepath.Join(Home(env), "vector.sock")
	if len(p) <= MaxSocketPath {
		return p, nil
	}
	short := filepath.Join(os.TempDir(), fmt.Sprintf("vector-%d", os.Getuid()), "vector.sock")
	if len(short) > MaxSocketPath {
		return "", fmt.Errorf("%w: %s", ErrSocketPathTooLong, short)
	}
	return short, nil
}

// SpoolDir is where shims append frames when the daemon is down: <home>/spool.
func SpoolDir(env Env) string { return filepath.Join(Home(env), "spool") }
