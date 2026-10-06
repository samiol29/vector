// Package darwin is Vector's macOS platform boundary (spec §17): the launchd LaunchAgent, the login Keychain and the
// Tailscale CLI. Every external program goes through Runner, which runs one fixed, validated executable with an explicit
// argument vector (never a shell), a minimal environment, a timeout and a bounded amount of output. Nothing here knows
// about events, sessions, the store or the API; the daemon and the CLI inject these wrappers where they are needed.
package darwin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The fixed system programs Vector may run. Tailscale is located separately (it is not part of macOS).
const (
	LaunchctlPath = "/bin/launchctl"
	SecurityPath  = "/usr/bin/security"
)

// Defaults for Cmd.
const (
	DefaultTimeout = 10 * time.Second
	DefaultMaxOut  = 1 << 20
)

// Cmd is one program invocation.
type Cmd struct {
	Path    string   // absolute path of the executable
	Args    []string // argument vector, excluding the program name
	Stdin   []byte   // optional; used instead of argv for anything secret
	Timeout time.Duration
	MaxOut  int // bytes kept per stream; the rest is dropped and Truncated is set
}

// Result is what a program produced.
type Result struct {
	Stdout, Stderr []byte
	ExitCode       int
	Truncated      bool
}

// Runner runs programs. The production implementation is ExecRunner; tests use fakes.
type Runner interface {
	Run(ctx context.Context, c Cmd) (Result, error)
}

// ErrNotFound means the program does not exist or is not executable.
var ErrNotFound = errors.New("darwin: program not found")

// ErrTimeout means the program did not finish in time and was killed.
var ErrTimeout = errors.New("darwin: program timed out")

// ValidateExecutable accepts only an absolute, clean path to an existing regular executable file.
func ValidateExecutable(p string) error {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\n") {
		return fmt.Errorf("%w: %q is not a clean absolute path", ErrNotFound, p)
	}
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, p)
	}
	return nil
}

// ExecRunner runs real programs.
type ExecRunner struct{}

// minimalEnv is all a child gets: no inherited secrets, tokens or proxies.
func minimalEnv() []string {
	env := []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C"}
	if h, err := os.UserHomeDir(); err == nil {
		env = append(env, "HOME="+h)
	}
	return env
}

type capWriter struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		if len(p) > room {
			w.buf.Write(p[:room])
			w.truncated = true
		} else {
			w.buf.Write(p)
		}
	} else if len(p) > 0 {
		w.truncated = true
	}
	return len(p), nil // never fail the child's pipe: it would block or die on a full buffer
}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, c Cmd) (Result, error) {
	if err := ValidateExecutable(c.Path); err != nil {
		return Result{}, err
	}
	for _, a := range c.Args {
		if strings.ContainsRune(a, 0) {
			return Result{}, errors.New("darwin: argument contains a NUL byte")
		}
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MaxOut <= 0 {
		c.MaxOut = DefaultMaxOut
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Path, c.Args...) //nolint:gosec // Path is validated absolute and fixed by the callers; Args is a vector, never a shell string
	cmd.Env = minimalEnv()
	cmd.Dir = "/"
	cmd.WaitDelay = 2 * time.Second
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	out, errw := &capWriter{max: c.MaxOut}, &capWriter{max: c.MaxOut}
	cmd.Stdout, cmd.Stderr = out, errw
	err := cmd.Run()
	res := Result{Stdout: out.buf.Bytes(), Stderr: errw.buf.Bytes(), Truncated: out.truncated || errw.truncated}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return res, ErrTimeout
		}
		if ctx.Err() != nil { // killed because the caller cancelled
			return res, ctx.Err()
		}
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return res, ErrTimeout
	case ctx.Err() != nil:
		return res, ctx.Err()
	default:
		return res, fmt.Errorf("darwin: %s: %w", filepath.Base(c.Path), err)
	}
	return res, nil
}
