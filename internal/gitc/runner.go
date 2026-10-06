// Package gitc is Vector's read-only Git collector and the optional `gh` pull-request collector (spec §12.1).
//
// The phone is not a shell. Nothing in this package accepts a command, argument, executable or path from the API or
// from a device: the only executables are `git` and `gh`, every argv is built here from constants plus a repository
// root that came out of the server-side `repositories` table, and the one place that starts a process (ExecRunner)
// accepts only an Op, a type whose fields cannot be set from outside this package. Failures degrade to an explicit
// error recorded in `git_states.error`; they are never turned into "clean".
package gitc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Limits (§12.1).
const (
	CommandTimeout = 5 * time.Second
	MaxOutputBytes = 4 << 20
	niceness       = 10
)

// Errors a Runner reports. Anything else is an unexpected failure to start or wait for the process.
var (
	ErrNotInstalled = errors.New("gitc: executable not found")
	ErrTimeout      = errors.New("gitc: command timed out")
	ErrTooLarge     = errors.New("gitc: command output too large")
)

// ExitError is a process that ran and exited non-zero.
type ExitError struct {
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exit status %d: %s", e.Code, firstLine(e.Stderr))
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

type binary string

const (
	binGit binary = "git"
	binGH  binary = "gh"
)

// Op is one fixed operation: an executable name, a working directory and an argument list. Its fields are unexported,
// so the only Ops that exist are the ones the constructors below build from constants.
type Op struct {
	bin  binary
	dir  string
	args []string
	env  []string
}

// Bin, Dir, Args and Env expose an Op to Runners (and tests); they cannot change it.
func (o Op) Bin() string    { return string(o.bin) }
func (o Op) Dir() string    { return o.dir }
func (o Op) Args() []string { return append([]string(nil), o.args...) }
func (o Op) Env() []string  { return append([]string(nil), o.env...) }
func (o Op) String() string { return o.Bin() + " " + strings.Join(o.args, " ") }

// Runner executes an Op and returns its stdout. Implementations must not interpret the Op as anything but data.
type Runner interface {
	Run(ctx context.Context, op Op) ([]byte, error)
}

// The git invocations Vector makes. -c core.fsmonitor=false keeps a repository's own config from making git run
// a program of the repository's choosing during `status`.
func gitOp(dir string, args ...string) Op {
	return Op{bin: binGit, dir: dir, args: append([]string{"-c", "core.fsmonitor=false", "-C", dir}, args...)}
}

func opDiscover(cwd string) Op {
	return gitOp(cwd, "rev-parse", "--show-toplevel", "--git-common-dir", "--absolute-git-dir")
}
func opStatus(root string) Op {
	return gitOp(root, "status", "--porcelain=v2", "--branch", "--untracked-files=normal", "-z")
}
func opLog(root string) Op { return gitOp(root, "log", "-n", "10", "--format=%H%x00%s%x00%ct") }
func opGitDir(root string) Op {
	return gitOp(root, "rev-parse", "--absolute-git-dir")
}
func opRemote(root string) Op { return gitOp(root, "config", "--get", "remote.origin.url") }
func opDefaultBranch(root string) Op {
	return gitOp(root, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
}

// gh invocations: exactly these two, with no argument that comes from outside.
func opGHAuth(root string) Op { return Op{bin: binGH, dir: root, args: []string{"auth", "status"}} }
func opGHPR(root, host string) Op {
	o := Op{bin: binGH, dir: root, args: []string{"pr", "view", "--json", "number,state,reviewDecision,statusCheckRollup"}}
	if host != "" && host != "github.com" {
		o.env = []string{"GH_HOST=" + host}
	}
	return o
}

// ExecRunner is the production Runner: exec, no shell, a scrubbed environment, a timeout, an output cap and nice 10.
type ExecRunner struct {
	// GitPath and GhPath override the executables (resolved with LookPath when empty).
	GitPath, GhPath string
	Timeout         time.Duration

	once          sync.Once
	git, gh       string
	gitErr, ghErr error
}

func (r *ExecRunner) resolve() {
	r.once.Do(func() {
		r.git, r.gitErr = lookup("git", r.GitPath)
		r.gh, r.ghErr = lookup("gh", r.GhPath)
	})
}

func lookup(name, override string) (string, error) {
	if override != "" {
		if _, err := os.Stat(override); err != nil {
			return "", fmt.Errorf("%w: %s", ErrNotInstalled, name)
		}
		return override, nil
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrNotInstalled, name)
	}
	return p, nil
}

// baseEnv is everything a child sees: no inherited GIT_* or GH_* variables (GIT_DIR and friends would redirect git).
func baseEnv() []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "LC_ALL=C", "LANG=C",
		"GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1", "NO_COLOR=1", "GIT_PAGER=cat", "GH_PAGER=cat"}
	for _, k := range []string{"TMPDIR", "XDG_CONFIG_HOME", "GH_CONFIG_DIR", "SSH_AUTH_SOCK"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// Run implements Runner.
func (r *ExecRunner) Run(ctx context.Context, op Op) ([]byte, error) {
	r.resolve()
	var path string
	switch op.bin {
	case binGit:
		if r.gitErr != nil {
			return nil, r.gitErr
		}
		path = r.git
	case binGH:
		if r.ghErr != nil {
			return nil, r.ghErr
		}
		path = r.gh
	default:
		return nil, fmt.Errorf("gitc: refusing to run %q", op.bin)
	}
	if !filepath.IsAbs(op.dir) {
		return nil, fmt.Errorf("gitc: working directory %q is not absolute", op.dir)
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = CommandTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, path, op.args...) //nolint:gosec // fixed executable, argv built from constants (see Op)
	cmd.Dir = op.dir
	cmd.Env = append(baseEnv(), op.env...)
	var stdout, stderr limited
	stdout.max, stderr.max = MaxOutputBytes, 8<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, ErrTimeout
		}
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotInstalled, op.bin)
		}
		return nil, err
	}
	_ = unix.Setpriority(unix.PRIO_PROCESS, cmd.Process.Pid, niceness)
	err := cmd.Wait()
	switch {
	case cctx.Err() != nil && errors.Is(cctx.Err(), context.DeadlineExceeded):
		return nil, ErrTimeout
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case stdout.over:
		return nil, ErrTooLarge
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return nil, &ExitError{Code: ee.ExitCode(), Stderr: stderr.buf.String()}
	}
	if err != nil {
		return nil, err
	}
	return stdout.buf.Bytes(), nil
}

// limited buffers up to max bytes and records that more was written.
type limited struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); len(p) > room {
		if room > 0 {
			l.buf.Write(p[:room])
		}
		l.over = true
		return len(p), nil // keep draining the pipe so the child can finish; the result is discarded
	}
	return l.buf.Write(p)
}
