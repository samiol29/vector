package checks

import (
	"bufio"
	"bytes"
	"context"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var envLine = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// loginEnvArgv is the one shell invocation in the package, as the spec prescribes (§12.2): the owner's login
// environment is captured once, so checks see the PATH their terminal sees. It is a constant; nothing configurable or
// remote reaches it.
var loginEnvArgv = []string{"/bin/zsh", "-lc", "env"}

// CaptureLoginEnv runs `/bin/zsh -lc env` and returns KEY=VALUE entries. run may be nil (exec). On any failure it
// returns the error and the caller falls back to the daemon's own environment.
func CaptureLoginEnv(ctx context.Context, run func(ctx context.Context, argv []string) ([]byte, error)) ([]string, error) {
	if run == nil {
		run = func(ctx context.Context, argv []string) ([]byte, error) {
			return exec.CommandContext(ctx, argv[0], argv[1:]...).Output() //nolint:gosec // constant argv
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := run(ctx, loginEnvArgv)
	if err != nil {
		return nil, err
	}
	return ParseEnv(out), nil
}

// ParseEnv keeps well-formed KEY=VALUE lines (a value spanning lines keeps only its first line: the continuation is
// not a variable) and drops duplicates (last wins).
func ParseEnv(out []byte) []string {
	idx := map[string]int{}
	var env []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !envLine.MatchString(line) || strings.ContainsRune(line, 0) {
			continue
		}
		k := line[:strings.IndexByte(line, '=')]
		if i, ok := idx[k]; ok {
			env[i] = line
			continue
		}
		idx[k] = len(env)
		env = append(env, line)
	}
	return env
}
