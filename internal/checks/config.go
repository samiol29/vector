// Package checks runs the checks configured on the Mac (spec §12.2): fixed argv, the project directory as cwd, the
// owner's login environment, a bounded timeout, an 8 KiB redacted output tail, and a process group that is killed on
// timeout or cancel. It also records passive observations of Claude running a configured command.
//
// The phone is not a shell. Nothing a device sends reaches this package except a check id, which must name a definition
// that was loaded from the Mac's own configuration and is marked remote_trigger; argv, environment, working directory
// and output limits come only from that definition (or from constants), and there is no code path that builds a command
// from anything else.
package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/samiol29/vector/internal/contract"
)

// Limits of a definition.
const (
	MaxTimeoutS = 3600
	MaxArgs     = 64
	MaxArgBytes = 4096
	MaxChecks   = 256
)

// ProjectConfig is one `[[project]]` of config.toml (§12.2, §18.1). The config loader (phase 13) decodes TOML into it
// and expands `~`; this package validates it.
type ProjectConfig struct {
	Path       string
	Name       string
	PRTracking bool
	Checks     []CheckConfig
}

// CheckConfig is one `[[project.check]]`.
type CheckConfig struct {
	Name          string
	Kind          string
	Argv          []string
	TimeoutS      int
	RemoteTrigger *bool // default true (§8 DEFAULT 1)
}

// Definition is a validated, executable check. Only Validate/Load produce one.
type Definition struct {
	ID            string // "<project>/<name>"
	ProjectName   string
	ProjectPath   string
	Name          string
	Kind          contract.CheckKind
	Argv          []string
	TimeoutS      int
	RemoteTrigger bool
	Hash          string
}

var (
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	projectRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	// shells are refused as the executable: `sh -c "<string>"` would turn a definition into a command-string runner.
	shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "csh": true, "tcsh": true, "ash": true, "busybox": true, "env": true, "sudo": true, "doas": true, "su": true, "xargs": true, "eval": true, "exec": true, "nohup": true, "nice": true, "time": true, "timeout": true, "watch": true}
)

// ConfigError collects every problem found so a bad configuration is reported in full and nothing is half-loaded.
type ConfigError struct{ Problems []string }

func (e *ConfigError) Error() string {
	return "checks: invalid configuration: " + strings.Join(e.Problems, "; ")
}

// Load validates the whole configuration and returns the definitions, or a *ConfigError and nothing.
func Load(projects []ProjectConfig) ([]Definition, error) {
	var defs []Definition
	var bad []string
	seenProject, seenID := map[string]bool{}, map[string]bool{}
	for _, p := range projects {
		label := fmt.Sprintf("project %q", p.Name)
		switch {
		case !projectRE.MatchString(p.Name):
			bad = append(bad, label+": name must be 1-64 characters of letters, digits, space, . _ -")
		case seenProject[p.Name]:
			bad = append(bad, label+": duplicate project name")
		}
		seenProject[p.Name] = true
		if !validPath(p.Path) {
			bad = append(bad, label+": path must be a clean absolute path")
		}
		for _, c := range p.Checks {
			cl := fmt.Sprintf("%s check %q", label, c.Name)
			d, problems := validateCheck(p, c)
			for _, pr := range problems {
				bad = append(bad, cl+": "+pr)
			}
			if len(problems) > 0 {
				continue
			}
			if seenID[d.ID] {
				bad = append(bad, cl+": duplicate check id "+d.ID)
				continue
			}
			seenID[d.ID] = true
			defs = append(defs, d)
		}
	}
	if len(defs) > MaxChecks {
		bad = append(bad, fmt.Sprintf("at most %d checks", MaxChecks))
	}
	if len(bad) > 0 {
		return nil, &ConfigError{Problems: bad}
	}
	return defs, nil
}

// ValidateOnly validates a configuration without loading it anywhere.
func ValidateOnly(projects []ProjectConfig) error {
	_, err := Load(projects)
	return err
}

func validPath(p string) bool {
	return p != "" && len(p) <= 4096 && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsRune(p, 0)
}

func validateCheck(p ProjectConfig, c CheckConfig) (Definition, []string) {
	var bad []string
	if !nameRE.MatchString(c.Name) {
		bad = append(bad, "name must be 1-64 characters of letters, digits, . _ - (no slash)")
	}
	kind := contract.CheckKind(c.Kind)
	if c.Kind == "" {
		kind = contract.CheckKindOther
	} else if !kind.Valid() {
		bad = append(bad, fmt.Sprintf("unknown kind %q", c.Kind))
	}
	if c.TimeoutS < 1 || c.TimeoutS > MaxTimeoutS {
		bad = append(bad, fmt.Sprintf("timeout_s must be between 1 and %d", MaxTimeoutS))
	}
	bad = append(bad, validateArgv(c.Argv)...)
	if len(bad) > 0 {
		return Definition{}, bad
	}
	remote := true
	if c.RemoteTrigger != nil {
		remote = *c.RemoteTrigger
	}
	d := Definition{ID: p.Name + "/" + c.Name, ProjectName: p.Name, ProjectPath: p.Path, Name: c.Name, Kind: kind, Argv: append([]string(nil), c.Argv...), TimeoutS: c.TimeoutS, RemoteTrigger: remote}
	d.Hash = hashOf(d)
	return d, nil
}

func validateArgv(argv []string) []string {
	var bad []string
	if len(argv) == 0 || argv[0] == "" {
		return []string{"argv must name an executable"}
	}
	if len(argv) > MaxArgs {
		bad = append(bad, fmt.Sprintf("argv has more than %d elements", MaxArgs))
	}
	for i, a := range argv {
		if len(a) > MaxArgBytes || strings.ContainsRune(a, 0) {
			bad = append(bad, fmt.Sprintf("argv[%d] is too long or contains NUL", i))
		}
	}
	exe := argv[0]
	switch {
	case strings.Contains(exe, "/") && !filepath.IsAbs(exe):
		bad = append(bad, "the executable must be a bare name (looked up in the login PATH) or an absolute path, not a relative path")
	case exe == "." || exe == "..":
		bad = append(bad, "the executable cannot be a directory reference")
	case filepath.IsAbs(exe) && filepath.Clean(exe) != exe:
		bad = append(bad, "the executable path must be clean (no .. or //)")
	case strings.ContainsAny(exe, " \t\n;&|<>$`\"'\\*?()[]{}!~#="):
		bad = append(bad, "the executable name contains shell metacharacters; argv is executed directly, never through a shell")
	}
	if shells[filepath.Base(exe)] {
		bad = append(bad, fmt.Sprintf("%q cannot be the executable: wrapping a command string in a shell is not allowed (point argv at a script instead)", filepath.Base(exe)))
	}
	return bad
}

func hashOf(d Definition) string {
	b, _ := json.Marshal(struct {
		ID, Path, Kind string
		Argv           []string
		T              int
		R              bool
	}{d.ID, d.ProjectPath, string(d.Kind), d.Argv, d.TimeoutS, d.RemoteTrigger})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ArgvJSON is the stored form of the argv.
func (d Definition) ArgvJSON() string { b, _ := json.Marshal(d.Argv); return string(b) }

// Errors the runner returns for requests that name something it will not run.
var (
	ErrUnknownCheck   = errors.New("checks: unknown check")
	ErrNotRemote      = errors.New("checks: this check cannot be triggered remotely")
	ErrBadTrigger     = errors.New("checks: trigger not allowed")
	ErrUnknownRun     = errors.New("checks: unknown run")
	ErrNotCancellable = errors.New("checks: the run already finished")
	ErrClosed         = errors.New("checks: runner is shut down")
)
