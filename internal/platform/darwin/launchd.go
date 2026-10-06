package darwin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// LaunchdLabel is the LaunchAgent's label and the stem of its plist (spec §18.3).
const LaunchdLabel = "dev.vector.daemon"

// LaunchdPATH is the PATH the daemon runs with under launchd (spec §18.3). It carries no secret.
const LaunchdPATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"

// PlistParams are the only inputs of the generated LaunchAgent.
type PlistParams struct {
	Binary string // absolute path of the vector executable
	LogDir string // ~/Library/Logs/Vector
	Home   string // set as VECTOR_HOME only when it differs from the default data directory ("" = default)
	Config string // set as VECTOR_CONFIG only when the config lives outside the data directory ("" = default)
}

// Plist renders the LaunchAgent property list. ProgramArguments is a direct exec of `<binary> daemon`: no shell.
func Plist(p PlistParams) ([]byte, error) {
	if err := validAbs(p.Binary); err != nil {
		return nil, fmt.Errorf("binary: %w", err)
	}
	if err := validAbs(p.LogDir); err != nil {
		return nil, fmt.Errorf("log dir: %w", err)
	}
	for name, v := range map[string]string{"home": p.Home, "config": p.Config} {
		if v != "" {
			if err := validAbs(v); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
`)
	kv := func(k, v string) { fmt.Fprintf(&b, "\t<key>%s</key>\n\t%s\n", esc(k), v) }
	str := func(s string) string { return "<string>" + esc(s) + "</string>" }
	kv("Label", str(LaunchdLabel))
	kv("ProgramArguments", "<array>\n\t\t"+str(p.Binary)+"\n\t\t"+str("daemon")+"\n\t</array>")
	kv("RunAtLoad", "<true/>")
	kv("KeepAlive", "<true/>")
	kv("ThrottleInterval", "<integer>5</integer>")
	kv("ProcessType", str("Background"))
	kv("StandardOutPath", str(filepath.Join(p.LogDir, "daemon.out.log")))
	kv("StandardErrorPath", str(filepath.Join(p.LogDir, "daemon.err.log")))
	env := "<dict>\n\t\t<key>PATH</key>\n\t\t" + str(LaunchdPATH)
	if p.Home != "" {
		env += "\n\t\t<key>VECTOR_HOME</key>\n\t\t" + str(p.Home)
	}
	if p.Config != "" {
		env += "\n\t\t<key>VECTOR_CONFIG</key>\n\t\t" + str(p.Config)
	}
	env += "\n\t</dict>"
	kv("EnvironmentVariables", env)
	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes(), nil
}

func validAbs(p string) error {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("%q is not a clean absolute path", p)
	}
	return nil
}

func esc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// Launchd drives launchctl for one user's GUI domain.
type Launchd struct {
	Run Runner
	UID int
}

// NewLaunchd returns a controller for the current user.
func NewLaunchd(r Runner) Launchd {
	if r == nil {
		r = ExecRunner{}
	}
	return Launchd{Run: r, UID: os.Getuid()}
}

func (l Launchd) domain() string  { return "gui/" + strconv.Itoa(l.UID) }
func (l Launchd) service() string { return l.domain() + "/" + LaunchdLabel }

func (l Launchd) ctl(ctx context.Context, args ...string) (Result, error) {
	return l.Run.Run(ctx, Cmd{Path: LaunchctlPath, Args: args, MaxOut: 64 << 10})
}

// State is what launchd reports for the job.
type State struct {
	Loaded  bool
	Running bool
	PID     int
	State   string // launchd's own word (running, waiting, ...)
	Path    string // the plist the loaded job came from
}

// Print reports the job. A job that is not loaded is not an error.
func (l Launchd) Print(ctx context.Context) (State, error) {
	r, err := l.ctl(ctx, "print", l.service())
	if err != nil {
		return State{}, err
	}
	if r.ExitCode != 0 {
		// 113 = "Could not find service"; other codes mean launchd itself is unhappy
		if r.ExitCode == 113 || bytes.Contains(r.Stderr, []byte("Could not find service")) {
			return State{}, nil
		}
		return State{}, fmt.Errorf("launchctl print: exit %d: %s", r.ExitCode, firstLine(r.Stderr))
	}
	st := State{Loaded: true}
	for _, ln := range strings.Split(string(r.Stdout), "\n") {
		ln = strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(ln, "state = ") && st.State == "":
			st.State = strings.TrimPrefix(ln, "state = ")
			st.Running = st.State == "running"
		case strings.HasPrefix(ln, "pid = ") && st.PID == 0:
			st.PID, _ = strconv.Atoi(strings.TrimPrefix(ln, "pid = "))
		case strings.HasPrefix(ln, "path = ") && st.Path == "":
			st.Path = strings.TrimPrefix(ln, "path = ")
		}
	}
	return st, nil
}

// Bootstrap loads the plist into the GUI domain. Loading an already loaded job is a no-op, so install is idempotent.
func (l Launchd) Bootstrap(ctx context.Context, plist string) error {
	if st, err := l.Print(ctx); err != nil {
		return err
	} else if st.Loaded {
		return nil
	}
	r, err := l.ctl(ctx, "bootstrap", l.domain(), plist)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		return fmt.Errorf("launchctl bootstrap: exit %d: %s", r.ExitCode, firstLine(r.Stderr))
	}
	return nil
}

// Bootout unloads the job (stopping the daemon, which shuts down gracefully on SIGTERM). Not loaded is not an error.
func (l Launchd) Bootout(ctx context.Context) error {
	if st, err := l.Print(ctx); err != nil {
		return err
	} else if !st.Loaded {
		return nil
	}
	r, err := l.ctl(ctx, "bootout", l.service())
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		// the job can disappear between print and bootout
		if st, perr := l.Print(ctx); perr == nil && !st.Loaded {
			return nil
		}
		return fmt.Errorf("launchctl bootout: exit %d: %s", r.ExitCode, firstLine(r.Stderr))
	}
	return nil
}

// Kickstart restarts the job (`launchctl kickstart -k`), starting it if it is not running.
func (l Launchd) Kickstart(ctx context.Context) error {
	r, err := l.ctl(ctx, "kickstart", "-k", l.service())
	if err != nil {
		return err
	}
	if r.ExitCode != 0 {
		return fmt.Errorf("launchctl kickstart: exit %d: %s", r.ExitCode, firstLine(r.Stderr))
	}
	return nil
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// ErrPlistForeign means a file at the plist path is not Vector's.
var ErrPlistForeign = errors.New("darwin: the file at the LaunchAgent path is not a Vector LaunchAgent")

// WritePlist writes the LaunchAgent atomically (0644, as launchd requires of user agents) and reports whether the
// content changed. It refuses to overwrite a file whose Label is not Vector's.
func WritePlist(path string, content []byte) (changed bool, err error) {
	if old, rerr := os.ReadFile(path); rerr == nil { //nolint:gosec // path is the fixed LaunchAgents/dev.vector.daemon.plist computed by the caller
		if bytes.Equal(old, content) {
			return false, nil
		}
		if !bytes.Contains(old, []byte("<string>"+LaunchdLabel+"</string>")) {
			return false, ErrPlistForeign
		}
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return false, rerr
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // ~/Library/LaunchAgents is a normal 0755 directory
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vector-plist-*")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(0o644); err != nil { //nolint:gosec // launchd requires user LaunchAgent plists not to be group/world writable; 0644 is the convention
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), path)
}

// RemovePlist deletes the LaunchAgent file only if it is Vector's. Absent is not an error.
func RemovePlist(path string) (removed bool, err error) {
	old, err := os.ReadFile(path) //nolint:gosec // see WritePlist
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !bytes.Contains(old, []byte("<string>"+LaunchdLabel+"</string>")) {
		return false, ErrPlistForeign
	}
	if err := os.Remove(path); err != nil {
		return false, err
	}
	return true, nil
}
