package darwin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tailscale candidates, in order. Only these fixed locations are ever executed: never a PATH lookup, never a name from
// configuration.
var tailscaleCandidates = []string{"/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"}

// standardControlHosts are Tailscale's own coordination servers. Vector is built for the standard control plane (spec §10).
var standardControlHosts = map[string]bool{"controlplane.tailscale.com": true, "login.tailscale.com": true}

// ErrServeConflict means something else already serves the root path of the HTTPS port; Vector will not replace it.
var ErrServeConflict = errors.New("tailscale: another service already uses https://<host>/ on port 443; Vector will not replace it")

// Tailscale wraps the tailscale CLI.
type Tailscale struct {
	Run Runner
	Bin string // "" = locate one of the fixed candidates
	// Candidates overrides the search list (tests).
	Candidates []string
	Timeout    time.Duration
}

// Locate returns the tailscale executable, or ErrNotFound.
func (t Tailscale) Locate() (string, error) {
	if t.Bin != "" {
		if err := ValidateExecutable(t.Bin); err != nil {
			return "", err
		}
		return t.Bin, nil
	}
	c := t.Candidates
	if c == nil {
		c = tailscaleCandidates
	}
	for _, p := range c {
		if ValidateExecutable(p) == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w: tailscale is not installed", ErrNotFound)
}

func (t Tailscale) run(ctx context.Context, bin string, args ...string) (Result, error) {
	r := t.Run
	if r == nil {
		r = ExecRunner{}
	}
	to := t.Timeout
	if to <= 0 {
		to = 4 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to) // the deadline holds even for a Runner that ignores Cmd.Timeout
	defer cancel()
	return r.Run(ctx, Cmd{Path: bin, Args: args, Timeout: to, MaxOut: 256 << 10})
}

// Info is everything the doctor and the health probe learn from one look at Tailscale.
type Info struct {
	Installed bool
	Bin       string
	Version   string

	DaemonReachable bool   // tailscaled answered `status --json`
	Backend         string // Running, Stopped, NeedsLogin, ...
	Connected       bool
	Tailnet         string // tailnet name (an account name, e.g. an email); display only
	Login           string // the signed-in user's login name: what `Tailscale-User-Login` carries
	DNSName         string // this node's MagicDNS name, no trailing dot
	MagicDNS        bool
	HTTPSCert       bool // this node's name is among the tailnet's certificate domains
	Warnings        []string

	ControlURL      string
	ControlChecked  bool
	ControlStandard bool

	ServeChecked bool
	ServeAny     bool // any serve configuration exists
	ServeOurs    bool // https :443 "/" proxies to Target
	ServeOther   string
	Funnel       bool // funnel is enabled for anything on this node
	Target       string

	ProbeErrors []string
}

// Level is the health the daemon reports for Tailscale.
type Level string

// Levels (spec §14).
const (
	LevelHealthy     Level = "healthy"
	LevelDegraded    Level = "degraded"
	LevelUnavailable Level = "unavailable"
)

// Assess turns Info into the health level and a short, fixed phrase. Tailscale trouble is never fatal to the daemon:
// this only labels it.
func (i Info) Assess() (Level, string) {
	switch {
	case !i.Installed:
		return LevelUnavailable, "tailscale is not installed"
	case !i.DaemonReachable:
		return LevelUnavailable, "the Tailscale service is not running or not reachable"
	case i.Funnel:
		return LevelUnavailable, "Funnel is on: the daemon must never be public"
	case i.ControlChecked && !i.ControlStandard:
		return LevelDegraded, "Tailscale uses a non-standard control server"
	case !i.Connected:
		return LevelDegraded, "Tailscale is not connected (" + i.Backend + ")"
	case !i.ServeChecked:
		return LevelDegraded, "could not read the Tailscale Serve configuration"
	case !i.ServeOurs:
		return LevelDegraded, "tailscale serve is not set up for Vector (run `vector install`)"
	case !i.HTTPSCert:
		return LevelDegraded, "HTTPS certificates are not available for this tailnet (enable HTTPS in the admin console)"
	}
	return LevelHealthy, ""
}

// Status looks at Tailscale. Every probe is bounded; a failing probe is recorded and the rest still run, so one
// failure never hides the others. target is the loopback URL Vector's listener serves (http://127.0.0.1:7317).
func (t Tailscale) Status(ctx context.Context, target string) Info {
	info := Info{Target: target}
	bin, err := t.Locate()
	if err != nil {
		return info
	}
	info.Installed, info.Bin = true, bin

	if r, err := t.run(ctx, bin, "status", "--json"); err != nil {
		info.ProbeErrors = append(info.ProbeErrors, "status: "+oneLine(err.Error()))
	} else if r.ExitCode != 0 {
		info.ProbeErrors = append(info.ProbeErrors, "status: "+oneLine(string(r.Stderr)+string(r.Stdout)))
	} else if st, err := parseStatus(r.Stdout); err != nil {
		info.ProbeErrors = append(info.ProbeErrors, "status: "+err.Error())
	} else {
		info.DaemonReachable = true
		info.Backend, info.Version = st.BackendState, st.Version
		info.Connected = st.BackendState == "Running"
		info.Tailnet = st.CurrentTailnet.Name
		info.MagicDNS = st.CurrentTailnet.MagicDNSEnabled
		info.DNSName = strings.TrimSuffix(st.Self.DNSName, ".")
		info.Login = st.User[strconv.FormatInt(st.Self.UserID, 10)].LoginName
		for _, d := range st.CertDomains {
			if info.DNSName != "" && strings.EqualFold(d, info.DNSName) {
				info.HTTPSCert = true
			}
		}
		for _, h := range st.Health {
			info.Warnings = append(info.Warnings, oneLine(h))
		}
	}
	if !info.DaemonReachable {
		return info
	}

	if r, err := t.run(ctx, bin, "debug", "prefs"); err == nil && r.ExitCode == 0 {
		var p struct{ ControlURL string }
		if json.Unmarshal(r.Stdout, &p) == nil && p.ControlURL != "" {
			info.ControlChecked, info.ControlURL = true, p.ControlURL
			info.ControlStandard = IsStandardControl(p.ControlURL)
		}
	} else {
		info.ProbeErrors = append(info.ProbeErrors, "prefs: unavailable")
	}

	if r, err := t.run(ctx, bin, "serve", "status", "--json"); err != nil {
		info.ProbeErrors = append(info.ProbeErrors, "serve: "+oneLine(err.Error()))
	} else if r.ExitCode != 0 {
		info.ProbeErrors = append(info.ProbeErrors, "serve: "+oneLine(string(r.Stderr)))
	} else if sc, err := ParseServe(r.Stdout); err != nil {
		info.ProbeErrors = append(info.ProbeErrors, "serve: "+err.Error())
	} else {
		info.ServeChecked = true
		info.ServeAny = sc.Any()
		info.ServeOurs, info.ServeOther = sc.Root(info.DNSName, target)
		info.Funnel = sc.FunnelOn()
	}
	return info
}

// IsStandardControl reports whether a ControlURL is Tailscale's own coordination server over https.
func IsStandardControl(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && u.Scheme == "https" && standardControlHosts[strings.ToLower(u.Hostname())] && (u.Port() == "" || u.Port() == "443")
}

type tsStatus struct {
	Version        string
	BackendState   string
	Health         []string
	CertDomains    []string
	CurrentTailnet struct {
		Name            string
		MagicDNSEnabled bool
	}
	Self struct {
		DNSName string
		UserID  int64
	}
	User map[string]struct{ LoginName string }
}

func parseStatus(b []byte) (tsStatus, error) {
	var s tsStatus
	if err := json.Unmarshal(b, &s); err != nil {
		return s, errors.New("unparseable output")
	}
	if s.BackendState == "" {
		return s, errors.New("no backend state in the output")
	}
	return s, nil
}

// ServeConfig is the part of `tailscale serve status --json` Vector reads.
type ServeConfig struct {
	TCP map[string]struct {
		HTTPS bool
		HTTP  bool
	}
	Web map[string]struct {
		Handlers map[string]struct {
			Proxy string
			Path  string
			Text  string
		}
	}
	AllowFunnel map[string]bool
}

// ParseServe parses the JSON. An empty object means no serve configuration.
func ParseServe(b []byte) (ServeConfig, error) {
	var c ServeConfig
	if len(strings.TrimSpace(string(b))) == 0 {
		return c, nil
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, errors.New("unparseable serve configuration")
	}
	return c, nil
}

// Any reports whether anything is served at all.
func (c ServeConfig) Any() bool { return len(c.TCP) > 0 || len(c.Web) > 0 }

// FunnelOn reports whether any serve entry is exposed to the internet.
func (c ServeConfig) FunnelOn() bool {
	for _, on := range c.AllowFunnel {
		if on {
			return true
		}
	}
	return false
}

// Root reports whether https://<dns>:443/ proxies exactly to target, and otherwise what is there instead.
func (c ServeConfig) Root(dns, target string) (ours bool, other string) {
	if dns == "" {
		return false, ""
	}
	w, ok := c.Web[dns+":443"]
	if !ok {
		return false, ""
	}
	h, ok := w.Handlers["/"]
	if !ok {
		return false, ""
	}
	if h.Proxy != "" && sameTarget(h.Proxy, target) && c.TCP["443"].HTTPS {
		return true, ""
	}
	switch {
	case h.Proxy != "":
		return false, "proxy " + h.Proxy
	case h.Path != "":
		return false, "a directory"
	default:
		return false, "static content"
	}
}

func sameTarget(a, b string) bool {
	na, nb := normTarget(a), normTarget(b)
	return na != "" && na == nb
}

func normTarget(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" {
		return ""
	}
	host := u.Hostname()
	if host == "localhost" {
		host = "127.0.0.1"
	}
	return u.Scheme + "://" + net.JoinHostPort(host, u.Port()) + strings.TrimSuffix(u.Path, "/")
}

// ValidateTarget accepts only Vector's own loopback HTTP listener as a serve target.
func ValidateTarget(target string) error {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil {
		return fmt.Errorf("tailscale: %q is not a plain http://127.0.0.1:<port> target", target)
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() || u.Port() == "" {
		return fmt.Errorf("tailscale: serve target must be a loopback address with a port, not %q", target)
	}
	return nil
}

// EnsureServe makes `tailscale serve --bg --https=443 <target>` true. It is idempotent, touches only the root of port
// 443, refuses to replace a different handler there, and verifies afterwards that Funnel is still off.
func (t Tailscale) EnsureServe(ctx context.Context, target string) (changed bool, err error) {
	if err := ValidateTarget(target); err != nil {
		return false, err
	}
	info := t.Status(ctx, target)
	switch {
	case !info.Installed:
		return false, errors.New("tailscale is not installed")
	case !info.DaemonReachable:
		return false, errors.New("the Tailscale service is not running")
	case !info.Connected:
		return false, fmt.Errorf("Tailscale is not connected (%s); log in or connect, then retry", info.Backend)
	case !info.ControlStandard && info.ControlChecked:
		return false, errors.New("Tailscale uses a non-standard control server; Vector will not configure Serve on it")
	case info.Funnel:
		return false, errors.New("funnel is enabled on this node; disable it (`tailscale funnel reset`) — Vector must never be public")
	case !info.ServeChecked:
		return false, errors.New("could not read the current Serve configuration")
	case info.ServeOurs:
		return false, nil
	case info.ServeOther != "":
		return false, fmt.Errorf("%w (currently: %s)", ErrServeConflict, info.ServeOther)
	}
	r, err := t.run(ctx, info.Bin, "serve", "--bg", "--https=443", "--yes", target)
	if err != nil {
		return false, err
	}
	if r.ExitCode != 0 {
		return false, fmt.Errorf("tailscale serve failed: %s", oneLine(string(r.Stderr)+string(r.Stdout)))
	}
	after := t.Status(ctx, target)
	if after.Funnel {
		return true, errors.New("funnel is on after configuring Serve; refusing to continue")
	}
	if !after.ServeOurs {
		return true, errors.New("tailscale serve reported success but the configuration is not in place")
	}
	return true, nil
}

// RemoveServe turns off Vector's route (and only that): https :443 "/" when it proxies to target. A route that is not
// Vector's is left alone.
func (t Tailscale) RemoveServe(ctx context.Context, target string) (removed bool, err error) {
	if err := ValidateTarget(target); err != nil {
		return false, err
	}
	info := t.Status(ctx, target)
	if !info.Installed || !info.DaemonReachable || !info.ServeChecked || !info.ServeOurs {
		return false, nil
	}
	r, err := t.run(ctx, info.Bin, "serve", "--https=443", "off")
	if err != nil {
		return false, err
	}
	if r.ExitCode != 0 {
		return false, fmt.Errorf("tailscale serve off failed: %s", oneLine(string(r.Stderr)+string(r.Stdout)))
	}
	return true, nil
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// Probe wraps Status with a short cache, so /health polling never forks a process per request.
type Probe struct {
	T      Tailscale
	Target func() string
	TTL    time.Duration
	Now    func() time.Time

	mu   sync.Mutex
	at   time.Time
	last Info
}

// Info returns a recent Info.
func (p *Probe) Info(ctx context.Context) Info {
	ttl := p.TTL
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.at.IsZero() && now().Sub(p.at) < ttl {
		return p.last
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	p.last = p.T.Status(cctx, p.Target())
	p.at = now()
	return p.last
}
