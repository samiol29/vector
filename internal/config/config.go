// Package config is Vector's configuration (spec §18.1, §18.2): decoding `config.toml`, validating it as one object, and
// reloading it atomically. The Mac owns this file; no API route writes it (the phone's own settings live in settings.go
// and are layered on top).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/contract"
)

// Config mirrors §18.1 exactly. Unknown keys are an error: a typo must not silently become a default.
type Config struct {
	OwnerLogin string `toml:"owner_login"`
	Listen     string `toml:"listen"`
	PublicHost string `toml:"public_host"`
	MacLabel   string `toml:"mac_label"`

	Approval      Approval      `toml:"approval"`
	APNs          *APNs         `toml:"apns"` // optional: absent on the free Personal Team, which is a normal state
	Notifications Notifications `toml:"notifications"`
	LiveActivity  LiveActivity  `toml:"live_activity"`
	Privacy       Privacy       `toml:"privacy"`
	Projects      []Project     `toml:"project"`
}

// Approval is `[approval]`.
type Approval struct {
	HoldSeconds         int      `toml:"hold_seconds"`
	HoldSecondsMax      int      `toml:"hold_seconds_max"`
	PresenceIdleSeconds int      `toml:"presence_idle_seconds"`
	PresenceMarker      string   `toml:"presence_marker"`
	NeverRemote         []string `toml:"never_remote"`
	neverRemoteSet      bool
}

// APNs is `[apns]`; the .p8 itself lives in the Keychain, never here.
type APNs struct {
	TeamID          string `toml:"team_id"`
	BundleID        string `toml:"bundle_id"`
	ProductionKeyID string `toml:"production_key_id"`
	SandboxKeyID    string `toml:"sandbox_key_id"`
}

// Notifications is `[notifications]`.
type Notifications struct {
	TurnCompletedMinSeconds    *int    `toml:"turn_completed_min_seconds"`
	QuietHours                 *string `toml:"quiet_hours"`
	QuietHoursAllowPermissions *bool   `toml:"quiet_hours_allow_permissions"`
	LockScreenRedact           bool    `toml:"lock_screen_redact"`
}

// LiveActivity is `[live_activity]`.
type LiveActivity struct {
	Enabled            *bool `toml:"enabled"`
	MinUpdateIntervalS int   `toml:"min_update_interval_seconds"`
	HeartbeatS         int   `toml:"heartbeat_seconds"`
	StaleAfterS        int   `toml:"stale_after_seconds"`
	EndAfterIdleS      int   `toml:"end_after_idle_seconds"`
	EndAfterPresenceS  int   `toml:"end_after_presence_seconds"`
}

// Privacy is `[privacy]`.
type Privacy struct {
	PromptPreviewChars  *int   `toml:"prompt_preview_chars"`
	TurnPreviewChars    *int   `toml:"turn_preview_chars"`
	LiveActivityLabels  string `toml:"live_activity_labels"`
	RetentionEventsDays int    `toml:"retention_events_days"`
}

// Project is one `[[project]]`; Checks is `[[project.check]]`.
type Project struct {
	Path       string  `toml:"path"`
	Name       string  `toml:"name"`
	Alias      string  `toml:"alias"`
	PRTracking bool    `toml:"pr_tracking"`
	Checks     []Check `toml:"check"`
}

// Check is one `[[project.check]]`.
type Check struct {
	Name          string   `toml:"name"`
	Kind          string   `toml:"kind"`
	Argv          []string `toml:"argv"`
	TimeoutS      int      `toml:"timeout_s"`
	RemoteTrigger *bool    `toml:"remote_trigger"`
}

// Defaults are the values of §18.1's example file for keys that are absent.
const (
	DefaultListen = "127.0.0.1:7317"
)

// Problem is one thing wrong with a configuration.
type Problem struct{ Field, Msg string }

// Error lists every problem found; a configuration with any is never applied.
type Error struct{ Problems []Problem }

func (e *Error) Error() string {
	parts := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		parts[i] = p.Field + ": " + p.Msg
	}
	return "config: invalid: " + strings.Join(parts, "; ")
}

// Parse decodes and validates TOML. home is used to expand `~`. Nothing is returned unless the whole file is valid.
func Parse(data []byte, home string) (*Config, error) {
	var c Config
	md, err := toml.NewDecoder(bytes.NewReader(data)).Decode(&c)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		keys := make([]string, len(u))
		for i, k := range u {
			keys[i] = k.String()
		}
		sort.Strings(keys)
		return nil, &Error{Problems: []Problem{{"file", "unknown keys: " + strings.Join(keys, ", ")}}}
	}
	c.Approval.neverRemoteSet = md.IsDefined("approval", "never_remote")
	// a key that is present with the value 0 is a mistake for these; absent means "use the default"
	var zero []Problem
	for _, z := range []struct {
		k []string
		v int
	}{{[]string{"approval", "hold_seconds"}, c.Approval.HoldSeconds}, {[]string{"approval", "hold_seconds_max"}, c.Approval.HoldSecondsMax},
		{[]string{"approval", "presence_idle_seconds"}, c.Approval.PresenceIdleSeconds}, {[]string{"live_activity", "min_update_interval_seconds"}, c.LiveActivity.MinUpdateIntervalS},
		{[]string{"live_activity", "heartbeat_seconds"}, c.LiveActivity.HeartbeatS}, {[]string{"live_activity", "stale_after_seconds"}, c.LiveActivity.StaleAfterS},
		{[]string{"live_activity", "end_after_idle_seconds"}, c.LiveActivity.EndAfterIdleS}, {[]string{"live_activity", "end_after_presence_seconds"}, c.LiveActivity.EndAfterPresenceS},
		{[]string{"privacy", "retention_events_days"}, c.Privacy.RetentionEventsDays}} {
		if z.v == 0 && md.IsDefined(z.k...) {
			zero = append(zero, Problem{strings.Join(z.k, "."), "must not be 0"})
		}
	}
	c.applyDefaults(home)
	if err := c.Validate(); err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			ce.Problems = append(zero, ce.Problems...)
		}
		return nil, err
	}
	if len(zero) > 0 {
		return nil, &Error{Problems: zero}
	}
	return &c, nil
}

// Load reads and parses a file.
func Load(path, home string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(b) > 1<<20 {
		return nil, &Error{Problems: []Problem{{"file", "larger than 1 MiB"}}}
	}
	return Parse(b, home)
}

func expand(p, home string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if u, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(u, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

func (c *Config) applyDefaults(home string) {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	a := &c.Approval
	if a.HoldSeconds == 0 {
		a.HoldSeconds = 60
	}
	if a.HoldSecondsMax == 0 {
		a.HoldSecondsMax = 120
	}
	if a.PresenceIdleSeconds == 0 {
		a.PresenceIdleSeconds = 90
	}
	if a.PresenceMarker == "" {
		a.PresenceMarker = "~/.vector-present"
	}
	a.PresenceMarker = expand(a.PresenceMarker, home)
	if !a.neverRemoteSet {
		a.NeverRemote = []string{"Bash(git push *)", "Bash(sudo *)"}
	}
	n := &c.Notifications
	if n.TurnCompletedMinSeconds == nil {
		v := 120
		n.TurnCompletedMinSeconds = &v
	}
	if n.QuietHoursAllowPermissions == nil {
		t := true
		n.QuietHoursAllowPermissions = &t
	}
	l := &c.LiveActivity
	if l.Enabled == nil {
		t := true
		l.Enabled = &t
	}
	for _, d := range []struct {
		v *int
		d int
	}{{&l.MinUpdateIntervalS, 30}, {&l.HeartbeatS, 300}, {&l.StaleAfterS, 360}, {&l.EndAfterIdleS, 600}, {&l.EndAfterPresenceS, 300}} {
		if *d.v == 0 {
			*d.v = d.d
		}
	}
	p := &c.Privacy
	if p.PromptPreviewChars == nil {
		z := 0
		p.PromptPreviewChars = &z
	}
	if p.TurnPreviewChars == nil {
		v := 200
		p.TurnPreviewChars = &v
	}
	if p.LiveActivityLabels == "" {
		p.LiveActivityLabels = "name"
	}
	if p.RetentionEventsDays == 0 {
		p.RetentionEventsDays = 30
	}
	for i := range c.Projects {
		c.Projects[i].Path = filepath.Clean(expand(c.Projects[i].Path, home))
		if c.Projects[i].Name == "" {
			c.Projects[i].Name = filepath.Base(c.Projects[i].Path)
		}
	}
}

var (
	teamIDRE = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	keyIDRE  = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	bundleRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
	hostRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	quietRE  = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]$`)
)

// Validate checks the whole configuration and reports every problem.
func (c *Config) Validate() error {
	var ps []Problem
	bad := func(field, format string, a ...any) { ps = append(ps, Problem{field, fmt.Sprintf(format, a...)}) }

	if c.OwnerLogin == "" {
		bad("owner_login", "required (it must equal the Tailscale-User-Login the daemon trusts)")
	} else if len(c.OwnerLogin) > 254 || strings.ContainsAny(c.OwnerLogin, " \t\r\n\x00") {
		bad("owner_login", "not a valid login")
	}
	if err := ValidateListen(c.Listen); err != nil {
		bad("listen", "%v", err)
	}
	if c.PublicHost != "" && (len(c.PublicHost) > 253 || !hostRE.MatchString(c.PublicHost)) {
		bad("public_host", "not a valid host name")
	}
	if len(c.MacLabel) > 64 || strings.ContainsAny(c.MacLabel, "\x00\r\n") {
		bad("mac_label", "at most 64 characters, one line")
	}

	a := c.Approval
	switch {
	case a.HoldSeconds < 1 || a.HoldSeconds > 120:
		bad("approval.hold_seconds", "must be between 1 and 120")
	case a.HoldSecondsMax < a.HoldSeconds || a.HoldSecondsMax > 120:
		bad("approval.hold_seconds_max", "must be between hold_seconds and 120")
	}
	if a.PresenceIdleSeconds < 5 || a.PresenceIdleSeconds > 3600 {
		bad("approval.presence_idle_seconds", "must be between 5 and 3600")
	}
	if a.PresenceMarker != "" && (!filepath.IsAbs(a.PresenceMarker) || strings.ContainsRune(a.PresenceMarker, 0)) {
		bad("approval.presence_marker", "must be an absolute path (or start with ~/)")
	}
	if len(a.NeverRemote) > 64 {
		bad("approval.never_remote", "at most 64 patterns")
	}
	for i, p := range a.NeverRemote {
		if strings.TrimSpace(p) == "" || len(p) > 200 || strings.ContainsAny(p, "\x00\n") {
			bad(fmt.Sprintf("approval.never_remote[%d]", i), "empty, too long, or multi-line")
		}
	}

	if ap := c.APNs; ap != nil {
		if !teamIDRE.MatchString(ap.TeamID) {
			bad("apns.team_id", "must be the 10-character Apple Team ID")
		}
		if len(ap.BundleID) > 155 || !bundleRE.MatchString(ap.BundleID) {
			bad("apns.bundle_id", "must be a reverse-DNS bundle identifier")
		}
		if ap.ProductionKeyID == "" && ap.SandboxKeyID == "" {
			bad("apns", "at least one of production_key_id or sandbox_key_id is required")
		}
		for f, v := range map[string]string{"apns.production_key_id": ap.ProductionKeyID, "apns.sandbox_key_id": ap.SandboxKeyID} {
			if v != "" && !keyIDRE.MatchString(v) {
				bad(f, "must be the 10-character Key ID")
			}
		}
	}

	n := c.Notifications
	if *n.TurnCompletedMinSeconds < 0 || *n.TurnCompletedMinSeconds > 86400 {
		bad("notifications.turn_completed_min_seconds", "must be between 0 and 86400")
	}
	if n.QuietHours != nil && *n.QuietHours != "" && !quietRE.MatchString(*n.QuietHours) {
		bad("notifications.quiet_hours", "must look like 00:30-07:30")
	} else if n.QuietHours != nil && *n.QuietHours != "" && (*n.QuietHours)[:5] == (*n.QuietHours)[6:] {
		bad("notifications.quiet_hours", "start and end must differ")
	}

	l := c.LiveActivity
	rng := func(field string, v, lo, hi int) {
		if v < lo || v > hi {
			bad(field, "must be between %d and %d", lo, hi)
		}
	}
	rng("live_activity.min_update_interval_seconds", l.MinUpdateIntervalS, 5, 3600)
	rng("live_activity.heartbeat_seconds", l.HeartbeatS, 30, 3600)
	rng("live_activity.stale_after_seconds", l.StaleAfterS, 60, 7200)
	rng("live_activity.end_after_idle_seconds", l.EndAfterIdleS, 30, 86400)
	rng("live_activity.end_after_presence_seconds", l.EndAfterPresenceS, 30, 86400)
	if l.StaleAfterS <= l.HeartbeatS {
		bad("live_activity.stale_after_seconds", "must exceed heartbeat_seconds, or a healthy Mac would look stale")
	}

	p := c.Privacy
	rng("privacy.prompt_preview_chars", *p.PromptPreviewChars, 0, 500)
	rng("privacy.turn_preview_chars", *p.TurnPreviewChars, 0, 500)
	rng("privacy.retention_events_days", p.RetentionEventsDays, 1, 365)
	if !contract.LabelMode(p.LiveActivityLabels).Valid() {
		bad("privacy.live_activity_labels", "must be name, alias or none")
	}

	paths, names := map[string]bool{}, map[string]bool{}
	for i, pr := range c.Projects {
		f := fmt.Sprintf("project[%d]", i)
		if !filepath.IsAbs(pr.Path) {
			bad(f+".path", "must be an absolute path (or start with ~/)")
		} else if paths[pr.Path] {
			bad(f+".path", "duplicate project path %s", pr.Path)
		}
		paths[pr.Path] = true
		if names[pr.Name] {
			bad(f+".name", "duplicate project name %q", pr.Name)
		}
		names[pr.Name] = true
		if len(pr.Alias) > 40 || strings.ContainsAny(pr.Alias, "\x00\r\n") {
			bad(f+".alias", "at most 40 characters, one line")
		}
	}
	if err := checks.ValidateOnly(c.CheckProjects()); err != nil {
		var ce *checks.ConfigError
		if errors.As(err, &ce) {
			for _, m := range ce.Problems {
				bad("checks", "%s", m)
			}
		} else {
			bad("checks", "%v", err)
		}
	}
	if len(ps) > 0 {
		return &Error{Problems: ps}
	}
	return nil
}

// ValidateListen requires a loopback host:port (§11.2: the daemon is never reachable except through tailscale serve).
func ValidateListen(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("must be host:port (%w)", err)
	}
	a, err := netip.ParseAddr(host)
	if err != nil || !a.IsLoopback() {
		return fmt.Errorf("must be a loopback address such as 127.0.0.1, not %q: the daemon is reached only through `tailscale serve`", host)
	}
	if n := portNumber(port); n < 0 || n > 65535 { // 0 asks the OS for a free port (tests, the dev simulator)
		return fmt.Errorf("port %q out of range", port)
	}
	return nil
}

func portNumber(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' || n > 65535 {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	if s == "" {
		return -1
	}
	return n
}

// CheckProjects is the configuration in the form the check runner takes.
func (c *Config) CheckProjects() []checks.ProjectConfig {
	out := make([]checks.ProjectConfig, 0, len(c.Projects))
	for _, p := range c.Projects {
		pc := checks.ProjectConfig{Path: p.Path, Name: p.Name, PRTracking: p.PRTracking}
		for _, ck := range p.Checks {
			pc.Checks = append(pc.Checks, checks.CheckConfig{Name: ck.Name, Kind: ck.Kind, Argv: ck.Argv, TimeoutS: ck.TimeoutS, RemoteTrigger: ck.RemoteTrigger})
		}
		out = append(out, pc)
	}
	return out
}

// ProjectNames maps repository/project path to its configured name (gitc.Config.ProjectNames).
func (c *Config) ProjectNames() map[string]string {
	m := make(map[string]string, len(c.Projects))
	for _, p := range c.Projects {
		m[p.Path] = p.Name
	}
	return m
}

// Aliases maps project name to alias (live_activity_labels = "alias").
func (c *Config) Aliases() map[string]string {
	m := map[string]string{}
	for _, p := range c.Projects {
		if p.Alias != "" {
			m[p.Name] = p.Alias
		}
	}
	return m
}

// LiveActivityEnabled reports `[live_activity] enabled`.
func (c *Config) LiveActivityEnabled() bool {
	return c.LiveActivity.Enabled == nil || *c.LiveActivity.Enabled
}

// QuietAllowsPermissions reports quiet_hours_allow_permissions.
func (c *Config) QuietAllowsPermissions() bool {
	return c.Notifications.QuietHoursAllowPermissions == nil || *c.Notifications.QuietHoursAllowPermissions
}

// RestartRequired lists the keys that differ between two configurations and only take effect after a restart.
func RestartRequired(old, next *Config) []string {
	var out []string
	if old.Listen != next.Listen {
		out = append(out, "listen")
	}
	if (old.APNs == nil) != (next.APNs == nil) || (old.APNs != nil && *old.APNs != *next.APNs) {
		out = append(out, "apns")
	}
	return out
}
