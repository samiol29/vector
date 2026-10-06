package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/samiol29/vector/internal/contract"
)

// Settings is the api.SettingsStore: config.toml supplies the values, and the two things the phone may change
// (PUT /settings/notifications, PUT /settings/privacy) are kept in a small overlay file next to the database. The
// overlay survives reloads and restarts, never touches config.toml, and is validated again when loaded.
type Settings struct {
	mgr  *Manager
	path string

	mu sync.RWMutex
	ov overlay
	// LoadErr is why an existing overlay was ignored (corrupt or out of range), for health.
	LoadErr string
}

type overlay struct {
	Notifications *contract.NotificationSettings `json:"notifications,omitempty"`
	Privacy       *contract.PrivacySettings      `json:"privacy,omitempty"`
}

// NewSettings loads the overlay if present.
func NewSettings(mgr *Manager, path string) *Settings {
	s := &Settings{mgr: mgr, path: path}
	b, err := os.ReadFile(path)
	if err != nil {
		return s
	}
	var o overlay
	if err := json.Unmarshal(b, &o); err != nil {
		s.LoadErr = "settings overlay ignored: not valid JSON"
		return s
	}
	if o.Notifications != nil && validNotifications(*o.Notifications) != nil {
		o.Notifications, s.LoadErr = nil, "settings overlay: notification settings ignored (out of range)"
	}
	if o.Privacy != nil && validPrivacy(*o.Privacy) != nil {
		o.Privacy, s.LoadErr = nil, "settings overlay: privacy settings ignored (out of range)"
	}
	s.ov = o
	return s
}

func validNotifications(n contract.NotificationSettings) error {
	if n.TurnCompletedMinSeconds < 0 || n.TurnCompletedMinSeconds > 86400 {
		return errors.New("turn_completed_min_seconds")
	}
	if n.QuietHours != nil && *n.QuietHours != "" && !quietRE.MatchString(*n.QuietHours) {
		return errors.New("quiet_hours")
	}
	return nil
}

func validPrivacy(p contract.PrivacySettings) error {
	if p.PromptPreviewChars < 0 || p.PromptPreviewChars > 500 || p.TurnPreviewChars < 0 || p.TurnPreviewChars > 500 || p.RetentionEventsDays < 1 || p.RetentionEventsDays > 365 || !p.LiveActivityLabels.Valid() {
		return errors.New("privacy")
	}
	return nil
}

var allKinds = []string{"permission_needed", "permission_resolved", "turn_completed", "turn_failed", "session_lost", "check_failed", "daemon_crash"}

// View implements api.SettingsStore: the effective settings.
func (s *Settings) View() contract.SettingsView {
	c := s.mgr.Current()
	if c == nil {
		return contract.SettingsView{}
	}
	s.mu.RLock()
	ov := s.ov
	s.mu.RUnlock()
	kinds := make(map[string]bool, len(allKinds))
	for _, k := range allKinds {
		kinds[k] = true
	}
	n := contract.NotificationSettings{TurnCompletedMinSeconds: *c.Notifications.TurnCompletedMinSeconds, QuietHoursAllowPermissions: c.QuietAllowsPermissions(),
		LockScreenRedact: c.Notifications.LockScreenRedact, LiveActivityEnabled: c.LiveActivityEnabled(), Kinds: kinds, QuietHours: c.Notifications.QuietHours}
	if ov.Notifications != nil {
		n = *ov.Notifications
		n.Kinds = map[string]bool{}
		for k, v := range kinds {
			n.Kinds[k] = v
		}
		for k, v := range ov.Notifications.Kinds {
			n.Kinds[k] = v
		}
	}
	p := contract.PrivacySettings{PromptPreviewChars: *c.Privacy.PromptPreviewChars, TurnPreviewChars: *c.Privacy.TurnPreviewChars,
		LiveActivityLabels: contract.LabelMode(c.Privacy.LiveActivityLabels), RetentionEventsDays: c.Privacy.RetentionEventsDays}
	if ov.Privacy != nil {
		p = *ov.Privacy
	}
	nr := append([]string{}, c.Approval.NeverRemote...)
	return contract.SettingsView{Notifications: n, Privacy: p, Approval: contract.ApprovalPolicyView{HoldSeconds: c.Approval.HoldSeconds, HoldSecondsMax: c.Approval.HoldSecondsMax,
		PresenceIdleSeconds: c.Approval.PresenceIdleSeconds, NeverRemote: nr}}
}

// PutNotifications implements api.SettingsStore.
func (s *Settings) PutNotifications(n contract.NotificationSettings) error {
	if err := validNotifications(n); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return s.save(func(o *overlay) { o.Notifications = &n })
}

// PutPrivacy implements api.SettingsStore.
func (s *Settings) PutPrivacy(p contract.PrivacySettings) error {
	if err := validPrivacy(p); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return s.save(func(o *overlay) { o.Privacy = &p })
}

func (s *Settings) save(mod func(*overlay)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.ov
	mod(&next)
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".settings-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	s.ov = next
	return nil
}
