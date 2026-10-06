package api

import (
	"strings"
	"sync"

	"github.com/samiol29/vector/internal/contract"
)

// MemorySettings is an in-process SettingsStore seeded with the §18.1 defaults.
type MemorySettings struct {
	mu   sync.RWMutex
	view contract.SettingsView
}

// NewMemorySettings returns a store holding the defaults of config.toml (§18.1).
func NewMemorySettings() *MemorySettings {
	return &MemorySettings{view: contract.SettingsView{
		Notifications: contract.NotificationSettings{TurnCompletedMinSeconds: 120, QuietHoursAllowPermissions: true, LiveActivityEnabled: true,
			Kinds: map[string]bool{"permission_needed": true, "permission_resolved": true, "turn_completed": true, "turn_failed": true, "session_lost": true, "check_failed": true, "daemon_crash": true}},
		Privacy:  contract.PrivacySettings{PromptPreviewChars: 0, TurnPreviewChars: 200, LiveActivityLabels: contract.LabelModeName, RetentionEventsDays: 30},
		Approval: contract.ApprovalPolicyView{HoldSeconds: 60, HoldSecondsMax: 120, PresenceIdleSeconds: 90, NeverRemote: []string{}},
	}}
}

// SetApproval replaces the read-only approval block (the config loader owns it).
func (m *MemorySettings) SetApproval(a contract.ApprovalPolicyView) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.NeverRemote == nil {
		a.NeverRemote = []string{}
	}
	m.view.Approval = a
}

func (m *MemorySettings) View() contract.SettingsView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v := m.view
	v.Notifications.Kinds = cloneKinds(v.Notifications.Kinds)
	v.Approval.NeverRemote = append([]string{}, v.Approval.NeverRemote...)
	return v
}

func cloneKinds(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (m *MemorySettings) PutNotifications(n contract.NotificationSettings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.view.Notifications = n
	return nil
}

func (m *MemorySettings) PutPrivacy(p contract.PrivacySettings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.view.Privacy = p
	return nil
}

var notificationKinds = map[string]bool{"permission_needed": true, "permission_resolved": true, "turn_completed": true, "turn_failed": true, "session_lost": true, "check_failed": true, "daemon_crash": true}

// validateNotifications bounds every field; the app can disable alerts but cannot set nonsense.
func validateNotifications(n *contract.NotificationSettings) *apiError {
	if n.TurnCompletedMinSeconds < 0 || n.TurnCompletedMinSeconds > 86400 {
		return errInvalid("turn_completed_min_seconds must be between 0 and 86400")
	}
	if n.Kinds == nil {
		n.Kinds = map[string]bool{}
	}
	for k := range n.Kinds {
		if !notificationKinds[k] {
			return errInvalid("unknown notification kind " + k)
		}
	}
	if n.QuietHours != nil && !validQuietHours(*n.QuietHours) {
		return errInvalid("quiet_hours must look like 00:30-07:30")
	}
	return nil
}

func validQuietHours(s string) bool {
	a, b, ok := strings.Cut(s, "-")
	return ok && validHHMM(a) && validHHMM(b)
}

func validHHMM(s string) bool {
	if len(s) != 5 || s[2] != ':' {
		return false
	}
	h, m := int(s[0]-'0')*10+int(s[1]-'0'), int(s[3]-'0')*10+int(s[4]-'0')
	for _, i := range []int{0, 1, 3, 4} {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return h < 24 && m < 60
}

func validatePrivacy(p contract.PrivacySettings) *apiError {
	switch {
	case p.PromptPreviewChars < 0 || p.PromptPreviewChars > 500:
		return errInvalid("prompt_preview_chars must be between 0 and 500")
	case p.TurnPreviewChars < 0 || p.TurnPreviewChars > 500:
		return errInvalid("turn_preview_chars must be between 0 and 500")
	case !p.LiveActivityLabels.Valid():
		return errInvalid("live_activity_labels must be name, alias or none")
	case p.RetentionEventsDays < 1 || p.RetentionEventsDays > 365:
		return errInvalid("retention_events_days must be between 1 and 365")
	}
	return nil
}
