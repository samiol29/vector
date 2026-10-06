package notify

import (
	"strconv"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// Suppression reasons recorded in notifications.suppressed_reason (§8).
const (
	SuppressedDisabled   = "disabled"
	SuppressedQuietHours = "quiet_hours"
	SuppressedPresence   = "presence"
	SuppressedRateLimit  = "rate_limit"
)

// DaemonCrashEvery is the daemon_crash rate limit (§13.2: 1/h).
const DaemonCrashEvery = time.Hour

// QuietHours is the `quiet_hours = "HH:MM-HH:MM"` window in the Mac's local time; it may wrap midnight.
type QuietHours struct{ start, end int } // minutes since midnight

// ParseQuietHours parses the setting; nil/empty means none.
func ParseQuietHours(s *string) (QuietHours, bool) {
	if s == nil || *s == "" {
		return QuietHours{}, false
	}
	a, b, ok := strings.Cut(*s, "-")
	if !ok {
		return QuietHours{}, false
	}
	x, ok1 := minutes(a)
	y, ok2 := minutes(b)
	if !ok1 || !ok2 || x == y {
		return QuietHours{}, false
	}
	return QuietHours{x, y}, true
}

func minutes(s string) (int, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	h, e1 := strconv.Atoi(s[:2])
	m, e2 := strconv.Atoi(s[3:])
	if e1 != nil || e2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// Contains reports whether t falls in the window.
func (q QuietHours) Contains(t time.Time) bool {
	m := t.Hour()*60 + t.Minute()
	if q.start < q.end {
		return m >= q.start && m < q.end
	}
	return m >= q.start || m < q.end
}

// level is the nominal interruption level of a kind; timeSensitive says whether the device may use time-sensitive.
func level(k Kind, timeSensitive bool) string {
	switch k {
	case PermissionNeeded:
		if timeSensitive {
			return "time-sensitive"
		}
		return "active"
	case PermissionResolved:
		return "passive"
	}
	return "active"
}

func priority(lvl string) int {
	if lvl == "passive" {
		return 5
	}
	return 10
}

// suppression applies the table of §13.2 and the user's settings. It returns "" to deliver.
func (s *Service) suppression(in Intent, st contract.NotificationSettings, now time.Time) string {
	if on, ok := st.Kinds[string(in.Kind)]; ok && !on {
		return SuppressedDisabled
	}
	quiet := false
	if q, ok := ParseQuietHours(st.QuietHours); ok {
		quiet = q.Contains(now.In(s.cfg.Location))
	}
	switch in.Kind {
	case PermissionNeeded:
		if quiet && !st.QuietHoursAllowPermissions {
			return SuppressedQuietHours
		}
	case PermissionResolved:
	case TurnCompleted:
		if in.Duration < time.Duration(st.TurnCompletedMinSeconds)*time.Second {
			return SuppressedDisabled // below the "turns ≥ N s" threshold: not worth an alert
		}
		if s.cfg.Presence != nil && s.cfg.Presence.Active() {
			return SuppressedPresence
		}
		if quiet {
			return SuppressedQuietHours
		}
	case TurnFailed, SessionLost, CheckFailed:
		if quiet {
			return SuppressedQuietHours
		}
	case DaemonCrash:
		// rate limit is enforced against the table in handle (it needs the store)
	}
	return ""
}
