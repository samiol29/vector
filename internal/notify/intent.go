// Package notify turns Vector's events into alert notifications (spec §13.2): which kinds exist, who is told, when it is
// suppressed, and what leaves the Mac. Remote delivery goes through internal/apns to devices on alert route `apns` and is
// dormant on the free Personal Team; for route `foreground` the app renders local notifications from the event stream
// itself (§13.7), so the daemon sends nothing.
//
// Nobody can ask this package to send arbitrary text. The entry points are the typed seams other subsystems already
// define (arbiter.Notifier, checks.Notifier) and Observe for a fixed set of event types; each builds its own Intent
// from stored, already-redacted data.
package notify

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/samiol29/vector/internal/redact"
)

// Kind is one of the alert kinds of §13.2. There are no others.
type Kind string

const (
	PermissionNeeded   Kind = "permission_needed"
	PermissionResolved Kind = "permission_resolved"
	TurnCompleted      Kind = "turn_completed"
	TurnFailed         Kind = "turn_failed"
	SessionLost        Kind = "session_lost"
	CheckFailed        Kind = "check_failed"
	DaemonCrash        Kind = "daemon_crash"
)

// Kinds lists every kind.
var Kinds = []Kind{PermissionNeeded, PermissionResolved, TurnCompleted, TurnFailed, SessionLost, CheckFailed, DaemonCrash}

// category is the UNNotificationCategory the app registered for the kind (§13.2).
func (k Kind) category() string {
	switch k {
	case PermissionNeeded, PermissionResolved:
		return "PERMISSION"
	case CheckFailed:
		return "CHECK"
	}
	return "SESSION"
}

// Intent is a fully decided notification before delivery. Only this package's handlers construct it.
type Intent struct {
	Kind      Kind
	DedupeKey string // one notification per key, ever (the notifications table's unique index)
	SessionID string
	ProjectID string
	Project   string // display label; used for the title (and, with lock-screen redaction, the body)
	RequestID string
	Title     string
	Body      string
	Link      string // vector:// deep link
	Collapse  string // apns-collapse-id
	Expires   time.Time
	// Count carries kind-specific data for policy (turn duration).
	Duration time.Duration
}

const (
	maxBody  = 120
	maxTitle = 80
)

// clip redacts and shortens text that came from tool input or event data.
func clip(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, redact.String(s))
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max {
		r := []rune(s)
		s = string(r[:max-1]) + "…"
	}
	return s
}

func withProject(title, project string) string {
	if project == "" {
		return title
	}
	return clip(title+" · "+project, maxTitle)
}

func link(kind, id string) string { return fmt.Sprintf("vector://%s/%s", kind, id) }

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
