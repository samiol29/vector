package checks

import (
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/samiol29/vector/internal/redact"
)

const (
	// TailBytes is what is stored (§12.2: 8 KiB tail, redacted).
	TailBytes = 8 << 10
	// ringBytes is what is kept while running: larger than the tail so redaction sees whole tokens before the tail is cut.
	ringBytes = 64 << 10
)

// ring keeps the last ringBytes written; Write never blocks and never fails, so a child that writes endlessly cannot
// stall on a full pipe or grow memory.
type ring struct {
	mu    sync.Mutex
	buf   []byte
	total int64
}

func (r *ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total += int64(len(p))
	if len(p) >= ringBytes {
		r.buf = append(r.buf[:0], p[len(p)-ringBytes:]...)
		return len(p), nil
	}
	r.buf = append(r.buf, p...)
	if over := len(r.buf) - ringBytes; over > 0 {
		r.buf = append(r.buf[:0], r.buf[over:]...)
	}
	return len(p), nil
}

// Tail renders the stored output: sanitised (valid UTF-8, no control or escape sequences that could corrupt a log line or
// terminal), redacted, then cut to the last TailBytes with a truncation marker.
func (r *ring) Tail() string {
	r.mu.Lock()
	raw := append([]byte(nil), r.buf...)
	total := r.total
	r.mu.Unlock()
	return renderTail(raw, total > int64(len(raw)))
}

func renderTail(raw []byte, cut bool) string {
	s := sanitize(string(raw))
	if cut {
		if i := strings.IndexByte(s, '\n'); i >= 0 && i < len(s)-1 {
			s = s[i+1:] // the first line is probably a fragment
		}
	}
	s = redact.String(s)
	const marker = "[earlier output truncated]\n"
	if len(s) > TailBytes {
		s = s[len(s)-TailBytes:]
		for len(s) > 0 && !utf8.RuneStart(s[0]) {
			s = s[1:]
		}
		cut = true
	}
	if cut {
		s = marker + s
	}
	return s
}

// sanitize drops ANSI escape sequences and control characters other than \n and \t, and repairs invalid UTF-8.
func sanitize(s string) string {
	s = strings.ToValidUTF8(s, "�")
	var b strings.Builder
	b.Grow(len(s))
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == 0x1b: // CSI / OSC and friends
			if i+1 < len(rs) && rs[i+1] == '[' {
				i += 2
				for i < len(rs) && (rs[i] < 0x40 || rs[i] > 0x7e) {
					i++
				}
			} else if i+1 < len(rs) && rs[i+1] == ']' {
				i += 2
				for i < len(rs) && rs[i] != 0x07 && rs[i] != 0x1b {
					i++
				}
			} else {
				i++
			}
		case c == '\n' || c == '\t':
			b.WriteRune(c)
		case c == '\r':
			b.WriteRune('\n')
		case c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0) || c == 0x2028 || c == 0x2029:
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}
