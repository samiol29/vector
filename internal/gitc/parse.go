package gitc

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/samiol29/vector/internal/redact"
)

// Caps from the schema (§8 git_states).
const (
	MaxChangedFiles = 200
	MaxCommits      = 10
	maxPath         = 1024
	maxSubject      = 200
)

// File is one changed path with its two-letter XY status.
type File struct {
	Path string `json:"path"`
	XY   string `json:"xy"`
}

// Commit is one recent commit.
type Commit struct {
	OID     string `json:"oid"`
	Subject string `json:"subject"`
	At      int64  `json:"at"` // unix ms
}

// Status is the parsed `git status --porcelain=v2 --branch -z`.
type Status struct {
	Branch     *string // nil when detached
	HeadOID    *string // nil before the first commit
	Upstream   *string
	Ahead      *int
	Behind     *int
	Staged     int
	Unstaged   int
	Untracked  int
	Conflicted int
	Files      []File // capped at MaxChangedFiles; counts are always exact
}

var errMalformed = errors.New("gitc: malformed git output")

func malformed(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errMalformed, fmt.Sprintf(format, a...))
}

func cleanText(s string, max int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if len(s) > max {
		s = s[:max]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// ParseStatus parses porcelain v2 output produced with -z: records are NUL-terminated, a renamed or copied entry
// (type 2) is followed by its original path as one more record. Anything it does not understand is an error: a
// partial parse would be a fabricated state.
func ParseStatus(out []byte) (Status, error) {
	var st Status
	recs := bytes.Split(out, []byte{0})
	if n := len(recs); n > 0 && len(recs[n-1]) == 0 {
		recs = recs[:n-1]
	}
	sawOID := false
	for i := 0; i < len(recs); i++ {
		r := string(recs[i])
		if r == "" {
			return st, malformed("empty record")
		}
		switch {
		case strings.HasPrefix(r, "# "):
			key, val, _ := strings.Cut(r[2:], " ")
			switch key {
			case "branch.oid":
				sawOID = true
				if val != "(initial)" {
					if !isOID(val) {
						return st, malformed("branch.oid %q", val)
					}
					st.HeadOID = &val
				}
			case "branch.head":
				if val == "" {
					return st, malformed("empty branch.head")
				}
				if val != "(detached)" {
					b := cleanText(val, 255)
					st.Branch = &b
				}
			case "branch.upstream":
				u := cleanText(val, 255)
				st.Upstream = &u
			case "branch.ab":
				var a, b int
				if _, err := fmt.Sscanf(val, "+%d -%d", &a, &b); err != nil {
					return st, malformed("branch.ab %q", val)
				}
				st.Ahead, st.Behind = &a, &b
			}
		case r[0] == '1': // 1 XY sub mH mI mW hH hI path
			f := strings.SplitN(r, " ", 9)
			if len(f) != 9 || len(f[1]) != 2 {
				return st, malformed("ordinary entry")
			}
			st.count(f[1], f[8])
		case r[0] == '2': // 2 XY sub mH mI mW hH hI Xscore path, then origPath
			f := strings.SplitN(r, " ", 10)
			if len(f) != 10 || len(f[1]) != 2 || i+1 >= len(recs) {
				return st, malformed("rename entry")
			}
			i++ // the original path record
			st.count(f[1], f[9])
		case r[0] == 'u': // u XY sub m1 m2 m3 mW h1 h2 h3 path
			f := strings.SplitN(r, " ", 11)
			if len(f) != 11 || len(f[1]) != 2 {
				return st, malformed("unmerged entry")
			}
			st.Conflicted++
			st.addFile(f[10], f[1])
		case r[0] == '?':
			if len(r) < 3 || r[1] != ' ' {
				return st, malformed("untracked entry")
			}
			st.Untracked++
			st.addFile(r[2:], "??")
		case r[0] == '!':
			// ignored files are not requested; skip defensively
		default:
			return st, malformed("unknown record type %q", r[:1])
		}
	}
	if !sawOID {
		return st, malformed("no branch header (is this git too old for --porcelain=v2 --branch?)")
	}
	return st, nil
}

func isOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Status) count(xy, path string) {
	if xy[0] != '.' {
		s.Staged++
	}
	if xy[1] != '.' {
		s.Unstaged++
	}
	s.addFile(path, xy)
}

func (s *Status) addFile(path, xy string) {
	if len(s.Files) < MaxChangedFiles {
		s.Files = append(s.Files, File{Path: cleanText(path, maxPath), XY: xy})
	}
}

// Dirty reports whether anything differs from HEAD.
func (s Status) Dirty() bool { return s.Staged+s.Unstaged+s.Untracked+s.Conflicted > 0 }

// ParseLog parses `git log --format=%H%x00%s%x00%ct`, one commit per line. Subjects are redacted: a commit message
// can carry a pasted token.
func ParseLog(out []byte) ([]Commit, error) {
	var commits []Commit
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\x00")
		if len(f) != 3 || !isOID(f[0]) {
			return nil, malformed("log line")
		}
		ts, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || ts < 0 {
			return nil, malformed("commit time")
		}
		commits = append(commits, Commit{OID: f[0], Subject: redact.String(cleanText(f[1], maxSubject)), At: ts * 1000})
		if len(commits) == MaxCommits {
			break
		}
	}
	return commits, nil
}
