package sessions

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// Backfill discovers sessions that were running while the daemon was down (§6.4 step 4). Their only trace is
// a transcript file under ~/.claude/projects/<encoded cwd>/<session id>.jsonl. Vector NEVER reads those
// files: it lists names and stats mtime/size, nothing else (§1 "Transcript access").
type Backfill struct {
	Store    *store.Store
	Manager  *Manager
	Root     string // ~/.claude/projects
	Resolver interface {
		Resolve(ctx context.Context, cwd string) (ResolvedProject, bool)
	}
	Publisher Publisher
	MaxAge    time.Duration // default 24 h
	Now       func() time.Time
	// ReadDir / Stat are the filesystem seams (tests); defaults use the os package.
	ReadDir func(string) ([]fs.DirEntry, error)
	Stat    func(string) (fs.FileInfo, error)
}

// BackfillResult counts what was discovered.
type BackfillResult struct {
	Scanned, Created int
	CwdDecoded       int
}

// Run creates a `stale` session (discovered_via = 'transcript_stat') for every recently modified transcript
// whose stem is not a known Claude session id.
func (b *Backfill) Run(ctx context.Context) (BackfillResult, error) {
	var res BackfillResult
	readDir, stat, now, maxAge := b.ReadDir, b.Stat, b.Now, b.MaxAge
	if readDir == nil {
		readDir = os.ReadDir
	}
	if stat == nil {
		stat = os.Stat
	}
	if now == nil {
		now = time.Now
	}
	if maxAge == 0 {
		maxAge = 24 * time.Hour
	}
	dirs, err := readDir(b.Root)
	if err != nil {
		if os.IsNotExist(err) {
			return res, nil
		}
		return res, err
	}
	type cand struct {
		id, path, projectDir string
		mtime                time.Time
	}
	var cands []cand
	cutoff := now().Add(-maxAge)
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		files, err := readDir(filepath.Join(b.Root, d.Name()))
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".jsonl") {
				continue
			}
			p := filepath.Join(b.Root, d.Name(), f.Name())
			info, err := stat(p)
			if err != nil || info.ModTime().Before(cutoff) {
				continue
			}
			cands = append(cands, cand{id: strings.TrimSuffix(f.Name(), ".jsonl"), path: p, projectDir: d.Name(), mtime: info.ModTime()})
		}
	}
	res.Scanned = len(cands)
	if len(cands) == 0 {
		return res, nil
	}
	ids := make([]string, len(cands))
	for i, c := range cands {
		ids[i] = c.id
	}
	known, err := store.Sessions.ExistsClaudeIDs(ctx, b.Store.Read(), ids)
	if err != nil {
		return res, err
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mtime.Before(cands[j].mtime) })
	cwdCache := map[string]string{}
	lister := newDirLister(readDir)
	for _, c := range cands {
		if known[c.id] {
			continue
		}
		cwd, seen := cwdCache[c.projectDir]
		if !seen {
			if decoded, ok := DecodeProjectDir(c.projectDir, lister.dirs); ok {
				cwd = decoded
				res.CwdDecoded++
			}
			cwdCache[c.projectDir] = cwd
		}
		var rp *ResolvedProject
		if cwd != "" && b.Resolver != nil {
			if r, ok := b.Resolver.Resolve(ctx, cwd); ok {
				rp = &r
			}
		}
		var env contract.EventEnvelope
		err := b.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			ms := c.mtime.UnixMilli()
			tp := c.path
			s := store.Session{ID: b.Manager.cfg.NewID(c.mtime), ClaudeSessionID: c.id, Status: contract.SessionStatusStale, TranscriptPath: &tp, StartedAt: ms, LastEventAt: ms, DiscoveredVia: "transcript_stat"}
			reason := StaleReason(contract.SessionStatusIdle)
			s.StatusReason = &reason
			src := "transcript_stat"
			s.StartSource = &src
			if cwd != "" {
				s.CWD = &cwd
			}
			if rp != nil {
				pid, err := b.Manager.resolveProject(ctx, tx, *rp, c.mtime)
				if err != nil {
					return err
				}
				s.ProjectID = &pid
			}
			if err := store.Sessions.Insert(ctx, tx, s); err != nil {
				return err
			}
			e, err := events.New(contract.EventTypeSessionDiscovered, contract.DataSessionDiscovered{PathMtime: contract.FromTime(c.mtime)},
				events.WithSession(s.ID), events.WithTimes(c.mtime, now()), events.WithSource(contract.EventSource{Kind: contract.SourceKindCollector, Name: "transcript_stat"}))
			if err != nil {
				return err
			}
			if s.ProjectID != nil {
				e.ProjectID = *s.ProjectID
			}
			env, err = b.Manager.insert(ctx, tx, e, s.ClaudeSessionID)
			return err
		})
		if err != nil {
			return res, err
		}
		res.Created++
		if b.Publisher != nil {
			b.Publisher.Publish(env)
		}
	}
	return res, nil
}

// ---------------------------------------------------------------- decoding the project directory name

var nonAlnum = regexp.MustCompile(`[^A-Za-z0-9]`)

// encodeDirName reproduces how Claude Code names a project directory: every non-alphanumeric character of the
// working directory path becomes '-' (OBSERVED: "/private/tmp/claude-501/-Users/…" → "-private-tmp-claude-501--Users-…").
func encodeDirName(p string) string { return nonAlnum.ReplaceAllString(p, "-") }

// dirLister caches directory listings (names of sub-directories only) for the decoder. A listing that does not return
// within listTimeout (macOS can hold a read of ~/Desktop or ~/Documents behind a privacy prompt the first time a
// LaunchAgent touches it) is abandoned and every later listing fails at once, so start-up is never held by it: the
// affected sessions simply get no cwd, which is already the documented outcome for an undecodable name.
type dirLister struct {
	readDir func(string) ([]fs.DirEntry, error)
	cache   map[string][]string
	timeout time.Duration
	stuck   bool
}

const listTimeout = 2 * time.Second

func newDirLister(readDir func(string) ([]fs.DirEntry, error)) *dirLister {
	return &dirLister{readDir: readDir, cache: map[string][]string{}, timeout: listTimeout}
}

func (l *dirLister) dirs(path string) ([]string, error) {
	if v, ok := l.cache[path]; ok {
		return v, nil
	}
	if l.stuck {
		return nil, errListStuck
	}
	type result struct {
		entries []fs.DirEntry
		err     error
	}
	ch := make(chan result, 1)
	go func() {
		e, err := l.readDir(path)
		ch <- result{e, err}
	}()
	var r result
	select {
	case r = <-ch:
	case <-time.After(l.timeout):
		l.stuck = true
		return nil, errListStuck
	}
	if r.err != nil {
		l.cache[path] = nil
		return nil, r.err
	}
	var out []string
	for _, e := range r.entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	l.cache[path] = out
	return out, nil
}

var errListStuck = errors.New("sessions: directory listing did not return in time")

// DecodeProjectDir recovers the working directory a project directory name encodes. The encoding is lossy
// ("-" stands for "/", "." and a literal "-" alike), so the name is matched against the real directory tree
// (names only): the result is returned only if exactly one existing path encodes to the name; otherwise it
// is ambiguous or gone and the caller records no cwd (§6.4: "only if unambiguous, else null").
func DecodeProjectDir(name string, listDirs func(path string) ([]string, error)) (string, bool) {
	if !strings.HasPrefix(name, "-") {
		return "", false
	}
	var found []string
	visited := 0
	var walk func(dir, rest string)
	walk = func(dir, rest string) {
		if len(found) > 1 || visited > 20000 {
			return
		}
		visited++
		if rest == "" {
			found = append(found, dir)
			return
		}
		if !strings.HasPrefix(rest, "-") {
			return
		}
		rest = rest[1:] // the separator
		if rest == "" {
			return
		}
		children, err := listDirs(dir)
		if err != nil {
			return
		}
		for _, c := range children {
			enc := encodeDirName(c)
			if strings.HasPrefix(rest, enc) && (len(rest) == len(enc) || rest[len(enc)] == '-') {
				walk(filepath.Join(dir, c), rest[len(enc):])
			}
		}
	}
	walk("/", name)
	if len(found) == 1 {
		return found[0], true
	}
	return "", false
}
