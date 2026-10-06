// Package settings merges Vector's hook entries into Claude Code's user settings (~/.claude/settings.json, spec §2.2,
// §18.4) and removes exactly what it added. It touches only the `hooks` object of that one file: never project or local
// settings, never any other key. Unknown keys, their order and every foreign hook entry survive byte-for-byte in meaning.
// A backup is written before the first change, the write is atomic, and the file is re-read just before the rename so a
// concurrent edit by Claude Code is never silently overwritten.
package settings

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Events are the hook events Vector subscribes to (§2.2) with their per-event options.
var Events = []Event{
	{"SessionStart", true, 0}, {"SessionEnd", false, 2}, {"UserPromptSubmit", true, 0}, {"PreToolUse", true, 0}, {"PostToolUse", true, 0},
	{"PostToolUseFailure", true, 0}, {"PermissionRequest", false, 150}, {"PermissionDenied", true, 0}, {"Notification", true, 0}, {"Stop", true, 0},
	{"StopFailure", true, 0}, {"SubagentStart", true, 0}, {"SubagentStop", true, 0}, {"CwdChanged", true, 0}, {"PreCompact", true, 0},
}

// Event is one subscribed hook.
type Event struct {
	Name    string
	Async   bool
	Timeout int // seconds, 0 = Claude Code's default
}

// Errors.
var (
	ErrHooksDisabled = errors.New("settings: \"disableAllHooks\" is true in ~/.claude/settings.json; Vector will not change that — remove it yourself, then run `vector install` again")
	ErrBadJSON       = errors.New("settings: ~/.claude/settings.json is not a valid JSON object; fix or move it, then run `vector install` again")
	ErrConcurrent    = errors.New("settings: ~/.claude/settings.json keeps changing underneath; try again")
)

// Result describes what Install or Uninstall did.
type Result struct {
	Changed bool
	Added   []string // events whose entry was added or refreshed (Install) / removed (Uninstall)
	Backup  string   // path of the backup, "" if none was needed
}

// Options select the file and the clock.
type Options struct {
	Path   string // ~/.claude/settings.json
	Binary string // absolute path of the vector executable written into the entries
	Now    func() time.Time
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// ordered keeps a JSON object's key order while leaving values opaque.
type ordered struct {
	keys []string
	vals map[string]json.RawMessage
}

func parseOrdered(b []byte) (*ordered, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return nil, ErrBadJSON
	}
	o := &ordered{vals: map[string]json.RawMessage{}}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, ErrBadJSON
		}
		k, _ := kt.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, ErrBadJSON
		}
		if _, dup := o.vals[k]; !dup {
			o.keys = append(o.keys, k)
		}
		o.vals[k] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, ErrBadJSON
	}
	if dec.More() {
		return nil, ErrBadJSON
	}
	return o, nil
}

func (o *ordered) set(k string, v json.RawMessage) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

func (o *ordered) del(k string) {
	delete(o.vals, k)
	for i, x := range o.keys {
		if x == k {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			return
		}
	}
}

func (o *ordered) marshal() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(o.vals[k])
	}
	b.WriteByte('}')
	var out bytes.Buffer
	if err := json.Indent(&out, b.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

type hookCmd struct {
	Type    string   `json:"type"`
	Command string   `json:"command"`
	Args    []string `json:"args,omitempty"`
	Async   bool     `json:"async,omitempty"`
	Timeout int      `json:"timeout,omitempty"`
}

type group struct {
	Matcher string          `json:"matcher,omitempty"`
	Hooks   []hookCmd       `json:"hooks"`
	raw     json.RawMessage `json:"-"`
}

// isVector reports whether a hook command is a Vector hook for event: any vector executable (by base name) invoked with
// args [hook <event>]. owned additionally requires the exact binary path.
func isVector(h hookCmd, event, binary string) (vector, owned bool) {
	if len(h.Args) != 2 || h.Args[0] != "hook" || h.Args[1] != event || h.Type != "command" {
		return false, false
	}
	if filepath.Base(h.Command) != "vector" {
		return false, false
	}
	return true, h.Command == binary
}

func entry(binary string, e Event) json.RawMessage {
	h := hookCmd{Type: "command", Command: binary, Args: []string{"hook", e.Name}, Async: e.Async, Timeout: e.Timeout}
	b, _ := json.Marshal(group{Hooks: []hookCmd{h}})
	return b
}

// groupVectorOnly parses a hook group; ok is false for anything that is not a plain list of command hooks.
func parseGroup(raw json.RawMessage) (group, bool) {
	var g group
	if json.Unmarshal(raw, &g) != nil {
		return g, false
	}
	g.raw = raw
	return g, true
}

func read(path string) (data []byte, mode os.FileMode, err error) {
	st, serr := os.Stat(path)
	if errors.Is(serr, os.ErrNotExist) {
		return nil, 0o600, nil
	}
	if serr != nil {
		return nil, 0, serr
	}
	b, err := os.ReadFile(path) //nolint:gosec // the caller passes ~/.claude/settings.json
	return b, st.Mode().Perm(), err
}

// Install adds (or refreshes) Vector's entry for every subscribed event. It is idempotent: a second run changes nothing.
func Install(o Options) (Result, error) {
	if err := validBinary(o.Binary); err != nil {
		return Result{}, err
	}
	return modify(o, func(top *ordered) ([]string, error) {
		if v, ok := top.vals["disableAllHooks"]; ok {
			var off bool
			if json.Unmarshal(v, &off) == nil && off {
				return nil, ErrHooksDisabled
			}
		}
		hooks := &ordered{vals: map[string]json.RawMessage{}}
		if raw, ok := top.vals["hooks"]; ok && string(bytes.TrimSpace(raw)) != "null" {
			var err error
			if hooks, err = parseOrdered(raw); err != nil {
				return nil, fmt.Errorf("%w (the \"hooks\" value is not an object)", ErrBadJSON)
			}
		}
		var changed []string
		for _, e := range Events {
			var list []json.RawMessage
			if raw, ok := hooks.vals[e.Name]; ok {
				if json.Unmarshal(raw, &list) != nil {
					return nil, fmt.Errorf("%w (hooks.%s is not an array)", ErrBadJSON, e.Name)
				}
			}
			want := entry(o.Binary, e)
			var out []json.RawMessage
			have := false
			for _, raw := range list {
				g, ok := parseGroup(raw)
				if ok && len(g.Hooks) == 1 {
					if v, owned := isVector(g.Hooks[0], e.Name, o.Binary); v {
						// a Vector entry: keep exactly one, current
						if have {
							changed = append(changed, e.Name)
							continue
						}
						have = true
						if owned && jsonEqual(raw, want) {
							out = append(out, raw)
						} else {
							out = append(out, want)
							changed = append(changed, e.Name)
						}
						continue
					}
				}
				out = append(out, raw)
			}
			if !have {
				out = append(out, want)
				changed = append(changed, e.Name)
			}
			b, _ := json.Marshal(out)
			hooks.set(e.Name, b)
		}
		if len(changed) == 0 {
			return nil, nil
		}
		hb, err := hooks.marshal()
		if err != nil {
			return nil, err
		}
		top.set("hooks", hb)
		return dedupe(changed), nil
	})
}

// Uninstall removes the entries Install added (matched by the exact binary path) and nothing else. An events array left
// empty by the removal is deleted, and so is an emptied `hooks` object, but only if it was Vector's entries that emptied it.
func Uninstall(o Options) (Result, error) {
	if err := validBinary(o.Binary); err != nil {
		return Result{}, err
	}
	return modify(o, func(top *ordered) ([]string, error) {
		raw, ok := top.vals["hooks"]
		if !ok {
			return nil, nil
		}
		hooks, err := parseOrdered(raw)
		if err != nil {
			return nil, fmt.Errorf("%w (the \"hooks\" value is not an object)", ErrBadJSON)
		}
		var removed []string
		for _, name := range append([]string(nil), hooks.keys...) {
			var list []json.RawMessage
			if json.Unmarshal(hooks.vals[name], &list) != nil {
				continue
			}
			var out []json.RawMessage
			dropped := false
			for _, item := range list {
				if g, ok := parseGroup(item); ok && len(g.Hooks) == 1 {
					if _, owned := isVector(g.Hooks[0], name, o.Binary); owned {
						dropped = true
						continue
					}
				}
				out = append(out, item)
			}
			if !dropped {
				continue
			}
			removed = append(removed, name)
			if len(out) == 0 {
				hooks.del(name)
			} else {
				b, _ := json.Marshal(out)
				hooks.set(name, b)
			}
		}
		if len(removed) == 0 {
			return nil, nil
		}
		if len(hooks.keys) == 0 {
			top.del("hooks")
		} else {
			hb, err := hooks.marshal()
			if err != nil {
				return nil, err
			}
			top.set("hooks", hb)
		}
		return removed, nil
	})
}

// Present reports which events have a Vector entry owned by binary (read-only).
func Present(path, binary string) (have []string, err error) {
	b, _, err := read(path)
	if err != nil || b == nil {
		return nil, err
	}
	top, err := parseOrdered(b)
	if err != nil {
		return nil, err
	}
	raw, ok := top.vals["hooks"]
	if !ok {
		return nil, nil
	}
	hooks, err := parseOrdered(raw)
	if err != nil {
		return nil, ErrBadJSON
	}
	for _, e := range Events {
		var list []json.RawMessage
		if json.Unmarshal(hooks.vals[e.Name], &list) != nil {
			continue
		}
		for _, item := range list {
			if g, ok := parseGroup(item); ok && len(g.Hooks) == 1 {
				if _, owned := isVector(g.Hooks[0], e.Name, binary); owned {
					have = append(have, e.Name)
					break
				}
			}
		}
	}
	return have, nil
}

// HooksDisabled reports whether the user turned all hooks off.
func HooksDisabled(path string) bool {
	b, _, err := read(path)
	if err != nil || b == nil {
		return false
	}
	top, err := parseOrdered(b)
	if err != nil {
		return false
	}
	var off bool
	_ = json.Unmarshal(top.vals["disableAllHooks"], &off)
	return off
}

func modify(o Options, edit func(top *ordered) ([]string, error)) (Result, error) {
	if o.Path == "" {
		return Result{}, errors.New("settings: no settings path")
	}
	path := o.Path
	if p, err := filepath.EvalSymlinks(path); err == nil {
		path = p // write through a symlink instead of replacing it
	}
	for attempt := 0; attempt < 3; attempt++ {
		data, mode, err := read(path)
		if err != nil {
			return Result{}, err
		}
		top := &ordered{vals: map[string]json.RawMessage{}}
		if data != nil && len(bytes.TrimSpace(data)) > 0 {
			if top, err = parseOrdered(data); err != nil {
				return Result{}, err
			}
		}
		changed, err := edit(top)
		if err != nil {
			return Result{}, err
		}
		if len(changed) == 0 {
			return Result{}, nil
		}
		out, err := top.marshal()
		if err != nil {
			return Result{}, err
		}
		res := Result{Changed: true, Added: changed}
		if data != nil {
			if res.Backup, err = writeBackup(path, data, o.now()); err != nil {
				return Result{}, fmt.Errorf("settings: backup: %w", err)
			}
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return Result{}, err
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), ".settings-*")
		if err != nil {
			return Result{}, err
		}
		if _, err := tmp.Write(out); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return Result{}, err
		}
		if err := tmp.Chmod(mode); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return Result{}, err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmp.Name())
			return Result{}, err
		}
		// optimistic concurrency: the file must still be what we edited
		now, _, rerr := read(path)
		if rerr != nil || sha256.Sum256(now) != sha256.Sum256(data) {
			_ = os.Remove(tmp.Name())
			if res.Backup != "" {
				_ = os.Remove(res.Backup)
			}
			continue
		}
		if err := os.Rename(tmp.Name(), path); err != nil {
			_ = os.Remove(tmp.Name())
			return Result{}, err
		}
		return res, nil
	}
	return Result{}, ErrConcurrent
}

// writeBackup writes settings.json.vector-backup-<timestamp>, never overwriting an earlier backup: two changes within
// one second get -1, -2, ... suffixes.
func writeBackup(path string, data []byte, at time.Time) (string, error) {
	base := fmt.Sprintf("%s.vector-backup-%s", path, at.UTC().Format("20060102T150405Z"))
	name := base
	for i := 1; ; i++ {
		err := writeFile(name, data, 0o600)
		if err == nil {
			return name, nil
		}
		if !errors.Is(err, os.ErrExist) || i > 100 {
			return "", err
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // a sibling of settings.json
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func validBinary(p string) error {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || filepath.Base(p) != "vector" || strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("settings: %q is not a clean absolute path to the vector executable", p)
	}
	return nil
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	return bytes.Equal(xa, yb)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
