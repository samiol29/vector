package settings

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const bin = "/usr/local/bin/vector"

var t0 = time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)

func opts(path string) Options {
	return Options{Path: path, Binary: bin, Now: func() time.Time { return t0 }}
}

func write(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func parse(t *testing.T, p string) map[string]json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("settings.json is not valid JSON: %v\n%s", err, b)
	}
	return m
}

func hooksOf(t *testing.T, p string) map[string][]map[string]any {
	t.Helper()
	var h map[string][]map[string]any
	if raw, ok := parse(t, p)["hooks"]; ok {
		if err := json.Unmarshal(raw, &h); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

const foreign = `{
  "model": "opus",
  "theme": "dark",
  "permissions": {"allow": ["Bash(ls)"]},
  "hooks": {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/audit/log.sh"}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "/usr/bin/say", "args": ["done"]}]}],
    "Custom": [{"hooks": [{"type": "command", "command": "/x/y"}]}]
  },
  "env": {"A": "1"}
}`

func TestInstallIntoNothing(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".claude", "settings.json")
	res, err := Install(opts(p))
	if err != nil || !res.Changed || len(res.Added) != len(Events) || res.Backup != "" {
		t.Fatalf("%+v %v", res, err)
	}
	h := hooksOf(t, p)
	if len(h) != len(Events) {
		t.Fatalf("events: %d", len(h))
	}
	// the exact shape of spec §2.2
	pr := h["PermissionRequest"][0]["hooks"].([]any)[0].(map[string]any)
	if pr["command"] != bin || pr["timeout"].(float64) != 150 || pr["async"] != nil {
		t.Fatalf("PermissionRequest entry: %v", pr)
	}
	if args := pr["args"].([]any); args[0] != "hook" || args[1] != "PermissionRequest" {
		t.Fatalf("args: %v", args)
	}
	se := h["SessionEnd"][0]["hooks"].([]any)[0].(map[string]any)
	if se["timeout"].(float64) != 2 || se["async"] != nil {
		t.Fatalf("SessionEnd: %v", se)
	}
	ps := h["PreToolUse"][0]["hooks"].([]any)[0].(map[string]any)
	if ps["async"] != true {
		t.Fatalf("PreToolUse must be async: %v", ps)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("a new settings file must be private: %o", st.Mode().Perm())
	}
}

func TestInstallPreservesEverythingElseAndBacksUp(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, foreign)
	res, err := Install(opts(p))
	if err != nil || !res.Changed {
		t.Fatal(res, err)
	}
	if rp, _ := filepath.EvalSymlinks(p); res.Backup != rp+".vector-backup-20261006T120000Z" {
		t.Fatalf("backup name: %s", res.Backup)
	}
	if b, _ := os.ReadFile(res.Backup); string(b) != foreign {
		t.Fatalf("the backup is not the original file:\n%s", b)
	}
	if st, _ := os.Stat(res.Backup); st.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %o", st.Mode().Perm())
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o640 {
		t.Fatalf("the original file mode must be kept: %o", st.Mode().Perm())
	}
	m := parse(t, p)
	for _, k := range []string{"model", "theme", "permissions", "env"} {
		var orig map[string]json.RawMessage
		_ = json.Unmarshal([]byte(foreign), &orig)
		if string(m[k]) != string(compact(orig[k])) && !jsonEqual(m[k], orig[k]) {
			t.Errorf("key %s changed: %s vs %s", k, m[k], orig[k])
		}
	}
	// key order is kept: the user's keys first, in their order
	b, _ := os.ReadFile(p)
	im, it, ip := strings.Index(string(b), `"model"`), strings.Index(string(b), `"theme"`), strings.Index(string(b), `"permissions"`)
	if im >= it || it >= ip {
		t.Fatalf("key order lost:\n%s", b)
	}
	h := hooksOf(t, p)
	if len(h["PreToolUse"]) != 2 || h["PreToolUse"][0]["matcher"] != "Bash" {
		t.Fatalf("foreign PreToolUse hook lost or reordered: %v", h["PreToolUse"])
	}
	if len(h["Stop"]) != 2 || len(h["Custom"]) != 1 {
		t.Fatalf("foreign hooks changed: Stop=%v Custom=%v", h["Stop"], h["Custom"])
	}
}

func compact(r json.RawMessage) json.RawMessage { b, _ := json.Marshal(r); return b }

func TestInstallIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, foreign)
	if _, err := Install(opts(p)); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(p)
	for i := 0; i < 3; i++ {
		res, err := Install(opts(p))
		if err != nil || res.Changed || res.Backup != "" {
			t.Fatalf("run %d: %+v %v", i, res, err)
		}
	}
	if again, _ := os.ReadFile(p); string(again) != string(first) {
		t.Fatal("a no-op install rewrote the file")
	}
	if matches, _ := filepath.Glob(p + ".vector-backup-*"); len(matches) != 1 {
		t.Fatalf("backups: %v", matches)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("stray files: %v", entries)
	}
}

func TestInstallRepairsAndUpgrades(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, foreign)
	if _, err := Install(opts(p)); err != nil {
		t.Fatal(err)
	}
	// one entry removed by another tool, one duplicated, and an older install from a different path
	h := hooksOf(t, p)
	delete(h, "Notification")
	h["Stop"] = append(h["Stop"], h["Stop"][1])
	old := strings.ReplaceAll(`{"hooks":{"CwdChanged":[{"hooks":[{"type":"command","command":"/opt/old/vector","args":["hook","CwdChanged"],"async":true}]}]}}`, "\n", "")
	var top map[string]json.RawMessage
	b, _ := os.ReadFile(p)
	_ = json.Unmarshal(b, &top)
	hb, _ := json.Marshal(h)
	top["hooks"] = hb
	nb, _ := json.Marshal(top)
	_ = os.WriteFile(p, nb, 0o600)
	var oldDoc map[string]map[string][]json.RawMessage
	_ = json.Unmarshal([]byte(old), &oldDoc)
	h = hooksOf(t, p)
	_ = h
	rawOld := oldDoc["hooks"]["CwdChanged"][0]
	var hm map[string][]json.RawMessage
	hr, _ := json.Marshal(top["hooks"])
	_ = json.Unmarshal(hr, &hm)
	hm["CwdChanged"] = []json.RawMessage{rawOld}
	top["hooks"], _ = json.Marshal(hm)
	nb, _ = json.Marshal(top)
	_ = os.WriteFile(p, nb, 0o600)

	res, err := Install(opts(p))
	if err != nil || !res.Changed {
		t.Fatal(res, err)
	}
	got := hooksOf(t, p)
	if len(got["Notification"]) != 1 {
		t.Fatal("the removed entry was not restored")
	}
	if n := countVector(got["Stop"]); n != 1 {
		t.Fatalf("duplicate Vector entries kept: %d", n)
	}
	if len(got["Stop"]) != 2 {
		t.Fatalf("foreign Stop hook lost: %v", got["Stop"])
	}
	cwd := got["CwdChanged"]
	if len(cwd) != 1 || cwd[0]["hooks"].([]any)[0].(map[string]any)["command"] != bin {
		t.Fatalf("the old-path entry was not upgraded in place: %v", cwd)
	}
	have, err := Present(p, bin)
	if err != nil || len(have) != len(Events) {
		t.Fatalf("Present: %v %v", have, err)
	}
}

func countVector(groups []map[string]any) int {
	n := 0
	for _, g := range groups {
		for _, h := range g["hooks"].([]any) {
			if filepath.Base(h.(map[string]any)["command"].(string)) == "vector" {
				n++
			}
		}
	}
	return n
}

func TestUninstallRemovesExactlyOurEntries(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, foreign)
	if _, err := Install(opts(p)); err != nil {
		t.Fatal(err)
	}
	// a Vector hook from a different install path is not ours to remove
	var top map[string]json.RawMessage
	b, _ := os.ReadFile(p)
	_ = json.Unmarshal(b, &top)
	var hm map[string][]json.RawMessage
	_ = json.Unmarshal(top["hooks"], &hm)
	hm["Stop"] = append(hm["Stop"], json.RawMessage(`{"hooks":[{"type":"command","command":"/other/place/vector","args":["hook","Stop"]}]}`))
	top["hooks"], _ = json.Marshal(hm)
	nb, _ := json.Marshal(top)
	_ = os.WriteFile(p, nb, 0o600)

	res, err := Uninstall(opts(p))
	if err != nil || !res.Changed || len(res.Added) != len(Events) {
		t.Fatalf("%+v %v", res, err)
	}
	h := hooksOf(t, p)
	if countOwned(h) != 0 {
		t.Fatalf("our entries remain: %v", h)
	}
	if len(h["PreToolUse"]) != 1 || h["PreToolUse"][0]["matcher"] != "Bash" || len(h["Custom"]) != 1 {
		t.Fatalf("foreign hooks damaged: %v", h)
	}
	if len(h["Stop"]) != 2 || countVector(h["Stop"]) != 1 {
		t.Fatalf("Stop should keep the foreign hook and the other-path vector: %v", h["Stop"])
	}
	if _, ok := h["SessionStart"]; ok {
		t.Fatal("an events array emptied by uninstall should be removed")
	}
	// idempotent
	if res, err := Uninstall(opts(p)); err != nil || res.Changed {
		t.Fatalf("second uninstall: %+v %v", res, err)
	}
}

func countOwned(h map[string][]map[string]any) int {
	n := 0
	for _, groups := range h {
		for _, g := range groups {
			for _, x := range g["hooks"].([]any) {
				if x.(map[string]any)["command"] == bin {
					n++
				}
			}
		}
	}
	return n
}

func TestInstallThenUninstallRestoresTheOriginalMeaning(t *testing.T) {
	for name, orig := range map[string]string{"foreign": foreign, "no hooks": `{"theme":"dark","model":"x"}`, "empty object": `{}`, "empty file": ""} {
		dir := t.TempDir()
		p := write(t, dir, orig)
		if _, err := Install(opts(p)); err != nil {
			t.Fatal(name, err)
		}
		if _, err := Uninstall(opts(p)); err != nil {
			t.Fatal(name, err)
		}
		var want, got map[string]any
		if strings.TrimSpace(orig) != "" {
			_ = json.Unmarshal([]byte(orig), &want)
		} else {
			want = map[string]any{}
		}
		b, _ := os.ReadFile(p)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(name, err)
		}
		wb, _ := json.Marshal(want)
		gb, _ := json.Marshal(got)
		if string(wb) != string(gb) {
			t.Errorf("%s: after install+uninstall\n got  %s\n want %s", name, gb, wb)
		}
	}
}

func TestUninstallWithNothingInstalled(t *testing.T) {
	p := filepath.Join(t.TempDir(), "settings.json")
	if res, err := Uninstall(opts(p)); err != nil || res.Changed {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("uninstall created a settings file")
	}
}

func TestRefusals(t *testing.T) {
	dir := t.TempDir()
	// disableAllHooks: refuse, change nothing
	p := write(t, dir, `{"disableAllHooks": true, "theme": "x"}`)
	before, _ := os.ReadFile(p)
	if _, err := Install(opts(p)); !errors.Is(err, ErrHooksDisabled) {
		t.Fatalf("%v", err)
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Fatal("file changed despite refusal")
	}
	if matches, _ := filepath.Glob(p + ".vector-backup-*"); len(matches) != 0 {
		t.Fatal("backup written for a refused install")
	}
	if !HooksDisabled(p) {
		t.Fatal("HooksDisabled")
	}
	// disableAllHooks false is fine
	if _, err := Install(opts(write(t, t.TempDir(), `{"disableAllHooks": false}`))); err != nil {
		t.Fatal(err)
	}
	// malformed documents are never overwritten
	for name, content := range map[string]string{"not json": "{oops", "array": "[]", "trailing": `{} {}`, "hooks scalar": `{"hooks": 3}`, "event scalar": `{"hooks":{"Stop":"x"}}`, "hooks array": `{"hooks":[]}`} {
		p := write(t, t.TempDir(), content)
		if _, err := Install(opts(p)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if b, _ := os.ReadFile(p); string(b) != content {
			t.Errorf("%s: file changed", name)
		}
	}
	// the binary must be a clean absolute path to something called vector
	for _, bad := range []string{"", "vector", "/usr/local/bin/other", "/usr/local/../bin/vector", "/a/vector\n", "relative/vector"} {
		o := opts(filepath.Join(t.TempDir(), "s.json"))
		o.Binary = bad
		if _, err := Install(o); err == nil {
			t.Errorf("binary %q accepted", bad)
		}
		if _, err := Uninstall(o); err == nil {
			t.Errorf("uninstall binary %q accepted", bad)
		}
	}
}

func TestOnlyTheUserFileIsEverTouched(t *testing.T) {
	dir := t.TempDir()
	proj := filepath.Join(dir, "project", ".claude")
	_ = os.MkdirAll(proj, 0o755)
	local := filepath.Join(proj, "settings.local.json")
	shared := filepath.Join(proj, "settings.json")
	_ = os.WriteFile(local, []byte(`{"a":1}`), 0o644)
	_ = os.WriteFile(shared, []byte(`{"b":2}`), 0o644)
	user := filepath.Join(dir, "home", ".claude", "settings.json")
	if _, err := Install(opts(user)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(local); string(b) != `{"a":1}` {
		t.Fatal("project-local settings changed")
	}
	if b, _ := os.ReadFile(shared); string(b) != `{"b":2}` {
		t.Fatal("project settings changed")
	}
}

func TestSymlinkedSettingsIsWrittenThrough(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "dotfiles", "claude-settings.json")
	_ = os.MkdirAll(filepath.Dir(real), 0o755)
	_ = os.WriteFile(real, []byte(`{"theme":"dark"}`), 0o644)
	link := filepath.Join(dir, "settings.json")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(opts(link)); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink was replaced by a regular file")
	}
	if len(hooksOf(t, real)) != len(Events) {
		t.Fatal("the target file was not updated")
	}
}

func TestConcurrentInstallersLeaveOneConsistentFile(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, foreign)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o := opts(p)
			i := i
			o.Now = func() time.Time { return t0.Add(time.Duration(i) * time.Second) }
			_, err := Install(o)
			if err != nil && !errors.Is(err, ErrConcurrent) {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	h := hooksOf(t, p) // valid JSON, no duplicates
	for ev, groups := range h {
		if n := countVector(groups); n > 1 {
			t.Fatalf("%s has %d Vector entries", ev, n)
		}
	}
	if _, err := Install(opts(p)); err != nil {
		t.Fatal(err)
	}
	have, _ := Present(p, bin)
	if len(have) != len(Events) {
		t.Fatalf("after a final install: %d events", len(have))
	}
}

func TestExternalEditDuringInstallIsNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, `{"theme":"dark"}`)
	calls := 0
	o := opts(p)
	o.Now = func() time.Time {
		// called between reading and renaming: Claude Code (or the user) saves the file meanwhile
		calls++
		if calls == 1 {
			_ = os.WriteFile(p, []byte(`{"theme":"dark","model":"edited-meanwhile"}`), 0o600)
		}
		return t0
	}
	if _, err := Install(o); err != nil {
		t.Fatal(err)
	}
	m := parse(t, p)
	if !strings.Contains(string(m["model"]), "edited-meanwhile") {
		t.Fatalf("a concurrent edit was lost: %s", m["model"])
	}
	if len(hooksOf(t, p)) != len(Events) {
		t.Fatal("hooks missing after the retry")
	}
}

func TestPresentAndHooksDisabledOnMissingOrBrokenFiles(t *testing.T) {
	dir := t.TempDir()
	if have, err := Present(filepath.Join(dir, "none.json"), bin); err != nil || have != nil {
		t.Fatalf("%v %v", have, err)
	}
	if HooksDisabled(filepath.Join(dir, "none.json")) {
		t.Fatal("missing file reported as disabled")
	}
	p := write(t, dir, "{broken")
	if _, err := Present(p, bin); err == nil {
		t.Fatal("broken file reported fine")
	}
	if HooksDisabled(p) {
		t.Fatal("broken file reported as disabled")
	}
}
