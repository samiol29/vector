package checks_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

func TestPassingAndFailingChecks(t *testing.T) {
	e := newEnv(t)
	ok := e.script("ok", `echo out; echo err >&2; exit 0`)
	bad := e.script("bad", `echo "3 tests failed"; exit 3`)
	e.load(chk("ok", 30, ok), chk("bad", 30, bad))
	r := e.waitState(e.run("MIL/ok"), contract.CheckStatePassed)
	if r.ExitCode == nil || *r.ExitCode != 0 || r.StartedAt == nil || r.FinishedAt == nil || *r.FinishedAt < *r.StartedAt || r.Trigger != contract.CheckTriggerPhone {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(tail(r), "out") || !strings.Contains(tail(r), "err") {
		t.Fatalf("stdout and stderr are merged into the tail: %q", tail(r))
	}
	f := e.waitState(e.run("MIL/bad"), contract.CheckStateFailed)
	if f.ExitCode == nil || *f.ExitCode != 3 || !strings.Contains(tail(f), "3 tests failed") {
		t.Fatalf("%+v %q", f, tail(f))
	}
	if n := e.n.count(); n != 1 {
		t.Fatalf("only the failing run notifies: %d", n)
	}
	// events: started+finished per run, ordered, failure is a warning
	if len(e.pub.of("check.started")) != 2 || len(e.pub.of("check.finished")) != 2 {
		t.Fatalf("%d %d", len(e.pub.of("check.started")), len(e.pub.of("check.finished")))
	}
	var sevs []contract.Severity
	for _, ev := range e.pub.of("check.finished") {
		sevs = append(sevs, ev.Severity)
	}
	if sevs[0] != contract.SeverityInfo || sevs[1] != contract.SeverityWarning {
		t.Fatalf("%v", sevs)
	}
	if e.count(`SELECT count(*) FROM events WHERE type LIKE 'check.%'`) != 4 {
		t.Fatal("events not persisted through the store")
	}
}

func TestWorkingDirectoryIsTheProjectAndEnvironmentIsTheLoginEnvironment(t *testing.T) {
	t.Setenv("DAEMON_SECRET", "must-not-leak")
	t.Setenv("GIT_DIR", "/elsewhere")
	e := newEnv(t)
	s := e.script("probe", `pwd; echo "login=$LOGIN_ONLY"; echo "d=[$DAEMON_SECRET]"; echo "g=[$GIT_DIR]"; echo "home=$HOME"; echo "stdin:"; cat`)
	e.load(chk("probe", 30, s))
	r := e.waitState(e.run("MIL/probe"), contract.CheckStatePassed)
	out := tail(r)
	if !strings.Contains(out, e.proj+"\n") || !strings.Contains(out, "login=from-login-shell") || !strings.Contains(out, "d=[]") || !strings.Contains(out, "g=[]") || !strings.Contains(out, "home=/nonexistent-home") {
		t.Fatalf("%q", out)
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "stdin:") {
		t.Fatalf("stdin must be closed (cat returns at once): %q", out)
	}
}

func TestProcessStartFailures(t *testing.T) {
	e := newEnv(t)
	notExec := filepath.Join(e.bin, "plain.txt")
	if err := os.WriteFile(notExec, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(e.bin, "adir")
	_ = os.Mkdir(dir, 0o755)
	bad := e.script("badinterp", "")
	if err := os.WriteFile(bad, []byte("#!/nonexistent/interpreter\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.load(chk("missing", 5, "definitely-not-installed-xyz"), chk("absmissing", 5, "/nonexistent/tool"), chk("noexec", 5, notExec), chk("isdir", 5, dir), chk("interp", 5, bad))
	for _, c := range []string{"missing", "absmissing", "noexec", "isdir", "interp"} {
		r := e.waitState(e.run("MIL/"+c), contract.CheckStateFailed)
		if r.ExitCode != nil || !strings.Contains(tail(r), "could not start") {
			t.Errorf("%s: %+v %q", c, r, tail(r))
		}
	}
	// the project directory vanishes
	e.script("fine", "exit 0")
	e.load(chk("fine", 5, filepath.Join(e.bin, "fine")))
	if err := os.RemoveAll(e.proj); err != nil {
		t.Fatal(err)
	}
	r := e.waitState(e.run("MIL/fine"), contract.CheckStateFailed)
	if !strings.Contains(tail(r), "project directory is missing") {
		t.Fatalf("%q", tail(r))
	}
	// the runner is still healthy
	if err := os.MkdirAll(e.proj, 0o755); err != nil {
		t.Fatal(err)
	}
	e.waitState(e.run("MIL/fine"), contract.CheckStatePassed)
}

func TestLoginPathOnlyAbsoluteEntriesAreSearched(t *testing.T) {
	e := newEnv(t, func(c *checks.Config) { c.Env = []string{"PATH=.:relative/bin::/usr/bin:/bin"} })
	// a binary planted in the project directory must not be found through "." or an empty PATH entry
	planted := filepath.Join(e.proj, "mytool")
	if err := os.WriteFile(planted, []byte("#!/bin/sh\ntouch "+filepath.Join(e.proj, "HIJACKED")+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.load(chk("tool", 5, "mytool"))
	e.waitState(e.run("MIL/tool"), contract.CheckStateFailed)
	if _, err := os.Stat(filepath.Join(e.proj, "HIJACKED")); err == nil {
		t.Fatal("a planted binary in the project directory was executed")
	}
}

func TestSignalTerminationIsAFailureWithAnExitCode(t *testing.T) {
	e := newEnv(t)
	e.load(chk("segv", 30, e.script("segv", `kill -SEGV $$`)))
	r := e.waitState(e.run("MIL/segv"), contract.CheckStateFailed)
	if r.ExitCode == nil || *r.ExitCode != 128+11 || !strings.Contains(tail(r), "terminated by signal") {
		t.Fatalf("%+v %q", r, tail(r))
	}
}

func TestTimeoutKillsTheWholeProcessGroup(t *testing.T) {
	e := newEnv(t)
	pids := filepath.Join(e.bin, "pids")
	e.load(chk("hang", 5, e.script("hang", `echo "partial output"
sleep 300 &
echo "$!" > `+pids+`.tmp
echo "$$" >> `+pids+`.tmp
mv `+pids+`.tmp `+pids+`
wait`)))
	id := e.run("MIL/hang")
	e.waitState(id, contract.CheckStateRunning)
	lines := strings.Fields(waitFile(t, pids))
	child, leader := atoi(t, lines[0]), atoi(t, lines[1])
	for i := 0; e.clk.armed() < 1; i++ { // the timeout timer is armed
		time.Sleep(time.Millisecond)
	}
	e.clk.Advance(5 * time.Second) // the timeout elapses (fake clock): SIGTERM to the group
	r := e.waitState(id, contract.CheckStateTimedOut)
	if r.ExitCode != nil || !strings.Contains(tail(r), "timed out after 5s") || !strings.Contains(tail(r), "partial output") {
		t.Fatalf("%+v %q", r, tail(r))
	}
	waitDead(t, leader)
	waitDead(t, child) // a background child of the check must not survive it
	if e.n.count() != 1 {
		t.Fatal("a timeout notifies")
	}
	if ev := e.pub.of("check.finished"); len(ev) != 1 || ev[0].Severity != contract.SeverityWarning {
		t.Fatalf("%v", ev)
	}
}

func TestTermIgnoredIsEscalatedToKill(t *testing.T) {
	e := newEnv(t)
	pidf := filepath.Join(e.bin, "stubborn.pid")
	e.load(chk("stubborn", 5, e.script("stubborn", `trap '' TERM
echo "$$" > `+pidf+`
while true; do sleep 1; done`)))
	id := e.run("MIL/stubborn")
	pid := atoi(t, waitFile(t, pidf))
	for e.clk.armed() < 1 {
		time.Sleep(time.Millisecond)
	}
	e.clk.Advance(5 * time.Second) // timeout: SIGTERM, ignored
	for e.clk.armed() < 1 {        // the grace timer
		time.Sleep(time.Millisecond)
	}
	if !alive(pid) {
		t.Fatal("the script should still be running: it ignores SIGTERM")
	}
	e.clk.Advance(2 * time.Second) // grace elapsed: SIGKILL
	e.waitState(id, contract.CheckStateTimedOut)
	waitDead(t, pid)
}

func TestCancelRunningKillsTheGroup(t *testing.T) {
	e := newEnv(t)
	pidf := filepath.Join(e.bin, "c.pid")
	e.load(chk("long", 600, e.script("long", `sleep 300 &
echo "$!" > `+pidf+`
wait`)))
	id := e.run("MIL/long")
	child := atoi(t, waitFile(t, pidf))
	if err := e.r.Cancel(bg, id); err != nil {
		t.Fatal(err)
	}
	r := e.waitState(id, contract.CheckStateCancelled)
	if !strings.Contains(tail(r), "cancelled: cancel") || r.ExitCode != nil {
		t.Fatalf("%+v %q", r, tail(r))
	}
	waitDead(t, child)
	if e.n.count() != 0 {
		t.Fatal("a cancelled run does not notify")
	}
	if err := e.r.Cancel(bg, id); !errors.Is(err, checks.ErrNotCancellable) {
		t.Fatalf("cancelling a finished run: %v", err)
	}
	if err := e.r.Cancel(bg, "nope"); !errors.Is(err, checks.ErrUnknownRun) {
		t.Fatalf("%v", err)
	}
}

func TestOutputFloodIsBoundedAndNeverBlocksTheChild(t *testing.T) {
	e := newEnv(t)
	// 6 MB of output in a single run that finishes by itself: the child must not block on a full pipe
	e.load(chk("flood", 60, e.script("flood", `i=0
while [ $i -lt 60000 ]; do echo "line $i ........................................................................................."; i=$((i+1)); done
echo FINAL-LINE`)))
	r := e.waitState(e.run("MIL/flood"), contract.CheckStatePassed)
	out := tail(r)
	if len(out) > checks.TailBytes+64 || !strings.HasPrefix(out, "[earlier output truncated]\n") || !strings.HasSuffix(out, "FINAL-LINE\n") {
		t.Fatalf("len=%d head=%q tail=%q", len(out), out[:40], out[len(out)-40:])
	}
	// an endless writer is stopped by the timeout and still leaves only a bounded tail
	e.load(chk("flood", 60, e.script("flood", `yes "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"`)))
	id := e.run("MIL/flood")
	e.waitState(id, contract.CheckStateRunning)
	for e.clk.armed() < 1 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // let it write a lot
	e.clk.Advance(60 * time.Second)
	r = e.waitState(id, contract.CheckStateTimedOut)
	if len(tail(r)) > checks.TailBytes+128 {
		t.Fatalf("stored %d bytes", len(tail(r)))
	}
}

func TestOutputIsRedactedAndSanitised(t *testing.T) {
	e := newEnv(t)
	e.load(chk("leaky", 30, e.script("leaky", `echo "token ghp_abcdefghijklmnopqrstuvwxyz0123456789 here"
echo "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"
printf 'plain \033[31mred\033[0m \033]0;title\007 bell\007 nul\000 end\r\n'
printf '{"injected":"json"}\n\342\200\250line-separator\n'
printf 'bad utf8 \377\376 done\n'`)))
	r := e.waitState(e.run("MIL/leaky"), contract.CheckStatePassed)
	out := tail(r)
	for _, secret := range []string{"ghp_abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz123456"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret stored: %q", out)
		}
	}
	for _, c := range []string{"\x1b", "\x07", "\x00", "\r", " ", "title"} {
		if strings.Contains(out, c) {
			t.Fatalf("control sequence %q survived: %q", c, out)
		}
	}
	if !strings.Contains(out, "plain red") || !strings.Contains(out, "bad utf8") {
		t.Fatalf("%q", out)
	}
	// the stored text round-trips through the JSON event/API encoding
	if e.count(`SELECT count(*) FROM check_runs WHERE json_valid(json_quote(output_tail))`) != 1 {
		t.Fatal("json")
	}
}

func TestEnvironmentTailsNeverReachLogsOrEvents(t *testing.T) {
	e := newEnv(t)
	e.load(chk("env", 30, e.script("envdump", `env | sort`)))
	r := e.waitState(e.run("MIL/env"), contract.CheckStatePassed)
	for _, ev := range e.pub.of("check.finished") {
		if strings.Contains(string(ev.Data), "LOGIN_ONLY") || strings.Contains(string(ev.Data), "output") {
			t.Fatalf("events carry no output: %s", ev.Data)
		}
	}
	_ = r
}

func TestRecordsGitHeadAndDirtyWhenKnown(t *testing.T) {
	e := newEnv(t)
	e.script("ok", "exit 0")
	e.load(chk("ok", 30, filepath.Join(e.bin, "ok")))
	r := e.waitState(e.run("MIL/ok"), contract.CheckStatePassed)
	if r.HeadOID != nil || r.Dirty != nil {
		t.Fatalf("a project without git state records unknown, not a guess: %+v", r)
	}
	now := time.Now().UnixMilli()
	head := strings.Repeat("a", 40)
	if err := e.st.WriteNow(bg, func(ctx ctxT, tx txT) error {
		if _, err := store.Repositories.Upsert(ctx, tx, store.Repository{ID: "R", RootPath: e.proj, FirstSeenAt: now, LastSeenAt: now}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE projects SET repository_id='R' WHERE path=?`, e.proj); err != nil {
			return err
		}
		return store.GitStates.Upsert(ctx, tx, store.GitState{RepositoryID: "R", HeadOID: &head, Untracked: 2, CollectedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	r = e.waitState(e.run("MIL/ok"), contract.CheckStatePassed)
	if r.HeadOID == nil || *r.HeadOID != head || r.Dirty == nil || !*r.Dirty {
		t.Fatalf("%+v", r)
	}
	// a git error means unknown again
	if err := e.st.WriteNow(bg, func(ctx ctxT, tx txT) error { return store.GitStates.SetError(ctx, tx, "R", "git: boom", now) }); err != nil {
		t.Fatal(err)
	}
	r = e.waitState(e.run("MIL/ok"), contract.CheckStatePassed)
	if r.HeadOID != nil {
		t.Fatalf("%+v", r)
	}
}

func TestRecoverMarksInterruptedRunsCancelled(t *testing.T) {
	e := newEnv(t)
	e.load(chk("a", 30, e.script("a", "exit 0")))
	now := time.Now().UnixMilli()
	p, _ := store.Projects.ByPath(bg, e.st.Read(), e.proj)
	if err := e.st.WriteNow(bg, func(ctx ctxT, tx txT) error {
		id := "MIL/a"
		for _, s := range []contract.CheckState{contract.CheckStateQueued, contract.CheckStateRunning} {
			if err := store.CheckRuns.Insert(ctx, tx, store.CheckRun{ID: "stale-" + string(s), CheckID: &id, ProjectID: p.ID, Trigger: contract.CheckTriggerPhone, State: s, StartedAt: &now}); err != nil {
				return err
			}
		}
		return store.CheckRuns.Insert(ctx, tx, store.CheckRun{ID: "obs", ProjectID: p.ID, Trigger: contract.CheckTriggerObservedClaude, State: contract.CheckStateObserved, StartedAt: &now})
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.r.Recover(bg); err != nil {
		t.Fatal(err)
	}
	if e.row("stale-queued").State != contract.CheckStateCancelled || e.row("stale-running").State != contract.CheckStateCancelled || e.row("obs").State != contract.CheckStateObserved {
		t.Fatal("recovery")
	}
}
