package checks_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// gate is a script that records it started, then waits for a release file.
func (e *env) gate(name string) (script, started, release string) {
	started = filepath.Join(e.bin, name+".started")
	release = filepath.Join(e.bin, name+".release")
	script = e.script(name, `echo "$$" > `+started+`.tmp; mv `+started+`.tmp `+started+`
while [ ! -f `+release+` ]; do sleep 0.02; done`)
	return
}

func open(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, []byte("go"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSameCheckQueuesOneFollowUpAndCoalescesTheRest(t *testing.T) {
	e := newEnv(t)
	s, started, release := e.gate("g")
	e.load(chk("g", 60, s))
	first := e.run("MIL/g")
	waitFile(t, started)
	second := e.run("MIL/g") // while running: queued behind it
	if second == first {
		t.Fatal("a trigger during a run queues a follow-up")
	}
	for i := 0; i < 20; i++ {
		if e.run("MIL/g") != second {
			t.Fatal("a trigger while a run is queued returns the queued run")
		}
	}
	if e.row(first).State != contract.CheckStateRunning || e.row(second).State != contract.CheckStateQueued {
		t.Fatalf("%s %s", e.row(first).State, e.row(second).State)
	}
	if n := e.count(`SELECT count(*) FROM check_runs`); n != 2 {
		t.Fatalf("%d rows for 22 triggers", n)
	}
	open(t, release)
	e.waitState(first, contract.CheckStatePassed)
	e.waitState(second, contract.CheckStatePassed)
	if n := e.count(`SELECT count(*) FROM check_runs`); n != 2 {
		t.Fatalf("%d", n)
	}
}

func TestOneRunPerProjectDifferentProjectsInParallel(t *testing.T) {
	e := newEnv(t)
	other := realDir(t)
	a, aStarted, aRelease := e.gate("a")
	b, bStarted, bRelease := e.gate("b")
	c, cStarted, cRelease := e.gate("c")
	if err := e.r.Reload(bg, []checks.ProjectConfig{
		{Path: e.proj, Name: "MIL", Checks: []checks.CheckConfig{chk("a", 60, a), chk("b", 60, b)}},
		{Path: other, Name: "OTHER", Checks: []checks.CheckConfig{chk("c", 60, c)}},
	}); err != nil {
		t.Fatal(err)
	}
	ra, rb := e.run("MIL/a"), e.run("MIL/b")
	rc := e.run("OTHER/c")
	waitFile(t, aStarted)
	waitFile(t, cStarted) // a different project runs at the same time
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(bStarted); err == nil || e.row(rb).State != contract.CheckStateQueued {
		t.Fatal("two checks of one project must not run together")
	}
	open(t, aRelease)
	e.waitState(ra, contract.CheckStatePassed)
	waitFile(t, bStarted) // the next in line starts once the project is free
	open(t, bRelease)
	open(t, cRelease)
	e.waitState(rb, contract.CheckStatePassed)
	e.waitState(rc, contract.CheckStatePassed)
}

func TestGlobalConcurrencyLimit(t *testing.T) {
	e := newEnv(t, func(c *checks.Config) { c.MaxParallel = 2 })
	var cfgs []checks.ProjectConfig
	var starts, releases []string
	for i := 0; i < 4; i++ {
		s, st, rl := e.gate("g" + string(rune('0'+i)))
		cfgs = append(cfgs, checks.ProjectConfig{Path: realDir(t), Name: "P" + string(rune('0'+i)), Checks: []checks.CheckConfig{chk("g", 60, s)}})
		starts, releases = append(starts, st), append(releases, rl)
	}
	if err := e.r.Reload(bg, cfgs); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 0; i < 4; i++ {
		ids = append(ids, e.run("P"+string(rune('0'+i))+"/g"))
	}
	waitFile(t, starts[0])
	waitFile(t, starts[1])
	time.Sleep(50 * time.Millisecond)
	for _, s := range starts[2:] {
		if _, err := os.Stat(s); err == nil {
			t.Fatal("more than MaxParallel checks ran at once")
		}
	}
	open(t, releases[0])
	waitFile(t, starts[2])
	open(t, releases[1])
	waitFile(t, starts[3])
	open(t, releases[2])
	open(t, releases[3])
	for _, id := range ids {
		e.waitState(id, contract.CheckStatePassed)
	}
}

func TestCancelQueuedRunWhileAnotherRuns(t *testing.T) {
	e := newEnv(t)
	s, started, release := e.gate("g")
	e.load(chk("g", 60, s))
	first := e.run("MIL/g")
	waitFile(t, started)
	queued := e.run("MIL/g")
	if err := e.r.Cancel(bg, queued); err != nil {
		t.Fatal(err)
	}
	r := e.waitState(queued, contract.CheckStateCancelled)
	if r.StartedAt != nil || r.FinishedAt == nil {
		t.Fatalf("a queued run that is cancelled never started: %+v", r)
	}
	if e.row(first).State != contract.CheckStateRunning {
		t.Fatal("cancelling the queued run disturbed the running one")
	}
	again := e.run("MIL/g") // a new follow-up can be queued after the cancel
	if again == queued || again == first {
		t.Fatal("cancelled run must leave the queue")
	}
	open(t, release)
	e.waitState(first, contract.CheckStatePassed)
	e.waitState(again, contract.CheckStatePassed)
}

func TestShutdownDuringExecutionKillsProcessesAndCancelsRuns(t *testing.T) {
	e := newEnv(t)
	pidf := filepath.Join(e.bin, "sd.pid")
	long := e.script("long", `sleep 300 &
echo "$!" > `+pidf+`
wait`)
	other, _, _ := e.gate("other")
	if err := e.r.Reload(bg, []checks.ProjectConfig{
		{Path: e.proj, Name: "MIL", Checks: []checks.CheckConfig{chk("long", 600, long), chk("queued", 60, other)}},
	}); err != nil {
		t.Fatal(err)
	}
	running := e.run("MIL/long")
	child := atoi(t, waitFile(t, pidf))
	queued := e.run("MIL/queued")
	e.r.Close()
	if e.row(running).State != contract.CheckStateCancelled || e.row(queued).State != contract.CheckStateCancelled {
		t.Fatalf("%s %s", e.row(running).State, e.row(queued).State)
	}
	waitDead(t, child)
	if _, err := e.r.Run(bg, "MIL/long", contract.CheckTriggerPhone); !errors.Is(err, checks.ErrClosed) {
		t.Fatalf("%v", err)
	}
	e.r.Close() // idempotent
}

func TestReloadCancelsRunsOfRemovedOrChangedChecks(t *testing.T) {
	e := newEnv(t)
	s, started, _ := e.gate("g")
	keep := e.script("keep", "exit 0")
	e.load(chk("g", 60, s), chk("keep", 60, keep))
	running := e.run("MIL/g")
	waitFile(t, started)
	queuedBehind := e.run("MIL/g")
	e.load(chk("keep", 60, keep)) // g removed
	e.waitState(running, contract.CheckStateCancelled)
	e.waitState(queuedBehind, contract.CheckStateCancelled)
	if _, err := e.r.Run(bg, "MIL/g", contract.CheckTriggerPhone); !errors.Is(err, checks.ErrUnknownCheck) {
		t.Fatalf("%v", err)
	}
	// the removed definition stays in the table for its history but can no longer be triggered from the phone
	d, err := store.CheckDefinitions.Get(bg, e.st.Read(), "MIL/g")
	if err != nil || d.RemoteTrigger {
		t.Fatalf("%+v %v", d, err)
	}
	e.waitState(e.run("MIL/keep"), contract.CheckStatePassed)
}

func TestInvalidReloadChangesNothing(t *testing.T) {
	e := newEnv(t)
	ok := e.script("ok", "exit 0")
	e.load(chk("ok", 30, ok))
	err := e.r.Reload(bg, []checks.ProjectConfig{{Path: e.proj, Name: "MIL", Checks: []checks.CheckConfig{chk("ok", 30, ok), chk("evil", 30, "sh", "-c", "id")}}})
	if err == nil {
		t.Fatal("accepted")
	}
	if len(e.r.Definitions()) != 1 {
		t.Fatalf("a rejected configuration must not be partially applied: %+v", e.r.Definitions())
	}
	if _, err := store.CheckDefinitions.Get(bg, e.st.Read(), "MIL/evil"); err == nil {
		t.Fatal("mirrored an invalid definition")
	}
	e.waitState(e.run("MIL/ok"), contract.CheckStatePassed)
}

func TestConcurrentTriggersAreSafe(t *testing.T) {
	e := newEnv(t, func(c *checks.Config) { c.MaxParallel = 8 })
	var cfgs []checks.ProjectConfig
	for i := 0; i < 6; i++ {
		cfgs = append(cfgs, checks.ProjectConfig{Path: realDir(t), Name: "P" + string(rune('A'+i)), Checks: []checks.CheckConfig{chk("t", 30, e.script("quick"+string(rune('a'+i)), "exit 0"))}})
	}
	if err := e.r.Reload(bg, cfgs); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	for g := 0; g < 8; g++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 15; i++ {
				_, _ = e.r.Run(bg, "P"+string(rune('A'+(g+i)%6))+"/t", contract.CheckTriggerCLI)
			}
		}()
	}
	for g := 0; g < 8; g++ {
		<-done
	}
	deadline := time.Now().Add(20 * time.Second)
	for e.count(`SELECT count(*) FROM check_runs WHERE state IN ('queued','running')`) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("runs never drained")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if e.count(`SELECT count(*) FROM check_runs WHERE state='passed'`) < 6 {
		t.Fatal("too few runs")
	}
}
