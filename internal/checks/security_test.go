package checks_test

import (
	"encoding/json"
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

// Arguments full of shell syntax are delivered to the program byte for byte and never interpreted.
func TestShellMetacharactersInArgumentsAreInert(t *testing.T) {
	e := newEnv(t)
	sentinel := filepath.Join(e.proj, "PWNED")
	args := []string{"; touch " + sentinel, "&& touch " + sentinel, "| touch " + sentinel, "$(touch " + sentinel + ")", "`touch " + sentinel + "`",
		"> " + sentinel, "../../../etc/passwd", "/etc/passwd", "--output=" + sentinel, "FOO=bar", "*", "~", "$HOME", "a\nb"}
	argv := append([]string{e.script("echoargs", `for a in "$@"; do printf '[%s]\n' "$a"; done`)}, args...)
	e.load(chk("args", 30, argv...))
	r := e.waitState(e.run("MIL/args"), contract.CheckStatePassed)
	if _, err := os.Stat(sentinel); err == nil {
		t.Fatal("an argument was executed")
	}
	out := tail(r)
	for _, want := range []string{"[; touch ", "[&& touch ", "[$(touch ", "[`touch ", "[*]", "[~]", "[$HOME]", "[../../../etc/passwd]"} {
		if !strings.Contains(out, want) {
			t.Errorf("argument %q was altered or dropped: %q", want, out)
		}
	}
}

// Everything that can reach Run from outside is a check id and a trigger; neither selects a command.
func TestOnlyConfiguredChecksCanRunWhateverTheRequestSays(t *testing.T) {
	e := newEnv(t)
	sentinel := filepath.Join(e.proj, "PWNED")
	remoteOff := e.script("private", "touch "+sentinel)
	e.load(chk("ok", 30, e.script("ok", "exit 0")), checks.CheckConfig{Name: "private", Argv: []string{remoteOff}, TimeoutS: 5, RemoteTrigger: ptr(false)})
	hostile := []string{"", "MIL", "MIL/", "/MIL/ok", "MIL/ok ", "mil/ok", "MIL/ok; touch " + sentinel, "MIL/$(touch " + sentinel + ")", "../MIL/ok", "MIL/../MIL/ok",
		"/bin/sh", "/bin/sh -c id", "sh", "touch " + sentinel, "MIL/ok\x00", "MIL/ok\nMIL/private", "' OR 1=1 --", filepath.Join(e.bin, "ok")}
	for _, id := range hostile {
		if _, err := e.r.Run(bg, id, contract.CheckTriggerPhone); !errors.Is(err, checks.ErrUnknownCheck) {
			t.Errorf("%q: %v", id, err)
		}
	}
	// a configured check the owner did not expose to the phone
	if _, err := e.r.Run(bg, "MIL/private", contract.CheckTriggerPhone); !errors.Is(err, checks.ErrNotRemote) {
		t.Fatalf("remote_trigger=false must be enforced by the runner itself: %v", err)
	}
	// triggers that no caller may choose
	for _, tr := range []contract.CheckTrigger{contract.CheckTriggerObservedClaude, "", "root", "phone; id"} {
		if _, err := e.r.Run(bg, "MIL/ok", tr); !errors.Is(err, checks.ErrBadTrigger) {
			t.Errorf("trigger %q: %v", tr, err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(sentinel); err == nil {
		t.Fatal("a rejected request started a process")
	}
	if n := e.count(`SELECT count(*) FROM check_runs`); n != 0 {
		t.Fatalf("%d rows for rejected requests", n)
	}
}

// The cli trigger may run a check that is not exposed to the phone (the owner at the Mac), but still only configured ones.
func TestCLITriggerRunsNonRemoteChecks(t *testing.T) {
	e := newEnv(t)
	e.load(checks.CheckConfig{Name: "private", Argv: []string{e.script("p", "exit 0")}, TimeoutS: 5, RemoteTrigger: ptr(false)})
	e.waitState(func() string {
		id, err := e.r.Run(bg, "MIL/private", contract.CheckTriggerCLI)
		must(t, err)
		return id
	}(), contract.CheckStatePassed)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The environment of a check is the login environment and nothing a request supplies.
func TestEnvironmentInjectionIsImpossible(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib")
	e := newEnv(t)
	e.load(chk("env", 30, e.script("dump", `echo "ld=[$LD_PRELOAD] dyld=[$DYLD_INSERT_LIBRARIES] bash_env=[$BASH_ENV]"`)))
	r := e.waitState(e.run("MIL/env"), contract.CheckStatePassed)
	if !strings.Contains(tail(r), "ld=[] dyld=[] bash_env=[]") {
		t.Fatalf("%q", tail(r))
	}
}

// A project path that the configuration validator accepts is the only working directory.
func TestRunnerAPISurfaceTakesNoCommandCwdOrEnv(t *testing.T) {
	// compile-time documentation: these are the only methods the API and CLI use, and none takes argv, a path or env.
	var _ interface {
		Run(ctx ctxT, checkID string, trigger contract.CheckTrigger) (string, error)
		Cancel(ctx ctxT, runID string) error
	} = (*checks.Runner)(nil)
}

func TestRunsAreTiedToTheStoredProject(t *testing.T) {
	e := newEnv(t)
	e.load(chk("ok", 30, e.script("ok", "exit 0")))
	id := e.run("MIL/ok")
	e.waitState(id, contract.CheckStatePassed)
	r := e.row(id)
	p, err := store.Projects.ByID(bg, e.st.Read(), r.ProjectID)
	if err != nil || p.Path != e.proj || r.CheckID == nil || *r.CheckID != "MIL/ok" {
		t.Fatalf("%+v %v", r, err)
	}
	var argv string
	_ = e.st.Read().QueryRowContext(bg, `SELECT argv FROM check_definitions WHERE id='MIL/ok'`).Scan(&argv)
	var parsed []string
	if json.Unmarshal([]byte(argv), &parsed) != nil || len(parsed) != 1 {
		t.Fatalf("%s", argv)
	}
}

// ---------------------------------------------------------------- passive observation

func (e *env) obsSession(id string) {
	e.t.Helper()
	p, err := store.Projects.ByPath(bg, e.st.Read(), e.proj)
	if err != nil {
		e.t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	pid := p.ID
	if err := e.st.WriteNow(bg, func(ctx ctxT, tx txT) error {
		return store.Sessions.Insert(ctx, tx, store.Session{ID: id, ClaudeSessionID: "c-" + id, ProjectID: &pid, Status: contract.SessionStatusWorking, StartedAt: now, LastEventAt: now, DiscoveredVia: "hook"})
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) toolEvent(typ, sessionID, toolUse string, data any) contract.EventEnvelope {
	p, _ := store.Projects.ByPath(bg, e.st.Read(), e.proj)
	b, _ := json.Marshal(data)
	env := contract.EventEnvelope{Type: typ, SessionID: &sessionID, ProjectID: &p.ID, Data: b}
	if toolUse != "" {
		env.Source.ToolUseID = &toolUse
	}
	return env
}

func started(command string) contract.DataToolStarted {
	d, _ := json.Marshal(map[string]string{"command": command})
	return contract.DataToolStarted{Tool: "Bash", Summary: command, Detail: d}
}

func (e *env) observed() []store.CheckRun {
	e.t.Helper()
	rows, err := e.st.Read().QueryContext(bg, `SELECT id FROM check_runs WHERE trigger='observed_claude' ORDER BY started_at, id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []store.CheckRun
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		out = append(out, e.row(id))
	}
	return out
}

func (e *env) waitObserved(n int) []store.CheckRun {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if o := e.observed(); len(o) == n {
			return o
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("want %d observed runs, have %d", n, len(e.observed()))
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestPassiveObservation(t *testing.T) {
	e := newEnv(t)
	e.load(chk("test", 30, "npm", "test", "--silent"), chk("lint", 30, "npx", "eslint", "."))
	e.obsSession("S1")
	e.r.Observe(e.toolEvent("tool.started", "S1", "toolu_1", started("npm test --silent")))
	o := e.waitObserved(1)
	r := o[0]
	if r.CheckID != nil || r.State != contract.CheckStateObserved || r.Trigger != contract.CheckTriggerObservedClaude || r.SessionID == nil || *r.SessionID != "S1" || r.ExitCode != nil || r.FinishedAt != nil {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(tail(r), "MIL/test") {
		t.Fatalf("%q", tail(r))
	}
	e.r.Observe(e.toolEvent("tool.succeeded", "S1", "toolu_1", contract.DataToolSucceeded{Tool: "Bash"}))
	deadline := time.Now().Add(5 * time.Second)
	for e.row(r.ID).FinishedAt == nil && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	f := e.row(r.ID)
	if f.FinishedAt == nil || f.State != contract.CheckStateObserved || f.ExitCode != nil || !strings.HasSuffix(tail(f), ": ok") {
		t.Fatalf("%+v %q", f, tail(f))
	}
	if len(e.pub.of("check.observed")) != 2 {
		t.Fatalf("%d", len(e.pub.of("check.observed")))
	}
	if e.n.count() != 0 {
		t.Fatal("observed runs never notify")
	}
}

func TestPassiveObservationFailureIsUnverified(t *testing.T) {
	e := newEnv(t)
	e.load(chk("test", 30, "npm", "test"))
	e.obsSession("S1")
	e.r.Observe(e.toolEvent("tool.started", "S1", "t1", started("cd web && npm test")))
	r := e.waitObserved(1)[0]
	e.r.Observe(e.toolEvent("tool.failed", "S1", "t1", contract.DataToolFailed{Tool: "Bash", ErrorPreview: "x"}))
	deadline := time.Now().Add(5 * time.Second)
	for e.row(r.ID).FinishedAt == nil && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	f := e.row(r.ID)
	if f.ExitCode != nil || !strings.HasSuffix(tail(f), "failed (exit code unverified)") {
		t.Fatalf("%q", tail(f))
	}
}

func TestPassiveObservationMatchesOnlyConfiguredCommands(t *testing.T) {
	e := newEnv(t)
	e.load(chk("test", 30, "npm", "test"))
	e.obsSession("S1")
	for i, cmd := range []string{"npm install", "echo npm test", "npm", "pnpm test", "ls; echo npm testing", "git commit -m 'npm test'"} {
		e.r.Observe(e.toolEvent("tool.started", "S1", "n"+string(rune('a'+i)), started(cmd)))
	}
	// other tools, other event types, events without session/project
	e.r.Observe(e.toolEvent("tool.started", "S1", "x", contract.DataToolStarted{Tool: "Read", Summary: "npm test"}))
	e.r.Observe(contract.EventEnvelope{Type: "tool.started", Data: json.RawMessage(`{"tool":"Bash"}`)})
	e.r.Observe(e.toolEvent("tool.started", "S1", "bad", contract.DataToolStarted{Tool: "Bash", Detail: json.RawMessage(`"not an object"`)}))
	time.Sleep(100 * time.Millisecond)
	if n := len(e.observed()); n != 0 {
		t.Fatalf("%d observations for unrelated commands", n)
	}
	for _, cmd := range []string{"npm test", "npm test -- --watch=false", "npm test && npm run build", "cd x; npm test"} {
		if _, ok := checks.MatchObserved(cmd, e.r.Definitions()); !ok {
			t.Errorf("%q should match", cmd)
		}
	}
}

func TestObservedRunsNeverOverrideARealRunsStatus(t *testing.T) {
	e := newEnv(t)
	bad := e.script("bad", "exit 1")
	e.load(chk("test", 30, bad))
	e.waitState(e.run("MIL/test"), contract.CheckStateFailed)
	e.obsSession("S1")
	e.r.Observe(e.toolEvent("tool.started", "S1", "t1", started(bad)))
	e.waitObserved(1)
	p, _ := store.Projects.ByPath(bg, e.st.Read(), e.proj)
	latest, err := store.CheckRuns.LatestPerCheck(bg, e.st.Read(), p.ID)
	if err != nil || len(latest) != 1 || latest[0].State != contract.CheckStateFailed {
		t.Fatalf("%+v %v", latest, err)
	}
}

func TestObservationQueueNeverBlocksIngest(t *testing.T) {
	e := newEnv(t)
	e.load(chk("test", 30, "npm", "test"))
	e.obsSession("S1")
	start := time.Now()
	for i := 0; i < 5000; i++ {
		e.r.Observe(e.toolEvent("tool.started", "S1", "t", started("npm test")))
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("Observe blocked: %v", time.Since(start))
	}
}
