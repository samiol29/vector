// Package hookshim implements `vector hook <Event>` (§5.3): the process Claude Code spawns for every hook
// event. It must start fast, never block Claude Code (except for PermissionRequest, which waits for the
// daemon), never print anything except one valid decision, never write to stderr unless VECTOR_DEBUG=1, and
// never exit non-zero. Every failure degrades to "no decision" / a spooled frame.
//
// It imports only internal/ipc and the standard library (enforced by internal/archtest).
package hookshim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/ipc"
)

// Options are the shim's inputs; Run fills defaults for zero values.
type Options struct {
	Event          string
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	Env            ipc.Env
	Now            func() time.Time
	Getppid        func() int
	Dial           func(network, addr string, timeout time.Duration) (net.Conn, error)
	ConnectTimeout time.Duration // 50 ms (§5.3 step 3)
	WriteTimeout   time.Duration // 50 ms
	HardCap        time.Duration // 125 s (§5.3 step 4)
	PermissionSlop time.Duration // 5 s added to the daemon's hold
}

// MaxRawBytes is the largest payload forwarded verbatim; bigger inputs are truncated to fit one frame.
const MaxRawBytes = ipc.MaxFrameBytes - 16<<10

func (o *Options) defaults() {
	if o.Stdin == nil {
		o.Stdin = strings.NewReader("")
	}
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	if o.Env == nil {
		o.Env = os.Getenv
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Getppid == nil {
		o.Getppid = os.Getppid
	}
	if o.Dial == nil {
		o.Dial = net.DialTimeout
	}
	if o.ConnectTimeout == 0 {
		o.ConnectTimeout = 50 * time.Millisecond
	}
	if o.WriteTimeout == 0 {
		o.WriteTimeout = 50 * time.Millisecond
	}
	if o.HardCap == 0 {
		o.HardCap = 125 * time.Second
	}
	if o.PermissionSlop == 0 {
		o.PermissionSlop = 5 * time.Second
	}
}

// Run executes the shim and returns the process exit code, which is always 0.
func Run(o Options) (exit int) {
	o.defaults()
	dbg := newDebug(o)
	defer dbg.close()
	defer func() {
		if p := recover(); p != nil {
			dbg.logf("panic: %v", p)
		}
		exit = 0
	}()

	event := sanitizeEvent(o.Event)
	in := readStdin(o.Stdin)
	raw, truncated := CapRaw(in)

	ppid := o.Getppid()
	start, _ := ipc.ProcessStartUS(ppid)
	frame := ipc.NewHookFrame(ipc.HookInfo{
		Event: event, Permission: event == "PermissionRequest", Raw: raw, Truncated: truncated, Now: o.Now(), MonoNS: ipc.MonotonicNS(),
		PPID: ppid, PPIDStartUS: start, BridgeSessionID: o.Env("CLAUDE_CODE_BRIDGE_SESSION_ID"), ClaudeCodeRemote: o.Env("CLAUDE_CODE_REMOTE"),
	})
	line, err := ipc.Marshal(frame)
	if err != nil {
		dbg.logf("marshal: %v", err)
		return 0
	}
	sock, err := ipc.SocketPath(o.Env)
	if err != nil {
		dbg.logf("socket path: %v", err)
		return 0
	}
	if event == "PermissionRequest" {
		permission(o, dbg, sock, line)
		return 0
	}
	if err := deliver(o, sock, line); err != nil {
		dbg.logf("socket delivery failed (%v); spooling", err)
		if serr := ipc.SpoolAppend(ipc.SpoolDir(o.Env), line, o.Now()); serr != nil {
			dbg.logf("spool failed: %v", serr)
		}
	}
	return 0
}

// deliver writes one frame to the daemon within the §5.3 time budget.
func deliver(o Options, sock string, line []byte) error {
	c, err := o.Dial("unix", sock, o.ConnectTimeout)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetWriteDeadline(time.Now().Add(o.WriteTimeout))
	_, err = c.Write(line)
	return err
}

// permission implements §5.3 step 4. Any failure means "print nothing": the native prompt takes over.
func permission(o Options, dbg *debug, sock string, line []byte) {
	started := time.Now()
	c, err := o.Dial("unix", sock, o.ConnectTimeout)
	if err != nil {
		dbg.logf("daemon unreachable, no decision: %v", err)
		return
	}
	defer func() { _ = c.Close() }()
	_ = c.SetWriteDeadline(started.Add(o.WriteTimeout))
	if _, err := c.Write(line); err != nil {
		dbg.logf("write failed, no decision: %v", err)
		return
	}
	deadline := started.Add(o.HardCap)
	_ = c.SetReadDeadline(deadline)
	r := ipc.NewReader(c)
	for {
		rp, err := r.ReadReply()
		if err != nil {
			dbg.logf("no decision (%v)", err)
			return
		}
		switch string(rp.Type) {
		case "permission_ack":
			if rp.HoldSeconds != nil && *rp.HoldSeconds >= 0 {
				if d := started.Add(time.Duration(*rp.HoldSeconds)*time.Second + o.PermissionSlop); d.Before(deadline) {
					deadline = d
					_ = c.SetReadDeadline(deadline)
				}
			}
		case "permission_response":
			if len(rp.Output) == 0 {
				dbg.logf("daemon released: no decision")
				return
			}
			if err := ipc.ValidateHookOutput(rp.Output); err != nil {
				dbg.logf("refusing to print invalid output: %v", err)
				return
			}
			var buf bytes.Buffer
			if err := json.Compact(&buf, rp.Output); err != nil {
				return
			}
			_, _ = o.Stdout.Write(buf.Bytes()) // one write: never a partial decision
			dbg.logf("decision printed (%d bytes)", buf.Len())
			return
		}
	}
}

func sanitizeEvent(e string) string {
	if e == "" || len(e) > 64 {
		return "Unknown"
	}
	for _, r := range e {
		isWord := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_'
		if !isWord {
			return "Unknown"
		}
	}
	return e
}

// readStdin reads all of stdin. Anything past the first MaxRawBytes*4 is drained and discarded so Claude
// Code is never blocked on a full pipe, but only what is needed is kept in memory.
func readStdin(r io.Reader) []byte {
	const keep = MaxRawBytes * 4
	b, _ := io.ReadAll(io.LimitReader(r, keep+1))
	if len(b) > keep {
		_, _ = io.Copy(io.Discard, r)
	}
	return b
}

// ---------------------------------------------------------------- debug log

type debug struct {
	f *os.File
	o Options
}

func newDebug(o Options) *debug {
	d := &debug{o: o}
	if o.Env("VECTOR_DEBUG") != "1" {
		return d
	}
	dir := filepath.Join(ipc.Home(o.Env), "logs")
	if os.MkdirAll(dir, 0o700) == nil {
		d.f, _ = os.OpenFile(filepath.Join(dir, "shim.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	}
	return d
}

func (d *debug) logf(format string, args ...any) {
	if d.f == nil {
		return
	}
	fmt.Fprintf(d.f, "%s pid=%d event=%s ", d.o.Now().Format(time.RFC3339Nano), os.Getpid(), d.o.Event)
	fmt.Fprintf(d.f, format+"\n", args...)
}

func (d *debug) close() {
	if d.f != nil {
		_ = d.f.Close()
	}
}
