// THROWAWAY Phase 0 spike. Logging-only hook shim. Not part of the permanent implementation.
// Usage (exec form): hookdump <Event>
// Env: SPIKE_LOG (ndjson path), SPIKE_PERM_SLEEP (seconds, PermissionRequest only),
//
//	SPIKE_PERM_DECISION (allow|deny|none), SPIKE_TAG (free label)
package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func ps(pid int, field string) string {
	out, _ := exec.Command("ps", "-o", field+"=", "-p", strconv.Itoa(pid)).Output()
	return strings.TrimSpace(string(out))
}

// fast path (SPIKE_FAST=1, async events only): stdin -> unix socket frame -> exit. Mirrors the spec shim; no ps calls, no file log.
func fast(event string, in []byte) {
	var raw struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(in, &raw)
	fr, _ := json.Marshal(map[string]any{"v": 1, "type": "hook", "event": event, "session": raw.SessionID, "shim_ts": time.Now().Format(time.RFC3339Nano), "raw_bytes": len(in)})
	if cf := os.Getenv("SPIKE_COUNT"); cf != "" {
		if f, err := os.OpenFile(cf, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			f.WriteString(event + "\n")
			f.Close()
		}
	}
	c, err := net.DialTimeout("unix", os.Getenv("SPIKE_SOCK"), 50*time.Millisecond)
	if err != nil {
		if sp := os.Getenv("SPIKE_SPOOL"); sp != "" { // spool fallback
			if f, e := os.OpenFile(sp, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); e == nil {
				f.Write(append(fr, '\n'))
				f.Close()
			}
		}
		return
	}
	c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	c.Write(append(fr, '\n'))
	c.Close()
}

func main() {
	start := time.Now()
	event := ""
	if len(os.Args) > 1 {
		event = os.Args[1]
	}
	in, _ := io.ReadAll(os.Stdin)
	if os.Getenv("SPIKE_FAST") == "1" && event != "PermissionRequest" {
		fast(event, in)
		return
	}
	var raw any
	if json.Unmarshal(in, &raw) != nil {
		raw = string(in)
	}
	ppid := os.Getppid()
	var chain []map[string]string
	p := ppid
	for i := 0; i < 6 && p > 1; i++ {
		chain = append(chain, map[string]string{"pid": strconv.Itoa(p), "comm": ps(p, "comm"), "start": ps(p, "lstart")})
		n, _ := strconv.Atoi(ps(p, "ppid"))
		p = n
	}
	var envNames []string
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if strings.HasPrefix(k, "CLAUDE") || strings.HasPrefix(k, "ANTHROPIC") {
			envNames = append(envNames, k)
		}
	}
	rec := map[string]any{
		"event": event, "tag": os.Getenv("SPIKE_TAG"), "t_start": start.Format(time.RFC3339Nano),
		"ppid": ppid, "ppid_comm": ps(ppid, "comm"), "chain": chain, "args": os.Args,
		"bridge_session_id":  os.Getenv("CLAUDE_CODE_BRIDGE_SESSION_ID"),
		"claude_code_remote": os.Getenv("CLAUDE_CODE_REMOTE"), "env_claude_names": envNames,
		"stdin_bytes": len(in), "raw": raw,
	}
	decision := os.Getenv("SPIKE_PERM_DECISION")
	logRec := func(phase string) {
		rec["phase"] = phase
		rec["t_log"] = time.Now().Format(time.RFC3339Nano)
		if lp := os.Getenv("SPIKE_LOG"); lp != "" {
			if f, err := os.OpenFile(lp, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				b, _ := json.Marshal(rec)
				f.Write(append(b, '\n'))
				f.Close()
			}
		}
	}
	if event == "PermissionRequest" {
		logRec("start")
		sc := make(chan os.Signal, 4)
		signal.Notify(sc, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGPIPE)
		go func() { s := <-sc; rec["signal"] = s.String(); logRec("signalled"); os.Exit(0) }()
		if s, _ := strconv.ParseFloat(os.Getenv("SPIKE_PERM_SLEEP"), 64); s > 0 {
			time.Sleep(time.Duration(s * float64(time.Second)))
		}
		if o := os.Getenv("SPIKE_PERM_OUTPUT"); o != "" {
			os.Stdout.WriteString(o)
			rec["output_override"] = o
		} else if decision == "allow" || decision == "deny" {
			out := map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PermissionRequest",
				"decision": map[string]any{"behavior": decision, "message": "spike"}}}
			b, _ := json.Marshal(out)
			os.Stdout.Write(b)
		}
		rec["decision_printed"] = decision
	}
	rec["t_end"] = time.Now().Format(time.RFC3339Nano)
	logRec("end")
}
