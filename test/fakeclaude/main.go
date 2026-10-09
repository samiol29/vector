// Command fakeclaude stands in for Claude Code in end-to-end tests. It is a long-lived process (so its pid is the parent the real
// `vector hook` shim records, exactly as Claude Code's is) that reads one JSON command per line on stdin, runs the REAL shim
// (`<vector> hook <Event>`, exec form, payload on stdin, no TTY) and answers one JSON line per command on stdout. Killing it without a
// SessionEnd is how a test simulates Claude exiting.
//
//	{"id":"1","event":"PermissionRequest","payload":{...}}   ->   {"id":"1","stdout":"{...}","exit":0,"ms":12}
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"
)

type command struct {
	ID      string          `json:"id"`
	Event   string          `json:"event"`
	Payload json.RawMessage `json:"payload"`
	Bridge  string          `json:"bridge,omitempty"` // CLAUDE_CODE_BRIDGE_SESSION_ID for this call
}

type reply struct {
	ID     string `json:"id"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr,omitempty"`
	Exit   int    `json:"exit"`
	MS     int64  `json:"ms"`
}

func main() {
	vector := flag.String("vector", "", "path of the vector binary")
	home := flag.String("home", "", "VECTOR_HOME")
	flag.Parse()
	if *vector == "" || *home == "" {
		fmt.Fprintln(os.Stderr, "fakeclaude: --vector and --home are required")
		os.Exit(2)
	}
	var mu sync.Mutex
	out := json.NewEncoder(os.Stdout)
	send := func(r reply) {
		mu.Lock()
		defer mu.Unlock()
		_ = out.Encode(r)
	}
	var wg sync.WaitGroup
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
	for sc.Scan() {
		var c command
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			send(reply{Exit: -1, Stderr: "bad command: " + err.Error()})
			continue
		}
		wg.Add(1)
		go func() { // hooks of one Claude run concurrently (async hooks do not wait for each other)
			defer wg.Done()
			send(run(*vector, *home, c))
		}()
	}
	wg.Wait()
}

func run(vector, home string, c command) reply {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, vector, "hook", c.Event) //nolint:gosec // the test binary under test
	cmd.Stdin = bytes.NewReader(c.Payload)
	env := append(os.Environ(), "VECTOR_HOME="+home)
	if c.Bridge != "" {
		env = append(env, "CLAUDE_CODE_BRIDGE_SESSION_ID="+c.Bridge)
	}
	cmd.Env = env
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	start := time.Now()
	err := cmd.Run()
	r := reply{ID: c.ID, Stdout: so.String(), Stderr: se.String(), MS: time.Since(start).Milliseconds()}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		r.Exit = ee.ExitCode()
	} else if err != nil {
		r.Exit, r.Stderr = -1, err.Error()
	}
	return r
}
