package api_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/api"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

func withBroker(bc api.BrokerConfig) opt {
	return func(c *api.Config) {
		bc.Events = api.StoreEvents{Store: c.Store}
		bc.Now = c.Now
		c.Broker = api.NewBroker(bc)
	}
}

type frame struct {
	id, event, data string
	retry           bool
}

type sse struct {
	t      *testing.T
	resp   *http.Response
	frames chan frame
	cancel context.CancelFunc
}

func (e *env) serve(t *testing.T) *httptest.Server {
	ts := httptest.NewServer(e.srv)
	t.Cleanup(ts.Close)
	return ts
}

func (e *env) openStream(t *testing.T, ts *httptest.Server, token, lastID, query string) *sse {
	t.Helper()
	s, err := e.tryStream(t, ts, token, lastID, query)
	if err != nil {
		t.Fatal(err)
	}
	if s.resp.StatusCode != 200 {
		t.Fatalf("stream status %d", s.resp.StatusCode)
	}
	return s
}

func (e *env) tryStream(t *testing.T, ts *httptest.Server, token, lastID, query string) (*sse, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hr, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+api.BasePath+"/stream"+query, nil)
	hr.Header.Set("Tailscale-User-Login", owner)
	hr.Header.Set("Authorization", "Bearer "+token)
	if lastID != "" {
		hr.Header.Set("Last-Event-ID", lastID)
	}
	resp, err := http.DefaultClient.Do(hr) //nolint:bodyclose // closed by sse.close, registered with t.Cleanup below
	if err != nil {
		cancel()
		return nil, err
	}
	s := &sse{t: t, resp: resp, frames: make(chan frame, 4096), cancel: cancel}
	t.Cleanup(s.close)
	if resp.StatusCode != 200 {
		return s, nil
	}
	go func() {
		defer close(s.frames)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
		var f frame
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if f != (frame{}) {
					s.frames <- f
				}
				f = frame{}
			case strings.HasPrefix(line, "id: "):
				f.id = line[4:]
			case strings.HasPrefix(line, "event: "):
				f.event = line[7:]
			case strings.HasPrefix(line, "data: "):
				f.data = line[6:]
			case strings.HasPrefix(line, "retry: "):
				f.retry = true
			}
		}
	}()
	return s, nil
}

func (s *sse) close() { s.cancel(); _ = s.resp.Body.Close() }

func (s *sse) next(d time.Duration) (frame, bool) {
	select {
	case f, ok := <-s.frames:
		return f, ok
	case <-time.After(d):
		s.t.Helper()
		s.t.Fatalf("no frame within %v", d)
		return frame{}, false
	}
}

// evSeqs reads n `ev` frames (skipping heartbeats) and returns their ids.
func (s *sse) evSeqs(n int) []int64 {
	s.t.Helper()
	var out []int64
	for len(out) < n {
		f, ok := s.next(5 * time.Second)
		if !ok {
			s.t.Fatalf("stream closed after %d of %d events", len(out), n)
		}
		if f.retry {
			continue
		}
		switch f.event {
		case "ev":
			var env contract.EventEnvelope
			if err := json.Unmarshal([]byte(f.data), &env); err != nil {
				s.t.Fatal(err)
			}
			id, _ := strconv.ParseInt(f.id, 10, 64)
			if id != env.Seq || env.Schema != "vector.event/1" {
				s.t.Fatalf("id %q does not match envelope seq %d", f.id, env.Seq)
			}
			out = append(out, id)
		case "hb":
		default:
			s.t.Fatalf("unexpected frame %+v", f)
		}
	}
	return out
}

func (s *sse) expectClosed() {
	s.t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-s.frames:
			if !ok {
				return
			}
		case <-deadline:
			s.t.Fatal("stream was not closed")
		}
	}
}

func seqs(from, to int64) []int64 {
	var out []int64
	for i := from; i <= to; i++ {
		out = append(out, i)
	}
	return out
}

func eq(a, b []int64) bool { return fmt.Sprint(a) == fmt.Sprint(b) }

func TestStreamLiveAndHeaders(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
	ts := e.serve(t)
	p := e.pair()
	s := e.openStream(t, ts, p.token, "", "")
	if ct := s.resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	if s.resp.Header.Get("Cache-Control") != "no-store" || s.resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("headers %v", s.resp.Header)
	}
	if f, _ := s.next(2 * time.Second); !f.retry {
		t.Fatalf("first frame must set retry: %+v", f)
	}
	for i := 0; i < 5; i++ {
		e.addEvent("")
	}
	if got := s.evSeqs(5); !eq(got, seqs(1, 5)) {
		t.Fatalf("%v", got)
	}
}

func TestStreamResumeReplaysBacklogInOrder(t *testing.T) {
	for name, c := range map[string]struct{ header, query string }{"Last-Event-ID": {"4", ""}, "since": {"", "?since=4"}, "header wins": {"4", "?since=9"}} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
			ts := e.serve(t)
			p := e.pair()
			for i := 0; i < 10; i++ {
				e.addEvent("")
			}
			s := e.openStream(t, ts, p.token, c.header, c.query)
			if got := s.evSeqs(6); !eq(got, seqs(5, 10)) {
				t.Fatalf("backlog %v", got)
			}
			e.addEvent("")
			if got := s.evSeqs(1); !eq(got, []int64{11}) {
				t.Fatalf("live after backlog: %v", got)
			}
		})
	}
}

func (e *env) waitStreams(t *testing.T, deviceID string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for e.srv.Broker().Streams(deviceID) != n {
		if time.Now().After(deadline) {
			t.Fatalf("device holds %d streams, want %d", e.srv.Broker().Streams(deviceID), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStreamResumeAtExactlyLastSeqReplaysNothing(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
	ts := e.serve(t)
	p := e.pair()
	for i := 0; i < 3; i++ {
		e.addEvent("")
	}
	s := e.openStream(t, ts, p.token, "3", "")
	e.addEvent("")
	if got := s.evSeqs(1); !eq(got, []int64{4}) {
		t.Fatalf("%v", got)
	}
}

func (s *sse) expectReset(wantLast int64) {
	s.t.Helper()
	for {
		f, ok := s.next(5 * time.Second)
		if !ok {
			s.t.Fatal("closed without a reset")
		}
		if f.retry {
			continue
		}
		if f.event != "reset" || f.id != "" {
			s.t.Fatalf("want reset (no id), got %+v", f)
		}
		var r contract.StreamReset
		if err := json.Unmarshal([]byte(f.data), &r); err != nil || r.Reason != "gap" || r.LastSeq != wantLast {
			s.t.Fatalf("reset %s (%v), want last_seq %d", f.data, err, wantLast)
		}
		break
	}
	s.expectClosed() // the client refetches /snapshot and reconnects from last_seq
}

func TestStreamReset(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour, MaxReplay: 50}))
	ts := e.serve(t)
	p := e.pair()
	for i := 0; i < 20; i++ {
		e.addEvent("")
	}
	t.Run("cursor beyond the newest event (daemon database was replaced)", func(t *testing.T) {
		e.openStream(t, ts, p.token, "999", "").expectReset(20)
	})
	t.Run("older than the oldest retained event", func(t *testing.T) {
		if err := e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM events WHERE seq<=10`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		e.openStream(t, ts, p.token, "5", "").expectReset(20)
		// the boundary: the client has seen everything before the oldest retained event, so nothing is missing
		s := e.openStream(t, ts, p.token, "10", "")
		if got := s.evSeqs(10); !eq(got, seqs(11, 20)) {
			t.Fatalf("%v", got)
		}
	})
	t.Run("further behind than the bounded replay", func(t *testing.T) {
		for i := 0; i < 60; i++ {
			e.addEvent("")
		}
		e.openStream(t, ts, p.token, "12", "").expectReset(80)
	})
	t.Run("all events pruned", func(t *testing.T) {
		if err := e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM events`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		e.openStream(t, ts, p.token, "70", "").expectReset(80)
		s := e.openStream(t, ts, p.token, "80", "") // nothing missed
		e.addEvent("")
		if got := s.evSeqs(1); !eq(got, []int64{81}) {
			t.Fatalf("AUTOINCREMENT must keep the cursor monotonic after pruning: %v", got)
		}
	})
	t.Run("malformed cursor", func(t *testing.T) {
		for _, c := range []string{"abc", "-1", "1.5"} {
			s, err := e.tryStream(t, ts, p.token, c, "")
			if err != nil || s.resp.StatusCode != 400 {
				t.Errorf("%q: %v %d", c, err, s.resp.StatusCode)
			}
		}
	})
}

func TestStreamHeartbeat(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: 30 * time.Millisecond}))
	ts := e.serve(t)
	p := e.pair()
	e.addEvent("")
	e.addEvent("")
	s := e.openStream(t, ts, p.token, "", "")
	var hbs int
	for hbs < 3 {
		f, _ := s.next(2 * time.Second)
		if f.event != "hb" {
			continue
		}
		if f.id != "" {
			t.Fatalf("heartbeats carry no id: %+v", f)
		}
		var hb contract.StreamHeartbeat
		if err := json.Unmarshal([]byte(f.data), &hb); err != nil || hb.LastSeq != 2 || hb.T.IsZero() {
			t.Fatalf("%s (%v)", f.data, err)
		}
		hbs++
	}
}

func TestStreamCapPerDevice(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
	ts := e.serve(t)
	p := e.pair()
	other := e.pair()
	var open []*sse
	for i := 0; i < api.MaxStreamsPerDevice; i++ {
		open = append(open, e.openStream(t, ts, p.token, "", ""))
	}
	s, err := e.tryStream(t, ts, p.token, "", "")
	if err != nil || s.resp.StatusCode != 429 || s.resp.Header.Get("Retry-After") == "" {
		t.Fatalf("fifth stream: %v %d", err, s.resp.StatusCode)
	}
	e.openStream(t, ts, other.token, "", "") // the cap is per device
	open[0].close()
	e.waitStreams(t, p.id, api.MaxStreamsPerDevice-1)
	e.openStream(t, ts, p.token, "", "")
}

func TestStreamTokenExpiry(t *testing.T) {
	t.Run("detected at the next heartbeat", func(t *testing.T) {
		e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: 30 * time.Millisecond}))
		ts := e.serve(t)
		p := e.pair()
		s := e.openStream(t, ts, p.token, "", "")
		e.clk.Advance(16 * time.Minute)
		expectAuthThenClose(t, s)
	})
	t.Run("exactly at expiry", func(t *testing.T) {
		e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
		ts := e.serve(t)
		p := e.pair()
		e.clk.Advance(15*time.Minute - 150*time.Millisecond)
		s := e.openStream(t, ts, p.token, "", "")
		expectAuthThenClose(t, s)
	})
	t.Run("reconnect with Last-Event-ID after re-login loses nothing", func(t *testing.T) {
		e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: 30 * time.Millisecond}))
		ts := e.serve(t)
		p := e.pair()
		s := e.openStream(t, ts, p.token, "", "")
		e.addEvent("")
		if got := s.evSeqs(1); !eq(got, []int64{1}) {
			t.Fatal(got)
		}
		e.clk.Advance(16 * time.Minute)
		expectAuthThenClose(t, s)
		e.addEvent("") // arrives while the phone is signing a new challenge
		e.addEvent("")
		p.login()
		s2 := e.openStream(t, ts, p.token, "1", "")
		if got := s2.evSeqs(2); !eq(got, []int64{2, 3}) {
			t.Fatalf("%v", got)
		}
	})
	t.Run("expired token cannot open a stream", func(t *testing.T) {
		e := newEnv(t)
		ts := e.serve(t)
		p := e.pair()
		e.clk.Advance(16 * time.Minute)
		s, err := e.tryStream(t, ts, p.token, "", "")
		if err != nil || s.resp.StatusCode != 401 {
			t.Fatalf("%v %d", err, s.resp.StatusCode)
		}
	})
}

func expectAuthThenClose(t *testing.T, s *sse) {
	t.Helper()
	for {
		f, ok := s.next(5 * time.Second)
		if !ok {
			t.Fatal("closed without an auth event")
		}
		if f.event == "auth" {
			break
		}
	}
	s.expectClosed()
}

func TestStreamEndsWhenAccessIsRevoked(t *testing.T) {
	t.Run("signed revocation closes the stream at once", func(t *testing.T) {
		e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
		ts := e.serve(t)
		admin, victim := e.pair(), e.pair()
		s := e.openStream(t, ts, victim.token, "", "")
		stmt, sig := admin.adminStatement("device.revoke", victim.id, map[string]any{}, admin.adminChallenge("device.revoke", victim.id), admin.app)
		if r := admin.do("DELETE", "/devices/"+victim.id, contract.AdminActionRequest{Statement: stmt, Signature: sig}, nil); r.Code != 200 {
			t.Fatalf("%d %s", r.Code, r.Body)
		}
		s.expectClosed()
		e.waitStreams(t, victim.id, 0)
	})
	t.Run("CLI revocation is noticed at the heartbeat", func(t *testing.T) {
		e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: 30 * time.Millisecond}))
		ts := e.serve(t)
		p := e.pair()
		s := e.openStream(t, ts, p.token, "", "")
		if err := e.svc.RevokeDevice(e.ctx, p.id, "lost"); err != nil {
			t.Fatal(err)
		}
		expectAuthThenClose(t, s)
	})
	t.Run("logout closes only that token's streams", func(t *testing.T) {
		e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
		ts := e.serve(t)
		p := e.pair()
		s1 := e.openStream(t, ts, p.token, "", "")
		oldToken := p.token
		p.login() // a second session of the same device
		s2 := e.openStream(t, ts, p.token, "", "")
		if r := e.do(req{method: "POST", path: "/auth/logout", token: oldToken}); r.Code != 200 {
			t.Fatal(r.Code)
		}
		s1.expectClosed()
		e.addEvent("")
		if got := s2.evSeqs(1); !eq(got, []int64{1}) {
			t.Fatal(got)
		}
	})
}

// A stream is observability only: a request body is never read, and nothing in the request changes behaviour.
func TestStreamIgnoresRequestBody(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
	ts := e.serve(t)
	p := e.pair()
	hr, _ := http.NewRequest("GET", ts.URL+api.BasePath+"/stream", strings.NewReader(`{"command":"rm -rf /"}`))
	hr.Header.Set("Tailscale-User-Login", owner)
	hr.Header.Set("Authorization", "Bearer "+p.token)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	resp, err := http.DefaultClient.Do(hr.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
}

func TestStreamConcurrentClientsSeeEverythingInOrder(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: 50 * time.Millisecond, Batch: 7}))
	ts := e.serve(t)
	const clients, total, producers = 12, 240, 4
	phones := make([]*phone, 3)
	for i := range phones {
		phones[i] = e.pair()
	}
	var streams []*sse
	for i := 0; i < clients; i++ {
		streams = append(streams, e.openStream(t, ts, phones[i%len(phones)].token, "", ""))
	}
	var wg sync.WaitGroup
	for g := 0; g < producers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < total/producers; i++ {
				e.addEvent("")
			}
		}()
	}
	results := make([][]int64, clients)
	var rw sync.WaitGroup
	for i, s := range streams {
		rw.Add(1)
		go func() {
			defer rw.Done()
			var got []int64
			for len(got) < total {
				f, ok := <-s.frames
				if !ok {
					break
				}
				if f.event == "ev" {
					id, _ := strconv.ParseInt(f.id, 10, 64)
					got = append(got, id)
				}
			}
			results[i] = got
		}()
	}
	wg.Wait()
	rw.Wait()
	for i, got := range results {
		if len(got) != total {
			t.Fatalf("client %d got %d of %d events", i, len(got), total)
		}
		for j := 1; j < len(got); j++ {
			if got[j] != got[j-1]+1 {
				t.Fatalf("client %d: out of order or duplicated at %d: %d after %d", i, j, got[j], got[j-1])
			}
		}
	}
}

// Events can be published out of order (two goroutines, one commit window): the stream follows the database, not
// the order of Publish calls.
func TestStreamOrderFollowsDatabaseNotPublishOrder(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
	ts := e.serve(t)
	p := e.pair()
	s := e.openStream(t, ts, p.token, "", "")
	var envs []contract.EventEnvelope
	for i := 0; i < 3; i++ {
		ev, _ := events.New("tool.started", contract.DataToolStarted{Tool: "Bash", Summary: "x"})
		var seq int64
		if err := e.st.Write(e.ctx, func(ctx contextT, tx txT) error {
			var err error
			seq, err = store.Events.Insert(ctx, tx, ev)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		envs = append(envs, ev.Envelope(seq))
	}
	for i := len(envs) - 1; i >= 0; i-- {
		e.srv.Broker().Publish(envs[i])
	}
	if got := s.evSeqs(3); !eq(got, []int64{1, 2, 3}) {
		t.Fatalf("%v", got)
	}
}

// A client that stops reading is dropped after the write timeout and never delays anyone else; Publish never blocks.
func TestSlowSubscriberIsDroppedAndDoesNotBlockOthers(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour, WriteTimeout: 200 * time.Millisecond, Batch: 50}))
	ts := e.serve(t)
	p := e.pair()
	slowPhone := e.pair()
	fast := e.openStream(t, ts, p.token, "", "")
	// the slow client connects with a raw socket and never reads a byte
	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s/stream HTTP/1.1\r\nHost: x\r\nTailscale-User-Login: %s\r\nAuthorization: Bearer %s\r\n\r\n", api.BasePath, owner, slowPhone.token)
	e.waitStreams(t, slowPhone.id, 1)
	big := strings.Repeat("x", 30000)
	const n = 600
	ev, _ := events.New("tool.started", contract.DataToolStarted{Tool: "Bash", Summary: big})
	if err := e.st.Write(e.ctx, func(ctx contextT, tx txT) error {
		for i := 0; i < n; i++ {
			ev.ID = events.NewID(time.Now())
			if _, err := store.Events.Insert(ctx, tx, ev); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	e.srv.Broker().Publish(contract.EventEnvelope{Seq: n})
	if time.Since(start) > 50*time.Millisecond {
		t.Fatalf("Publish blocked for %v", time.Since(start))
	}
	got := fast.evSeqs(n)
	if len(got) != n || got[0] != 1 || got[n-1] != n {
		t.Fatalf("fast client lost events")
	}
	e.waitStreams(t, p.id, 1)
	e.waitStreams(t, slowPhone.id, 0) // dropped after the write timeout
}

func TestStreamsDoNotLeakAfterDisconnect(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
	ts := e.serve(t)
	p := e.pair()
	for round := 0; round < 3; round++ {
		var open []*sse
		for i := 0; i < api.MaxStreamsPerDevice; i++ {
			open = append(open, e.openStream(t, ts, p.token, "", ""))
		}
		for _, s := range open {
			s.close()
		}
		e.waitStreams(t, p.id, 0)
	}
	if e.srv.Broker().Total() != 0 {
		t.Fatalf("%d streams leaked", e.srv.Broker().Total())
	}
}

// §15 "Daemon crashes" / "Mac restart": the phone resumes from its Last-Event-ID against a new process and the same
// database, and receives exactly what it missed.
func TestStreamAcrossDaemonRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	open := func() *store.Store {
		st, err := store.Open(context.Background(), store.Options{Path: path, Writer: writer.Config{BatchWindow: time.Millisecond}})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st := open()
	e := buildEnv(t, st, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
	ts := httptest.NewServer(e.srv)
	p := e.pair()
	s := e.openStream(t, ts, p.token, "", "")
	for i := 0; i < 5; i++ {
		e.addEvent("")
	}
	if got := s.evSeqs(5); !eq(got, seqs(1, 5)) {
		t.Fatal(got)
	}
	// the daemon goes down; two more events land (spool replay after restart) before the phone reconnects
	e.srv.Broker().DisconnectAll() // what the daemon does before http.Server.Shutdown: SSE streams never idle out
	s.expectClosed()
	ts.Close()
	for i := 0; i < 2; i++ {
		e.addEvent("")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2 := open()
	t.Cleanup(func() { _ = st2.Close() })
	e2 := buildEnv(t, st2, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
	ts2 := e2.serve(t)
	// tokens live in the database, so the phone's token still works after the restart (until it expires)
	e2.clk.t = e.clk.Now()
	s2 := e2.openStream(t, ts2, p.token, "5", "")
	if got := s2.evSeqs(2); !eq(got, []int64{6, 7}) {
		t.Fatalf("backlog after restart: %v", got)
	}
	e2.addEvent("")
	if got := s2.evSeqs(1); !eq(got, []int64{8}) {
		t.Fatalf("live after restart: %v", got)
	}
	// a cursor from before the database was replaced is a reset, never silently wrong
	e2.openStream(t, ts2, p.token, "500", "").expectReset(8)
}

func TestSnapshotThenStreamHasNoGap(t *testing.T) {
	e := newEnv(t, withBroker(api.BrokerConfig{Heartbeat: time.Hour}))
	ts := e.serve(t)
	p := e.pair()
	for i := 0; i < 3; i++ {
		e.addEvent("")
	}
	var snap contract.Snapshot
	strict(t, p.get("/snapshot"), &snap)
	e.addEvent("") // happens between the snapshot and the stream
	s := e.openStream(t, ts, p.token, strconv.FormatInt(snap.LastSeq, 10), "")
	if got := s.evSeqs(1); !eq(got, []int64{snap.LastSeq + 1}) {
		t.Fatalf("%v", got)
	}
}

func TestBrokerPublishNeverBlocks(t *testing.T) {
	b := api.NewBroker(api.BrokerConfig{Events: nopReader{}})
	_ = b
	start := time.Now()
	for i := int64(1); i <= 200000; i++ {
		b.Publish(contract.EventEnvelope{Seq: i})
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("200k publishes with no subscribers took %v", time.Since(start))
	}
}

type nopReader struct{}

func (nopReader) Since(context.Context, int64, int) ([]contract.EventEnvelope, error) {
	return nil, nil
}
func (nopReader) Bounds(context.Context) (int64, int64, error) { return 0, 0, nil }
func (nopReader) LastSeq(context.Context) (int64, error)       { return 0, nil }
