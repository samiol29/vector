package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/auth/tokens"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// EventReader is what the broker needs from storage. The database is the source of truth for ordering and replay;
// Publish only wakes streams up, so a slow or absent subscriber can never lose, reorder or duplicate an event.
type EventReader interface {
	Since(ctx context.Context, after int64, limit int) ([]contract.EventEnvelope, error)
	Bounds(ctx context.Context) (oldest, newest int64, err error)
	LastSeq(ctx context.Context) (int64, error)
}

// StoreEvents reads from the store's read pool.
type StoreEvents struct{ Store *store.Store }

func (s StoreEvents) Since(ctx context.Context, after int64, limit int) ([]contract.EventEnvelope, error) {
	return store.Events.Since(ctx, s.Store.Read(), after, limit)
}
func (s StoreEvents) Bounds(ctx context.Context) (int64, int64, error) {
	return store.Events.Bounds(ctx, s.Store.Read())
}
func (s StoreEvents) LastSeq(ctx context.Context) (int64, error) {
	return store.Events.LastSeq(ctx, s.Store.Read())
}

// BrokerConfig tunes a Broker.
type BrokerConfig struct {
	Events       EventReader
	Heartbeat    time.Duration // default 15 s
	MaxReplay    int           // default DefaultMaxReplay
	MaxPerDevice int           // default 4
	WriteTimeout time.Duration // per write; a client that cannot take a frame in this time is dropped (default 10 s)
	Batch        int           // events read per store round trip (default 200)
	Now          func() time.Time
	Logger       *slog.Logger
}

// Broker fans committed events out to SSE streams (§10.4).
//
// Streams are bounded by construction: each holds a one-slot wake-up channel and a cursor, nothing else. Events are
// read from the store in batches of Batch, in sequence order, from the cursor; a client that stops reading blocks only
// its own goroutine until WriteTimeout, then is closed.
type Broker struct {
	cfg BrokerConfig
	log *slog.Logger

	mu      sync.Mutex
	subs    map[*stream]struct{}
	perDev  map[string]int
	lastPub int64
}

// NewBroker builds a Broker.
func NewBroker(cfg BrokerConfig) *Broker {
	if cfg.Heartbeat <= 0 {
		cfg.Heartbeat = DefaultHeartbeat
	}
	if cfg.MaxReplay <= 0 {
		cfg.MaxReplay = DefaultMaxReplay
	}
	if cfg.MaxPerDevice <= 0 {
		cfg.MaxPerDevice = MaxStreamsPerDevice
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 10 * time.Second
	}
	if cfg.Batch <= 0 {
		cfg.Batch = 200
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &Broker{cfg: cfg, log: cfg.Logger, subs: map[*stream]struct{}{}, perDev: map[string]int{}}
}

// Publish announces a committed event (ingest.Publisher). It never blocks and never fails.
func (b *Broker) Publish(e contract.EventEnvelope) {
	b.mu.Lock()
	if e.Seq > b.lastPub {
		b.lastPub = e.Seq
	}
	for s := range b.subs {
		select {
		case s.wake <- struct{}{}:
		default: // already awake
		}
	}
	b.mu.Unlock()
}

// Streams reports how many streams a device holds open.
func (b *Broker) Streams(deviceID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.perDev[deviceID]
}

// Total reports the number of open streams.
func (b *Broker) Total() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}

// DisconnectDevice closes every stream of a device (revocation, lockdown).
func (b *Broker) DisconnectDevice(deviceID string) {
	b.kick(func(s *stream) bool { return s.deviceID == deviceID })
}

// DisconnectToken closes the streams opened with one access token (logout).
func (b *Broker) DisconnectToken(tokenID string) {
	b.kick(func(s *stream) bool { return s.tokenID == tokenID })
}

// DisconnectAll closes every stream (shutdown, lockdown). Clients reconnect with Last-Event-ID.
func (b *Broker) DisconnectAll() { b.kick(func(*stream) bool { return true }) }

func (b *Broker) kick(match func(*stream) bool) {
	b.mu.Lock()
	var hit []*stream
	for s := range b.subs {
		if match(s) {
			hit = append(hit, s)
		}
	}
	b.mu.Unlock()
	for _, s := range hit {
		s.cancel(errKicked)
	}
}

type kickedError struct{}

func (kickedError) Error() string { return "stream closed by the server" }

var errKicked = kickedError{}

type stream struct {
	deviceID, tokenID string
	wake              chan struct{}
	cancel            context.CancelCauseFunc
}

func (b *Broker) open(deviceID, tokenID string, cancel context.CancelCauseFunc) (*stream, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.perDev[deviceID] >= b.cfg.MaxPerDevice {
		return nil, false
	}
	s := &stream{deviceID: deviceID, tokenID: tokenID, wake: make(chan struct{}, 1), cancel: cancel}
	b.subs[s] = struct{}{}
	b.perDev[deviceID]++
	return s, true
}

func (b *Broker) close(s *stream) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.subs[s]; !ok {
		return
	}
	delete(b.subs, s)
	if b.perDev[s.deviceID]--; b.perDev[s.deviceID] <= 0 {
		delete(b.perDev, s.deviceID)
	}
}

// ParseSince reads the resume cursor: the Last-Event-ID header, else ?since=. nil means "live only".
func ParseSince(r *http.Request) (*int64, *apiError) {
	raw := r.Header.Get("Last-Event-ID")
	if raw == "" {
		raw = r.URL.Query().Get("since")
	}
	if raw == "" {
		return nil, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return nil, errBad("Last-Event-ID must be a non-negative event sequence number")
	}
	return &n, nil
}

// Serve runs one SSE stream until the client goes away, the token expires or is revoked, or the server closes it.
// recheck re-validates the bearer token (called on every heartbeat). The caller has authenticated p and checked scope;
// Serve parses no request body and dispatches nothing.
func (b *Broker) Serve(w http.ResponseWriter, r *http.Request, p tokens.Principal, since *int64, recheck func(context.Context) bool) {
	rc := http.NewResponseController(w)
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	s, ok := b.open(p.DeviceID, p.TokenID, cancel)
	if !ok {
		writeErr(w, &apiError{status: http.StatusTooManyRequests, code: contract.ErrorCodeRateLimited, msg: fmt.Sprintf("at most %d concurrent streams per device", b.cfg.MaxPerDevice), retryAfter: 5})
		return
	}
	defer b.close(s)

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	write := func(frame string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(b.cfg.WriteTimeout)) // I/O deadlines are wall-clock, never the injected clock
		if _, err := fmt.Fprint(w, frame); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !write("retry: 3000\n\n") {
		return
	}

	// Resolve the cursor. The subscription already exists (open above), so an event committed while we read the
	// backlog wakes us and is picked up by the next drain: there is no gap between backlog and live.
	cursor, reset, err := b.resolve(ctx, since)
	if err != nil {
		b.log.Warn("api: stream cursor", "err", err)
		return
	}
	if reset != nil {
		write(frameJSON("reset", "", reset))
		return
	}

	hb := time.NewTicker(b.cfg.Heartbeat)
	defer hb.Stop()
	var expiry <-chan time.Time
	if d := p.ExpiresAt.Sub(b.cfg.Now()); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		expiry = t.C
	} else {
		write("event: auth\ndata: {}\n\n")
		return
	}

	drain := func() bool {
		for {
			evs, err := b.cfg.Events.Since(ctx, cursor, b.cfg.Batch)
			if err != nil {
				if ctx.Err() == nil {
					b.log.Warn("api: stream read", "err", err)
				}
				return ctx.Err() == nil // keep the stream; the next wake or heartbeat retries
			}
			for _, e := range evs {
				if !write(frameJSON("ev", strconv.FormatInt(e.Seq, 10), e)) {
					return false
				}
				cursor = e.Seq
			}
			if len(evs) < b.cfg.Batch {
				return true
			}
		}
	}
	if !drain() {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			if !drain() {
				return
			}
		case <-expiry:
			write("event: auth\ndata: {}\n\n")
			return
		case <-hb.C:
			if !recheck(ctx) {
				write("event: auth\ndata: {}\n\n")
				return
			}
			if !drain() {
				return
			}
			last, err := b.cfg.Events.LastSeq(ctx)
			if err != nil || last < cursor {
				last = cursor
			}
			if !write(frameJSON("hb", "", contract.StreamHeartbeat{T: contract.FromTime(b.cfg.Now()), LastSeq: last})) {
				return
			}
		}
	}
}

// resolve turns Last-Event-ID into a starting cursor, or a reset (§10.4): the cursor is beyond what exists, older
// than what is retained, or further behind than MaxReplay.
func (b *Broker) resolve(ctx context.Context, since *int64) (int64, *contract.StreamReset, error) {
	last, err := b.cfg.Events.LastSeq(ctx)
	if err != nil {
		return 0, nil, err
	}
	if since == nil {
		return last, nil, nil
	}
	cur := *since
	if cur == last {
		return cur, nil, nil
	}
	gap := &contract.StreamReset{Reason: "gap", LastSeq: last}
	if cur > last || last-cur > int64(b.cfg.MaxReplay) {
		return 0, gap, nil
	}
	oldest, _, err := b.cfg.Events.Bounds(ctx)
	if err != nil {
		return 0, nil, err
	}
	// Events strictly after `cur` must all still be retained: that holds when cur+1 >= oldest. (Pruning deletes from
	// the oldest end only, so seq numbers below `oldest` that were never stored cannot hide an event.)
	if oldest == 0 || cur < oldest-1 {
		return 0, gap, nil
	}
	return cur, nil, nil
}

func frameJSON(event, id string, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte("{}")
	}
	out := ""
	if id != "" {
		out += "id: " + id + "\n"
	}
	return out + "event: " + event + "\ndata: " + string(b) + "\n\n"
}
