// Package fakeapns is an HTTP/2 TLS server that behaves like APNs closely enough to validate what the daemon sends: the
// provider token (ES256 signature, kid, team id, age), the required headers, the path and the payload. Tests drive it
// with scripted replies and inspect everything it received (spec §19 phase 12, §20.1).
package fakeapns

import (
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/apns"
)

// Received is one request as the server saw it.
type Received struct {
	Token     string
	Headers   http.Header
	Body      []byte
	Proto     string
	KeyID     string
	TeamID    string
	JWTIssued time.Time
	Rejected  string // non-empty: why the fake refused it (a protocol violation by the sender)
	At        time.Time
	Env       string
}

// Reply scripts the answer to a request.
type Reply struct {
	Status int
	Reason string
	APNsID string
}

// Server is the fake.
type Server struct {
	*httptest.Server
	Now func() time.Time

	mu     sync.Mutex
	keys   map[string]*ecdsa.PublicKey // key id → public key
	team   string
	got    []Received
	script func(Received) *Reply
	queue  []Reply
	nextID int
}

// New starts a server that accepts provider tokens signed by the key registered with Trust.
func New() *Server {
	s := &Server{keys: map[string]*ecdsa.PublicKey{}, Now: time.Now}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(s.handle))
	ts.EnableHTTP2 = true
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	ts.StartTLS()
	s.Server = ts
	return s
}

// Trust registers a provider key and the team id its tokens must carry.
func (s *Server) Trust(keyID, teamID string, pub *ecdsa.PublicKey) {
	s.mu.Lock()
	s.keys[keyID], s.team = pub, teamID
	s.mu.Unlock()
}

// Reply queues scripted replies, consumed in order; with the queue empty requests get 200.
func (s *Server) Reply(r ...Reply) {
	s.mu.Lock()
	s.queue = append(s.queue, r...)
	s.mu.Unlock()
}

// OnRequest installs a function that may answer a request (nil = fall through to the queue).
func (s *Server) OnRequest(f func(Received) *Reply) {
	s.mu.Lock()
	s.script = f
	s.mu.Unlock()
}

// Received returns a copy of everything received so far.
func (s *Server) Received() []Received {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Received(nil), s.got...)
}

// Accepted returns the requests the fake found well-formed.
func (s *Server) Accepted() (out []Received) {
	for _, r := range s.Received() {
		if r.Rejected == "" {
			out = append(out, r)
		}
	}
	return
}

func reply(w http.ResponseWriter, status int, reason, id string) {
	w.Header().Set("apns-id", id)
	if reason != "" {
		w.Header().Set("content-type", "application/json")
	}
	w.WriteHeader(status)
	if reason != "" {
		_ = json.NewEncoder(w).Encode(map[string]string{"reason": reason})
	}
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	rec := Received{Headers: r.Header.Clone(), Body: body, Proto: r.Proto, At: s.Now()}
	s.mu.Lock()
	s.nextID++
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", s.nextID)
	s.mu.Unlock()
	fail := func(status int, reason, why string) {
		rec.Rejected = why
		s.mu.Lock()
		s.got = append(s.got, rec)
		s.mu.Unlock()
		reply(w, status, reason, id)
	}
	if r.ProtoMajor != 2 {
		fail(http.StatusBadRequest, "BadRequest", "APNs requires HTTP/2")
		return
	}
	if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/3/device/") {
		fail(http.StatusNotFound, "BadPath", "wrong method or path")
		return
	}
	rec.Token = strings.TrimPrefix(r.URL.Path, "/3/device/")
	if rec.Token == "" || strings.ContainsAny(rec.Token, "/?") {
		fail(http.StatusBadRequest, "BadDeviceToken", "bad token path")
		return
	}
	// provider token
	auth := r.Header.Get("authorization")
	jwt, ok := strings.CutPrefix(auth, "bearer ")
	if !ok {
		fail(http.StatusForbidden, "MissingProviderToken", "authorization is not 'bearer <jwt>'")
		return
	}
	var verified bool
	s.mu.Lock()
	for kid, pub := range s.keys {
		if k, iss, iat, err := apns.VerifyJWT(jwt, pub); err == nil {
			rec.KeyID, rec.TeamID, rec.JWTIssued, verified = k, iss, time.Unix(iat, 0), true
			if k != kid || iss != s.team {
				verified = false
			}
		}
	}
	s.mu.Unlock()
	if !verified {
		fail(http.StatusForbidden, "InvalidProviderToken", "provider token does not verify (signature, kid or team id)")
		return
	}
	if age := s.Now().Sub(rec.JWTIssued); age > time.Hour {
		fail(http.StatusForbidden, "ExpiredProviderToken", "provider token older than one hour")
		return
	}
	if age := s.Now().Sub(rec.JWTIssued); age < -5*time.Minute {
		fail(http.StatusForbidden, "InvalidProviderToken", "provider token issued in the future")
		return
	}
	// headers
	pt, topic, prio := r.Header.Get("apns-push-type"), r.Header.Get("apns-topic"), r.Header.Get("apns-priority")
	switch {
	case pt != "alert" && pt != "liveactivity":
		fail(http.StatusBadRequest, "InvalidPushType", "apns-push-type must be alert or liveactivity")
		return
	case topic == "":
		fail(http.StatusBadRequest, "MissingTopic", "apns-topic is required")
		return
	case pt == "liveactivity" && !strings.HasSuffix(topic, ".push-type.liveactivity"):
		fail(http.StatusBadRequest, "TopicDisallowed", "a liveactivity push needs the .push-type.liveactivity topic")
		return
	case pt == "alert" && strings.HasSuffix(topic, ".push-type.liveactivity"):
		fail(http.StatusBadRequest, "TopicDisallowed", "an alert push must not use the liveactivity topic")
		return
	case prio != "5" && prio != "10":
		fail(http.StatusBadRequest, "BadPriority", "apns-priority must be 5 or 10")
		return
	case len(r.Header.Get("apns-collapse-id")) > 64:
		fail(http.StatusBadRequest, "BadCollapseId", "collapse id longer than 64 bytes")
		return
	}
	if _, err := strconv.ParseInt(r.Header.Get("apns-expiration"), 10, 64); err != nil {
		fail(http.StatusBadRequest, "BadExpirationDate", "apns-expiration missing or not a number")
		return
	}
	if len(body) > 4096 {
		fail(http.StatusRequestEntityTooLarge, "PayloadTooLarge", "payload over 4096 bytes")
		return
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil || doc["aps"] == nil {
		fail(http.StatusBadRequest, "PayloadEmpty", "payload must be a JSON object with an aps dictionary")
		return
	}
	rec.Env = topic
	s.mu.Lock()
	s.got = append(s.got, rec)
	script := s.script
	var rep *Reply
	if script != nil {
		s.mu.Unlock()
		rep = script(rec)
		s.mu.Lock()
	}
	if rep == nil && len(s.queue) > 0 {
		q := s.queue[0]
		s.queue = s.queue[1:]
		rep = &q
	}
	s.mu.Unlock()
	if rep == nil {
		reply(w, http.StatusOK, "", id)
		return
	}
	if rep.APNsID != "" {
		id = rep.APNsID
	}
	reply(w, rep.Status, rep.Reason, id)
}
