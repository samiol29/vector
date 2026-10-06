// Package apns is the daemon's APNs transport (spec §13.1): ES256 provider tokens, one HTTP/2 client per environment, and
// response handling. It knows nothing about events, sessions or storage: callers hand it fully formed requests and act on
// the responses (invalidate a registration, reduce a payload). It is dormant on the free Personal Team: with no key
// imported for an environment every Send fails with ErrNotConfigured and nothing leaves the Mac.
package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// Limits and cadences from §13.1.
const (
	JWTRefresh      = 40 * time.Minute
	MaxPayloadBytes = 4096
	MaxBackoff      = 10 * time.Minute
	baseBackoff     = 2 * time.Second
	maxCollapseID   = 64
)

// Production and sandbox endpoints.
const (
	ProductionURL = "https://api.push.apple.com"
	SandboxURL    = "https://api.sandbox.push.apple.com"
)

// Errors.
var (
	ErrNotConfigured = errors.New("apns: no provider key for this environment")
	ErrKeyRejected   = errors.New("apns: provider key rejected (revoked, or wrong key/team id); re-import with `vector apns import`")
	ErrBackoff       = errors.New("apns: token is backing off after 429")
	ErrInvalid       = errors.New("apns: invalid request")
)

// Key is a provider authentication key.
type Key struct {
	ID      string // the 10-character Key ID
	TeamID  string
	Private *ecdsa.PrivateKey
}

// KeySource supplies keys (the macOS Keychain in the daemon, phase 13). ok is false when none is imported.
type KeySource interface {
	Key(env contract.PushEnvironment) (Key, bool)
}

// ParseP8 reads the PKCS#8 PEM of an `AuthKey_XXXX.p8` file.
func ParseP8(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("apns: not a PEM file")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("apns: parse key: %w", err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve.Params().Name != "P-256" {
		return nil, errors.New("apns: the key is not an ES256 (P-256) key")
	}
	return ec, nil
}

// Request is one push. Payload is the complete JSON body; it is sent as is.
type Request struct {
	Env        contract.PushEnvironment
	Token      string // hex device or Live Activity token
	Topic      string // bundle id, or "<bundle id>.push-type.liveactivity"
	PushType   string // "alert" | "liveactivity"
	Priority   int    // 10 or 5
	Expiration time.Time
	CollapseID string
	Payload    []byte
}

// Response is APNs' answer to a request that reached it.
type Response struct {
	Status int
	APNsID string
	Reason string
}

// OK reports a 200.
func (r Response) OK() bool { return r.Status == http.StatusOK }

// Invalidates reports that the token is dead: the registration must be invalidated (§13.1).
func (r Response) Invalidates() bool {
	return r.Status == http.StatusGone || (r.Status == http.StatusBadRequest && r.Reason == "BadDeviceToken") || (r.Status == http.StatusBadRequest && r.Reason == "DeviceTokenNotForTopic")
}

// TooLarge reports 413: the caller resends a reduced body.
func (r Response) TooLarge() bool { return r.Status == http.StatusRequestEntityTooLarge }

// Throttled reports 429.
func (r Response) Throttled() bool { return r.Status == http.StatusTooManyRequests }

// Config configures a Client.
type Config struct {
	Keys KeySource
	// URL overrides the endpoint for an environment (tests: fakeapns). Empty uses the Apple endpoints.
	URL    func(contract.PushEnvironment) string
	HTTP   *http.Client // default: a client that negotiates HTTP/2
	Now    func() time.Time
	Sleep  func(ctx context.Context, d time.Duration) error // retry delays; default real timers
	Retry  []time.Duration                                  // default 1 s, 5 s, 30 s (§13.1)
	Rand   func() float64                                   // unused jitter hook, deterministic by default
	Header func(http.Header)                                // optional hook for tests
}

// Client sends pushes. It is safe for concurrent use.
type Client struct {
	cfg Config

	mu       sync.Mutex
	jwt      map[contract.PushEnvironment]jwtState
	rejected map[contract.PushEnvironment]bool
	backoff  map[string]backoffState
	lastOK   map[contract.PushEnvironment]time.Time
}

type jwtState struct {
	token string
	at    time.Time
	kid   string
}

type backoffState struct {
	until time.Time
	step  time.Duration
}

// New builds a Client.
func New(cfg Config) *Client {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 2, IdleConnTimeout: 90 * time.Second}}
	}
	if cfg.Sleep == nil {
		cfg.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	if cfg.Retry == nil {
		cfg.Retry = []time.Duration{time.Second, 5 * time.Second, 30 * time.Second}
	}
	return &Client{cfg: cfg, jwt: map[contract.PushEnvironment]jwtState{}, rejected: map[contract.PushEnvironment]bool{}, backoff: map[string]backoffState{}, lastOK: map[contract.PushEnvironment]time.Time{}}
}

// Configured reports whether a key is imported for env.
func (c *Client) Configured(env contract.PushEnvironment) bool {
	if c == nil || c.cfg.Keys == nil {
		return false
	}
	_, ok := c.cfg.Keys.Key(env)
	return ok
}

// State is the health of an environment (§14): not_configured, ok, or key_rejected.
func (c *Client) State(env contract.PushEnvironment) contract.APNsState {
	if !c.Configured(env) {
		return contract.APNsStateNotConfigured
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rejected[env] {
		return contract.APNsStateKeyRejected
	}
	return contract.APNsStateOk
}

// JWTAge reports the age of the current provider token for env, if one exists.
func (c *Client) JWTAge(env contract.PushEnvironment) (time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	j, ok := c.jwt[env]
	if !ok {
		return 0, false
	}
	return c.cfg.Now().Sub(j.at), true
}

// ResetKey clears the rejected flag and the cached token after a new key was imported.
func (c *Client) ResetKey(env contract.PushEnvironment) {
	c.mu.Lock()
	delete(c.rejected, env)
	delete(c.jwt, env)
	c.mu.Unlock()
}

func (c *Client) url(env contract.PushEnvironment) string {
	if c.cfg.URL != nil {
		if u := c.cfg.URL(env); u != "" {
			return u
		}
	}
	if env == contract.PushEnvironmentProduction {
		return ProductionURL
	}
	return SandboxURL
}

func validate(r Request) error {
	switch {
	case !r.Env.Valid():
		return fmt.Errorf("%w: environment", ErrInvalid)
	case r.Token == "" || len(r.Token) > 200 || !isHex(r.Token):
		return fmt.Errorf("%w: token must be hex", ErrInvalid)
	case r.Topic == "" || len(r.Topic) > 200:
		return fmt.Errorf("%w: topic", ErrInvalid)
	case r.PushType != "alert" && r.PushType != "liveactivity":
		return fmt.Errorf("%w: push type", ErrInvalid)
	case r.Priority != 5 && r.Priority != 10:
		return fmt.Errorf("%w: priority", ErrInvalid)
	case len(r.CollapseID) > maxCollapseID:
		return fmt.Errorf("%w: collapse id longer than 64 bytes", ErrInvalid)
	case len(r.Payload) == 0 || len(r.Payload) > MaxPayloadBytes || !json.Valid(r.Payload):
		return fmt.Errorf("%w: payload must be JSON of at most 4096 bytes", ErrInvalid)
	}
	return nil
}

func isHex(s string) bool { _, err := hex.DecodeString(s); return err == nil }

// Send delivers one push and applies §13.1's response handling: an expired provider token is regenerated and the push
// retried once; a rejected key marks the environment unhealthy and stops all sends; 5xx and network failures retry
// after 1, 5 and 30 s; 429 starts a per-token exponential backoff. 4xx answers (including 400/410/413) are returned for
// the caller to act on.
func (c *Client) Send(ctx context.Context, r Request) (Response, error) {
	if err := validate(r); err != nil {
		return Response{}, err
	}
	if c == nil || c.cfg.Keys == nil {
		return Response{}, ErrNotConfigured
	}
	key, ok := c.cfg.Keys.Key(r.Env)
	if !ok {
		return Response{}, ErrNotConfigured
	}
	c.mu.Lock()
	if c.rejected[r.Env] {
		c.mu.Unlock()
		return Response{}, ErrKeyRejected
	}
	if b, ok := c.backoff[r.Token]; ok && c.cfg.Now().Before(b.until) {
		c.mu.Unlock()
		return Response{}, ErrBackoff
	}
	c.mu.Unlock()

	refreshed := false
	var lastErr error
	for attempt := 0; ; attempt++ {
		tok, err := c.providerToken(r.Env, key, refreshed)
		if err != nil {
			return Response{}, err
		}
		resp, err := c.do(ctx, r, tok)
		switch {
		case err != nil: // transport failure
			lastErr = err
		case resp.Status == http.StatusForbidden && resp.Reason == "ExpiredProviderToken" && !refreshed:
			refreshed = true
			attempt-- // the regenerated token retry does not consume a retry slot
			continue
		case resp.Status == http.StatusForbidden && resp.Reason == "InvalidProviderToken":
			c.mu.Lock()
			c.rejected[r.Env] = true
			c.mu.Unlock()
			return resp, ErrKeyRejected
		case resp.Status >= 500:
			lastErr = fmt.Errorf("apns: server error %d %s", resp.Status, resp.Reason)
		case resp.Throttled():
			c.throttle(r.Token)
			return resp, nil
		default:
			if resp.OK() {
				c.mu.Lock()
				delete(c.backoff, r.Token)
				c.lastOK[r.Env] = c.cfg.Now()
				c.mu.Unlock()
			}
			return resp, nil
		}
		if attempt >= len(c.cfg.Retry) {
			return Response{}, fmt.Errorf("apns: giving up after %d attempts: %w", attempt+1, lastErr)
		}
		if err := c.cfg.Sleep(ctx, c.cfg.Retry[attempt]); err != nil {
			return Response{}, err
		}
	}
}

func (c *Client) throttle(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.backoff[token]
	if b.step == 0 {
		b.step = baseBackoff
	} else if b.step *= 2; b.step > MaxBackoff {
		b.step = MaxBackoff
	}
	b.until = c.cfg.Now().Add(b.step)
	c.backoff[token] = b
}

// LastSuccess reports the time of the last accepted push for env.
func (c *Client) LastSuccess(env contract.PushEnvironment) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.lastOK[env]
	return t, ok
}

func (c *Client) providerToken(env contract.PushEnvironment, key Key, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.cfg.Now()
	if j, ok := c.jwt[env]; ok && !force && j.kid == key.ID && now.Sub(j.at) < JWTRefresh {
		return j.token, nil
	}
	t, err := signJWT(key, now)
	if err != nil {
		return "", err
	}
	c.jwt[env] = jwtState{token: t, at: now, kid: key.ID}
	return t, nil
}

// signJWT builds the ES256 provider token: header {alg, kid}, claims {iss, iat}.
func signJWT(key Key, now time.Time) (string, error) {
	if key.Private == nil || key.ID == "" || key.TeamID == "" {
		return "", errors.New("apns: incomplete provider key")
	}
	hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": key.ID})
	claims, _ := json.Marshal(map[string]any{"iss": key.TeamID, "iat": now.Unix()})
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(hdr) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	rr, ss, err := ecdsa.Sign(rand.Reader, key.Private, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	rr.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return signing + "." + enc.EncodeToString(sig), nil
}

// VerifyJWT checks a provider token's ES256 signature (used by fakeapns).
func VerifyJWT(token string, pub *ecdsa.PublicKey) (kid, iss string, iat int64, err error) {
	parts := splitDots(token)
	if len(parts) != 3 {
		return "", "", 0, errors.New("not a JWT")
	}
	enc := base64.RawURLEncoding
	h, err1 := enc.DecodeString(parts[0])
	cl, err2 := enc.DecodeString(parts[1])
	sig, err3 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 {
		return "", "", 0, errors.New("malformed JWT")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	var claims struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}
	if json.Unmarshal(h, &hdr) != nil || json.Unmarshal(cl, &claims) != nil {
		return "", "", 0, errors.New("malformed JWT json")
	}
	if hdr.Alg != "ES256" {
		return "", "", 0, errors.New("alg must be ES256")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return "", "", 0, errors.New("bad signature")
	}
	return hdr.Kid, claims.Iss, claims.Iat, nil
}

func splitDots(s string) []string {
	var out []string
	last := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, s[last:i])
			last = i + 1
		}
	}
	return append(out, s[last:])
}

func (c *Client) do(ctx context.Context, r Request, jwt string) (Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url(r.Env)+"/3/device/"+r.Token, bytes.NewReader(r.Payload))
	if err != nil {
		return Response{}, err
	}
	h := req.Header
	h.Set("authorization", "bearer "+jwt)
	h.Set("apns-push-type", r.PushType)
	h.Set("apns-topic", r.Topic)
	h.Set("apns-priority", strconv.Itoa(r.Priority))
	exp := "0"
	if !r.Expiration.IsZero() {
		exp = strconv.FormatInt(r.Expiration.Unix(), 10)
	}
	h.Set("apns-expiration", exp)
	if r.CollapseID != "" {
		h.Set("apns-collapse-id", r.CollapseID)
	}
	h.Set("content-type", "application/json")
	resp, err := c.cfg.HTTP.Do(req)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	out := Response{Status: resp.StatusCode, APNsID: resp.Header.Get("apns-id")}
	var e struct {
		Reason string `json:"reason"`
	}
	if len(body) > 0 && json.Unmarshal(body, &e) == nil {
		out.Reason = e.Reason
	}
	return out, nil
}
