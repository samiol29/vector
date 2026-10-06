package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// apiError is a canonical error response (docs/api.md §1).
type apiError struct {
	status     int
	code       contract.ErrorCode
	msg        string
	current    any // the authoritative state for 409
	retryAfter int // seconds, for 429
}

func (e *apiError) Error() string { return e.msg }

func errBad(msg string) *apiError {
	return &apiError{status: http.StatusBadRequest, code: contract.ErrorCodeBadRequest, msg: msg}
}
func errInvalid(msg string) *apiError {
	return &apiError{status: http.StatusUnprocessableEntity, code: contract.ErrorCodeInvalid, msg: msg}
}
func errUnauthorized() *apiError {
	return &apiError{status: http.StatusUnauthorized, code: contract.ErrorCodeUnauthorized, msg: "missing, expired or revoked access token"}
}
func errForbidden(msg string) *apiError {
	return &apiError{status: http.StatusForbidden, code: contract.ErrorCodeForbidden, msg: msg}
}
func errNotFound(msg string) *apiError {
	return &apiError{status: http.StatusNotFound, code: contract.ErrorCodeNotFound, msg: msg}
}
func errConflict(msg string, current any) *apiError {
	return &apiError{status: http.StatusConflict, code: contract.ErrorCodeConflict, msg: msg, current: current}
}
func errUnavailable(msg string) *apiError {
	return &apiError{status: http.StatusServiceUnavailable, code: contract.ErrorCodeUnavailable, msg: msg}
}
func errInternal(msg string) *apiError {
	return &apiError{status: http.StatusInternalServerError, code: contract.ErrorCodeInternal, msg: msg}
}
func errRate(retryAfter int) *apiError {
	return &apiError{status: http.StatusTooManyRequests, code: contract.ErrorCodeRateLimited, msg: "rate limit exceeded", retryAfter: retryAfter}
}

// fromAuth maps an auth.Error (or any error) to the wire. Internal causes are never echoed to the client.
func fromAuth(err error) *apiError {
	if errors.Is(err, store.ErrDegraded) {
		return errUnavailable("storage is degraded; writes are unavailable")
	}
	if ae, ok := auth.AsError(err); ok {
		if ae.Code == contract.ErrorCodeInternal {
			return errInternal("internal error")
		}
		return &apiError{status: ae.Status, code: ae.Code, msg: ae.Message}
	}
	var ae *apiError
	if errors.As(err, &ae) {
		return ae
	}
	return errInternal("internal error")
}

func setCommon(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeErr(w, errInternal("internal error"))
		return
	}
	setCommon(w)
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

func writeErr(w http.ResponseWriter, e *apiError) {
	body := contract.ErrorResponse{Error: contract.ErrorBody{Code: e.code, Message: e.msg}}
	if e.current != nil {
		if b, err := json.Marshal(e.current); err == nil {
			body.Error.Current = b
		}
	}
	if e.retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(e.retryAfter))
	}
	if e.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="vector"`)
	}
	writeJSON(w, e.status, body)
}

// decode reads one JSON value from the (already size-limited) body. Unknown members are ignored (docs/api.md §1);
// an empty body, trailing data or a null document is a 400, an oversize body a 413.
func decode(r *http.Request, v any) *apiError {
	raw, e := readBody(r)
	if e != nil {
		return e
	}
	return decodeBytes(raw, v)
}

func readBody(r *http.Request) ([]byte, *apiError) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, &apiError{status: http.StatusRequestEntityTooLarge, code: contract.ErrorCodeBadRequest, msg: "request body exceeds 64 KiB"}
		}
		return nil, errBad("could not read the request body")
	}
	return raw, nil
}

func decodeBytes(raw []byte, v any) *apiError {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return errBad("request body is required")
	}
	if bytes.Equal(raw, []byte("null")) {
		return errBad("request body must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(v); err != nil {
		return errBad("malformed JSON: " + shorten(err.Error()))
	}
	if _, err := dec.Token(); err != io.EOF {
		return errBad("unexpected data after the JSON document")
	}
	return nil
}

func shorten(s string) string {
	if len(s) > 120 {
		return s[:120]
	}
	return s
}

// idempotencyKey validates the Idempotency-Key header (docs/api.md §1): required, opaque, at most 128 characters.
func idempotencyKey(r *http.Request) (string, *apiError) {
	k := r.Header.Get("Idempotency-Key")
	switch {
	case k == "":
		return "", errBad("Idempotency-Key header is required")
	case len(k) > MaxIdempotencyKey:
		return "", errBad("Idempotency-Key is longer than 128 characters")
	}
	for _, c := range []byte(k) {
		if c < 0x21 || c > 0x7e {
			return "", errBad("Idempotency-Key must be printable ASCII")
		}
	}
	return k, nil
}

// idemCache remembers recent responses for POST /checks/{id}/run so a retry with the same key and body returns the
// original response. (The permission decision keeps its key in permission_decisions, which survives restarts.)
type idemCache struct {
	mu   sync.Mutex
	max  int
	ttl  time.Duration
	now  func() time.Time
	data map[string]idemEntry
	// order is insertion order, for eviction.
	order []string
}

type idemEntry struct {
	bodyHash [32]byte
	status   int
	resp     []byte
	at       time.Time
}

func newIdemCache(max int, ttl time.Duration, now func() time.Time) *idemCache {
	return &idemCache{max: max, ttl: ttl, now: now, data: map[string]idemEntry{}}
}

// lookup returns (entry, found, mismatch).
func (c *idemCache) lookup(key string, body []byte) (idemEntry, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.data[key]
	if !ok || c.now().Sub(e.at) > c.ttl {
		return idemEntry{}, false, false
	}
	if e.bodyHash != sha256.Sum256(body) {
		return idemEntry{}, true, true
	}
	return e, true, false
}

func (c *idemCache) store(key string, body []byte, status int, resp []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.data[key]; !ok {
		c.order = append(c.order, key)
		for len(c.order) > c.max {
			delete(c.data, c.order[0])
			c.order = c.order[1:]
		}
	}
	c.data[key] = idemEntry{bodyHash: sha256.Sum256(body), status: status, resp: resp, at: c.now()}
}
