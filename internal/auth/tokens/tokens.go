// Package tokens implements the short-lived bearer tokens of §11.2: minted only by signing a single-use
// challenge, 15 minutes, no refresh token, stored only as a SHA-256, revocable, scoped.
package tokens

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// TTL is the lifetime of an access token (§10.1).
const TTL = 15 * time.Minute

const prefix = "vtk_"

// ErrUnauthorized covers every way a bearer can be unacceptable (missing, malformed, unknown, expired, revoked,
// or belonging to a revoked device). The caller answers 401 without saying which.
var ErrUnauthorized = errors.New("tokens: unauthorized")

// Principal is an authenticated device.
type Principal struct {
	DeviceID  string
	TokenID   string
	Scopes    []contract.Scope
	ExpiresAt time.Time
	Device    store.Device
}

// Has reports whether the principal holds scope s.
func (p Principal) Has(s contract.Scope) bool {
	for _, x := range p.Scopes {
		if x == s {
			return true
		}
	}
	return false
}

// Mint creates a token for deviceID. The returned string is shown to the phone once and never stored.
func Mint(ctx context.Context, q store.Querier, deviceID string, now time.Time) (token string, expires time.Time, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(raw)
	expires = now.Add(TTL)
	err = store.AccessTokens.Insert(ctx, q, store.AccessToken{ID: events.NewID(now), DeviceID: deviceID, TokenHash: Hash(token), CreatedAt: now.UnixMilli(), ExpiresAt: expires.UnixMilli()})
	return token, expires, err
}

// Hash is the stored form of a token.
func Hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// ParseBearer extracts the token from an Authorization header value.
func ParseBearer(header string) (string, bool) {
	scheme, tok, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	if !strings.HasPrefix(tok, prefix) || len(tok) != len(prefix)+43 {
		return "", false
	}
	return tok, true
}

// Authenticate resolves a bearer token to its device. The device must exist and not be revoked: revoking
// a device cuts every token it holds immediately, without waiting for expiry.
func Authenticate(ctx context.Context, q store.Querier, token string, now time.Time) (Principal, error) {
	if len(token) != len(prefix)+43 || !strings.HasPrefix(token, prefix) {
		return Principal{}, ErrUnauthorized
	}
	t, err := store.AccessTokens.Valid(ctx, q, Hash(token), now.UnixMilli())
	if err != nil {
		return Principal{}, ErrUnauthorized
	}
	d, err := store.Devices.Get(ctx, q, t.DeviceID)
	if err != nil || !d.Active() {
		return Principal{}, ErrUnauthorized
	}
	return Principal{DeviceID: d.ID, TokenID: t.ID, Scopes: d.Scopes(), ExpiresAt: time.UnixMilli(t.ExpiresAt), Device: d}, nil
}
