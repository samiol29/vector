// Package challenge issues and consumes single-use server challenges (§7.3.1, §10.1, §11.2): 32 random bytes,
// base64url, stored only as a SHA-256, bound to a device, a purpose and a target, expiring in at most 90 s.
package challenge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// Lifetimes (§7.3.1, §10.1).
const (
	SessionTTL     = 60 * time.Second
	AdminTTL       = 60 * time.Second
	DecisionMaxTTL = 90 * time.Second
)

// Issued is a freshly created challenge; Value is what the phone receives. It is never stored.
type Issued struct {
	ID        string
	Value     string
	ExpiresAt time.Time
}

// Spec describes what a challenge is bound to.
type Spec struct {
	DeviceID string // empty only for pairing
	Purpose  contract.ChallengePurpose
	TargetID string // permission request id, or "<action>:<target>" for admin actions
	TTL      time.Duration
	Now      time.Time
}

// ErrInvalidValue means the presented challenge is not even well formed.
var ErrInvalidValue = errors.New("challenge: malformed value")

// Issue creates and stores a challenge. Run it inside a write transaction.
func Issue(ctx context.Context, q store.Querier, s Spec) (Issued, error) {
	if s.TTL <= 0 || s.TTL > DecisionMaxTTL {
		return Issued{}, fmt.Errorf("challenge: ttl %v out of range", s.TTL)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return Issued{}, err
	}
	sum := sha256.Sum256(nonce)
	row := store.Challenge{ID: events.NewID(s.Now), NonceHash: sum[:], Purpose: s.Purpose, CreatedAt: s.Now.UnixMilli(), ExpiresAt: s.Now.Add(s.TTL).UnixMilli()}
	if s.DeviceID != "" {
		d := s.DeviceID
		row.DeviceID = &d
	}
	if s.TargetID != "" {
		tg := s.TargetID
		row.TargetID = &tg
	}
	if err := store.Challenges.Insert(ctx, q, row); err != nil {
		return Issued{}, err
	}
	return Issued{ID: row.ID, Value: base64.RawURLEncoding.EncodeToString(nonce), ExpiresAt: time.UnixMilli(row.ExpiresAt)}, nil
}

// Hash returns the stored form of a presented challenge value.
func Hash(value string) ([]byte, error) {
	if len(value) != 43 {
		return nil, ErrInvalidValue
	}
	nonce, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(nonce) != 32 {
		return nil, ErrInvalidValue
	}
	sum := sha256.Sum256(nonce)
	return sum[:], nil
}

// Consume burns the challenge if it is unused, unexpired and bound exactly to (purpose, device, target).
// Failures are the store's: ErrChallengeUnknown, ErrChallengeMismatch, ErrChallengeUsed, ErrChallengeExpired.
// Run it in the same writer job as the action it authorises, so a rolled-back action keeps the challenge usable.
func Consume(ctx context.Context, q store.Querier, value string, purpose contract.ChallengePurpose, deviceID, targetID string, now time.Time) (store.Challenge, error) {
	h, err := Hash(value)
	if err != nil {
		return store.Challenge{}, store.ErrChallengeUnknown
	}
	return store.Challenges.Consume(ctx, q, store.ConsumeSpec{NonceHash: h, Purpose: purpose, DeviceID: deviceID, TargetID: targetID, Now: now.UnixMilli()})
}
