package auth

import (
	"errors"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/events"
)

func newID(t time.Time) string { return events.NewID(t) }

// ErrNoSecret is returned by SecretStore.Get for an unknown reference.
var ErrNoSecret = errors.New("auth: no such secret")

// MemSecrets is an in-memory SecretStore for tests.
type MemSecrets struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *MemSecrets) Put(ref string, secret []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[ref] = append([]byte(nil), secret...)
	return nil
}

func (s *MemSecrets) Get(ref string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[ref]
	if !ok {
		return nil, ErrNoSecret
	}
	return append([]byte(nil), v...), nil
}

func (s *MemSecrets) Delete(ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, ref)
	return nil
}

// Len is the number of stored secrets (tests).
func (s *MemSecrets) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}
