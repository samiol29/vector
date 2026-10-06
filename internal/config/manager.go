package config

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Applier is a subsystem that adopts a new configuration. Prepare must do all fallible work without changing anything
// (it may only validate and derive); Commit runs only after every Prepare succeeded and the new configuration became
// current. Commit may still report an error (a database write), in which case the manager rolls the configuration back
// and calls Rollback on every applier that already committed.
type Applier interface {
	Name() string
	Prepare(next *Config) error
	Commit(old, next *Config) error
	Rollback(old, failed *Config)
}

// ReloadState is what health shows about reloads.
type ReloadState struct {
	LastOK          time.Time
	LastAttempt     time.Time
	LastError       string // the failure of the most recent attempt, "" when it succeeded
	RestartRequired []string
}

// Manager holds the active configuration. Readers see a complete, validated Config or the previous one, never anything
// in between.
type Manager struct {
	path string
	home string
	read func(string) ([]byte, error)
	now  func() time.Time

	cur atomic.Pointer[Config]

	mu       sync.Mutex // serialises reloads and guards the fields below
	appliers []Applier
	state    ReloadState
}

// NewManager builds a Manager for the file at path.
func NewManager(path, home string) *Manager {
	return &Manager{path: path, home: home, read: os.ReadFile, now: time.Now}
}

// Current returns the active configuration (nil before the first Load).
func (m *Manager) Current() *Config { return m.cur.Load() }

// State reports the reload history.
func (m *Manager) State() ReloadState {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.state
	s.RestartRequired = append([]string(nil), s.RestartRequired...)
	return s
}

// Register adds an applier. Call it before the first Reload.
func (m *Manager) Register(a Applier) {
	m.mu.Lock()
	m.appliers = append(m.appliers, a)
	m.mu.Unlock()
}

// Load reads and validates the file for the first time. Appliers are not involved: the daemon constructs its
// subsystems from the returned configuration.
func (m *Manager) Load() (*Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.parse()
	m.state.LastAttempt = m.now()
	if err != nil {
		m.state.LastError = err.Error()
		return nil, err
	}
	m.cur.Store(c)
	m.state.LastOK, m.state.LastError = m.now(), ""
	return c, nil
}

func (m *Manager) parse() (*Config, error) {
	b, err := m.read(m.path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(b) > 1<<20 {
		return nil, &Error{Problems: []Problem{{"file", "larger than 1 MiB"}}}
	}
	return Parse(b, m.home)
}

// Reload re-reads the file and applies it atomically (§ phase 13): read, decode, validate everything, let every
// subsystem prepare, swap, let every subsystem commit. Any failure before the swap changes nothing; a failure while
// committing restores the previous configuration in every subsystem that had switched. The error, if any, is kept for
// health; the active configuration is then exactly what it was.
func (m *Manager) Reload() (err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.LastAttempt = m.now()
	defer func() {
		if err != nil {
			m.state.LastError = err.Error()
		} else {
			m.state.LastOK, m.state.LastError = m.now(), ""
		}
	}()
	old := m.cur.Load()
	if old == nil {
		return errors.New("config: not loaded")
	}
	next, err := m.parse()
	if err != nil {
		return err
	}
	for _, a := range m.appliers {
		if perr := a.Prepare(next); perr != nil {
			return fmt.Errorf("config: %s rejected the new configuration: %w", a.Name(), perr)
		}
	}
	var done []Applier
	for _, a := range m.appliers {
		if cerr := a.Commit(old, next); cerr != nil {
			for i := len(done) - 1; i >= 0; i-- {
				done[i].Rollback(old, next)
			}
			a.Rollback(old, next)
			return fmt.Errorf("config: applying to %s failed (previous configuration kept): %w", a.Name(), cerr)
		}
		done = append(done, a)
	}
	m.cur.Store(next)
	m.state.RestartRequired = RestartRequired(old, next)
	return nil
}
