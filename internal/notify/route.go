package notify

import (
	"context"
	"sync"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// Capabilities remembers what each app reported through PUT /push/capabilities (api.CapabilitySink). It is in memory:
// the app re-reports on every launch and foreground, so nothing about it needs to survive a restart.
type Capabilities struct {
	mu sync.RWMutex
	m  map[string]contract.Capabilities
}

// OnCapabilities implements api.CapabilitySink.
func (c *Capabilities) OnCapabilities(deviceID string, caps contract.Capabilities) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]contract.Capabilities{}
	}
	c.m[deviceID] = caps
}

// Get returns the last report of a device.
func (c *Capabilities) Get(deviceID string) (contract.Capabilities, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.m[deviceID]
	return v, ok
}

// Forget drops a device (revocation).
func (c *Capabilities) Forget(deviceID string) {
	c.mu.Lock()
	delete(c.m, deviceID)
	c.mu.Unlock()
}

// APNsState is the part of apns.Client the router needs.
type APNsState interface {
	Configured(env contract.PushEnvironment) bool
	State(env contract.PushEnvironment) contract.APNsState
}

// Router derives a device's alert route (§0.1) from its reported capabilities, its registrations, APNs health and
// whether it holds an open stream. It satisfies api.Config.AlertRoute and arbiter.Routes' needs.
type Router struct {
	Caps    *Capabilities
	Store   *store.Store
	APNs    APNsState        // nil on the free team: route `apns` can never be chosen
	Streams func(string) int // open streams of a device (api.Broker.Streams)
}

// Route implements the table of §0.1: apns needs a valid alert registration, notifications authorised and APNs healthy;
// foreground needs an open authenticated stream; otherwise none.
func (r Router) Route(deviceID string) contract.AlertRoute {
	if r.apnsEligible(deviceID) {
		return contract.AlertRouteAPNS
	}
	if r.Streams != nil && r.Streams(deviceID) > 0 {
		return contract.AlertRouteForeground
	}
	return contract.AlertRouteNone
}

func (r Router) apnsEligible(deviceID string) bool {
	if r.APNs == nil || r.Caps == nil || r.Store == nil {
		return false
	}
	caps, ok := r.Caps.Get(deviceID)
	if !ok || !caps.APNSRegistered || !caps.NotificationsAuthorized {
		return false
	}
	regs, err := store.APNsRegistrations.Active(context.Background(), r.Store.Read(), deviceID, "alert")
	if err != nil {
		return false
	}
	for _, reg := range regs {
		if r.APNs.Configured(reg.Environment) && r.APNs.State(reg.Environment) == contract.APNsStateOk {
			return true
		}
	}
	return false
}
