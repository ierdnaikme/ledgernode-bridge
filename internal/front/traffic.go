package front

import (
	"sync"
	"time"
)

// TrafficSnapshot is the last time a request reached each ingress-facing port (spec/operations.md,
// section 6). A zero time means no request has arrived since front started.
type TrafficSnapshot struct {
	Phone time.Time `json:"phone"`
	Admin time.Time `json:"admin"`
}

// Traffic records the last request time per ingress port.
type Traffic struct {
	now func() time.Time

	mu    sync.Mutex
	phone time.Time
	admin time.Time
}

// NewTraffic returns a tracker. now nil uses time.Now.
func NewTraffic(now func() time.Time) *Traffic {
	if now == nil {
		now = time.Now
	}
	return &Traffic{now: now}
}

// Record notes that a request reached port through the ingress now.
func (t *Traffic) Record(port Port) {
	if t == nil {
		return
	}
	now := t.now().UTC()
	t.mu.Lock()
	switch port {
	case PhonePort:
		t.phone = now
	case AdminPort:
		t.admin = now
	}
	t.mu.Unlock()
}

// Snapshot returns the recorded times.
func (t *Traffic) Snapshot() TrafficSnapshot {
	if t == nil {
		return TrafficSnapshot{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return TrafficSnapshot{Phone: t.phone, Admin: t.admin}
}
