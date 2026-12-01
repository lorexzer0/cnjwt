package cnjwt

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ReplayOutcome says how a jti was found in the replay store.
type ReplayOutcome int

// The replay outcomes.
const (
	// ReplayUnchecked: no replay store is configured; the caller records the use.
	ReplayUnchecked ReplayOutcome = iota
	// ReplayFirst: the jti was unused and is now spent on this request.
	ReplayFirst
	// ReplayRepeat: the jti was already spent on this same request. Spec 5.8 lets a
	// command answer with its earlier result; a GET (a poll) should refuse it.
	ReplayRepeat
)

// ErrReplayConflict is returned by a ReplayStore when the jti was spent on another request.
var ErrReplayConflict = errors.New("cnjwt: jti already used for another request")

// ReplayStore spends jtis. Spend must be atomic: of two concurrent first uses, one gets
// ReplayFirst. It keeps a record until u.Until (Unix seconds). A Redis implementation is
// SET key=issuer+jti value=RequestHash NX EXAT Until, then GET and compare on failure.
type ReplayStore interface {
	Spend(ctx context.Context, u Use) (ReplayOutcome, error)
}

// MemoryReplayStore is a ReplayStore for one process and for tests.
type MemoryReplayStore struct {
	now   func() time.Time
	mu    sync.Mutex
	seen  map[[2]string]Use
	calls int
}

// NewMemoryReplayStore makes an empty store. A nil clock means time.Now.
func NewMemoryReplayStore(now func() time.Time) *MemoryReplayStore {
	if now == nil {
		now = time.Now
	}
	return &MemoryReplayStore{now: now, seen: map[[2]string]Use{}}
}

// Spend implements ReplayStore.
func (m *MemoryReplayStore) Spend(_ context.Context, u Use) (ReplayOutcome, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().Unix()
	m.calls++
	if m.calls%256 == 0 {
		for k, old := range m.seen {
			if old.Until <= now {
				delete(m.seen, k)
			}
		}
	}
	key := [2]string{u.Issuer, u.ID}
	if old, ok := m.seen[key]; ok && old.Until > now {
		if old.RequestHash == u.RequestHash {
			return ReplayRepeat, nil
		}
		return ReplayUnchecked, ErrReplayConflict
	}
	m.seen[key] = u
	return ReplayFirst, nil
}
