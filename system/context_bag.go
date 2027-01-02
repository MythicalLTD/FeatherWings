package system

import (
	"context"
	"sync"
	"time"
)

// revocationRetention is how long a canceled key is remembered, so that a login
// that was in progress when access was revoked is still refused by ContextSince.
const revocationRetention = 10 * time.Minute

type ctxHolder struct {
	ctx    context.Context
	cancel context.CancelFunc
}

type ContextBag struct {
	mu    sync.Mutex
	ctx   context.Context
	items map[string]ctxHolder

	// When each key, and all keys at once, were last canceled.
	revoked    map[string]time.Time
	revokedAll time.Time
}

func NewContextBag(ctx context.Context) *ContextBag {
	return &ContextBag{ctx: ctx, items: make(map[string]ctxHolder), revoked: make(map[string]time.Time)}
}

// Context returns a context for the given key. If a value already exists in the
// internal map it is returned, otherwise a new cancelable context is returned.
// This context is shared between all callers until the cancel function is called
// by calling Cancel or CancelAll.
func (cb *ContextBag) Context(key string) context.Context {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	return cb.contextLocked(key)
}

// ContextSince returns the context for the given key, like Context, unless the
// key was canceled at or after since. Callers pass the time the access they rely
// on was checked, so that access revoked after that check is not used.
func (cb *ContextBag) ContextSince(key string, since time.Time) (context.Context, bool) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if !cb.revokedAll.IsZero() && !cb.revokedAll.Before(since) {
		return nil, false
	}
	if t, ok := cb.revoked[key]; ok && !t.Before(since) {
		return nil, false
	}
	return cb.contextLocked(key), true
}

func (cb *ContextBag) contextLocked(key string) context.Context {
	if _, ok := cb.items[key]; !ok {
		ctx, cancel := context.WithCancel(cb.ctx) //nolint:gosec // cancel is stored and called by Cancel or CancelAll
		cb.items[key] = ctxHolder{ctx, cancel}
	}

	return cb.items[key].ctx
}

func (cb *ContextBag) Cancel(key string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := time.Now()
	for k, t := range cb.revoked {
		if now.Sub(t) > revocationRetention {
			delete(cb.revoked, k)
		}
	}
	cb.revoked[key] = now

	if v, ok := cb.items[key]; ok {
		v.cancel()
		delete(cb.items, key)
	}
}

func (cb *ContextBag) CancelAll() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.revokedAll = time.Now()
	for _, v := range cb.items {
		v.cancel()
	}

	cb.items = make(map[string]ctxHolder)
}
