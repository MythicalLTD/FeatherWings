package server

import "sync/atomic"

var allocationsChangedHook atomic.Pointer[func()]

// OnAllocationsChanged registers a function called whenever the set of servers
// or the allocations of a server may have changed. It must not block.
func OnAllocationsChanged(fn func()) {
	if fn == nil {
		allocationsChangedHook.Store(nil)
		return
	}
	allocationsChangedHook.Store(&fn)
}

func notifyAllocationsChanged() {
	if fn := allocationsChangedHook.Load(); fn != nil {
		(*fn)()
	}
}
