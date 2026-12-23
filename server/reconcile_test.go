package server

import (
	"context"
	"testing"
	"time"

	. "github.com/franela/goblin"

	"github.com/mythicalltd/featherwings/environment"
)

func TestRuntimeReconciliationHelpers(t *testing.T) {
	g := Goblin(t)

	g.Describe("runtime tracker", func() {
		g.It("defaults to healthy ok status", func() {
			s := &Server{}
			info := s.Runtime()
			g.Assert(info.Status).Equal(RuntimeStatusOK)
			g.Assert(info.Healthy).IsTrue()
		})

		g.It("tracks unhealthy desync status", func() {
			s := &Server{}
			s.setRuntimeStatus(RuntimeStatusDesynced, "pid is 0")
			info := s.Runtime()
			g.Assert(info.Status).Equal(RuntimeStatusDesynced)
			g.Assert(info.Healthy).IsFalse()
			g.Assert(info.Message).Equal("pid is 0")
			g.Assert(info.CheckedAt > 0).IsTrue()
		})

		g.It("bumps and resets failure counts", func() {
			s := &Server{}
			g.Assert(s.bumpRuntimeFailure()).Equal(1)
			g.Assert(s.bumpRuntimeFailure()).Equal(2)
			s.resetRuntimeFailures()
			g.Assert(s.bumpRuntimeFailure()).Equal(1)
		})

		g.It("tracks recovery cooldown from lastRecoveredAt", func() {
			s := &Server{}
			g.Assert(s.inRecoveryCooldown(5 * time.Minute)).IsFalse()

			s.initRuntimeTracker()
			s.runtime.mu.Lock()
			s.runtime.lastRecoveredAt = time.Now()
			s.runtime.mu.Unlock()

			g.Assert(s.inRecoveryCooldown(5 * time.Minute)).IsTrue()
			g.Assert(s.inRecoveryCooldown(0)).IsFalse()

			s.runtime.mu.Lock()
			s.runtime.lastRecoveredAt = time.Now().Add(-10 * time.Minute)
			s.runtime.mu.Unlock()
			g.Assert(s.inRecoveryCooldown(5 * time.Minute)).IsFalse()
		})

		g.It("records state entered timestamps", func() {
			s := &Server{}
			before := time.Now().Add(-time.Second)
			s.noteStateEntered()
			entered := s.stateEnteredAt()
			g.Assert(entered.After(before)).IsTrue()
			g.Assert(entered.Before(time.Now().Add(time.Second))).IsTrue()
		})
	})

	g.Describe("process error state", func() {
		g.It("exposes error constant for runtime failures", func() {
			g.Assert(environment.ProcessErrorState).Equal("error")
		})
	})
}

// notRunningEnvironment is an environment whose container is not running.
type notRunningEnvironment struct {
	*stateReportEnvironment
	onInspect func()
}

func (e *notRunningEnvironment) IsRunning(context.Context) (bool, error) {
	if e.onInspect != nil {
		e.onInspect()
	}
	return false, nil
}

// A start re-creates the container after it sets the state to "starting", so the
// container is not running until the start is done. That server is not desynced.
func TestReconcileLeavesStartInProgressAlone(t *testing.T) {
	tests := []struct {
		name string
		// state the server is in, and whether a power action holds the lock.
		state  string
		locked bool
		// finishes releases the lock while Docker is asked about the container.
		finishes bool
		// age is how long ago the server entered the state.
		age    time.Duration
		action string
		want   string
	}{
		{name: "start in progress", state: environment.ProcessStartingState, locked: true, action: "noop", want: environment.ProcessStartingState},
		{name: "start pulling a large image", state: environment.ProcessStartingState, locked: true, age: 10 * time.Minute, action: "noop", want: environment.ProcessStartingState},
		{name: "start finishes during the inspect", state: environment.ProcessStartingState, locked: true, finishes: true, action: "noop", want: environment.ProcessStartingState},
		{name: "starting without a start in progress", state: environment.ProcessStartingState, action: "forced_offline", want: environment.ProcessOfflineState},
		{name: "running", state: environment.ProcessRunningState, action: "forced_offline", want: environment.ProcessOfflineState},
		{name: "running with a power action in progress", state: environment.ProcessRunningState, locked: true, action: "forced_offline", want: environment.ProcessOfflineState},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, base := newStateReportServer(t, &stateReportClient{}, tt.state)
			env := &notRunningEnvironment{stateReportEnvironment: base}
			s.Environment = env
			s.initRuntimeTracker()
			s.runtime.mu.Lock()
			s.runtime.stateEnteredAt = time.Now().Add(-tt.age)
			s.runtime.mu.Unlock()
			if tt.locked {
				if err := s.powerLock.Acquire(); err != nil {
					t.Fatal(err)
				}
			}
			if tt.finishes {
				env.onInspect = s.powerLock.Release
			}

			result, err := s.ReconcileRuntime(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if result.Action != tt.action || env.State() != tt.want {
				t.Fatalf("got action %q and state %q, want %q and %q", result.Action, env.State(), tt.action, tt.want)
			}
			// Otherwise the next pass can see the container run and call the start stuck.
			if since := time.Since(s.stateEnteredAt()); result.Action == "noop" && since > time.Minute {
				t.Fatalf("the pull counts as %s of a stuck start", since)
			}
		})
	}
}
