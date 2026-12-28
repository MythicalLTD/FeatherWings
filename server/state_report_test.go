package server

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/events"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

// stateReportEnvironment is a container whose state the test sets by hand. Like
// the Docker environment it publishes a state change event for every change.
// When hook is set, it is called with the new state before the event is
// published, as the Docker environment does.
type stateReportEnvironment struct {
	environment.ProcessEnvironment
	mu    sync.Mutex
	state string
	bus   *events.Bus
	hook  func(state string)
	exit  *testExitState
}

type testExitState struct {
	code uint32
	oom  bool
}

func (e *stateReportEnvironment) State() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

func (e *stateReportEnvironment) Events() *events.Bus { return e.bus }

func (e *stateReportEnvironment) SetLogCallback(func([]byte)) {}

// ExitState reports the exit state set by the test, or an error when none was
// set, as a container that cannot be inspected would.
func (e *stateReportEnvironment) ExitState() (uint32, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.exit == nil {
		return 0, false, errors.New("no exit state")
	}
	return e.exit.code, e.exit.oom, nil
}

func (e *stateReportEnvironment) SetState(state string) {
	e.mu.Lock()
	changed := e.state != state
	e.state = state
	e.mu.Unlock()
	if changed {
		if e.hook != nil {
			e.hook(state)
		}
		e.bus.Publish(environment.StateChangeEvent, state)
	}
}

// useStateChangeHook makes the environment record its state changes directly,
// as the Docker environment does in production.
func useStateChangeHook(s *Server, env *stateReportEnvironment) {
	env.hook = s.recordStateChange
	s.stateReports.recordedByHook.Store(true)
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// stateReportClient records the state changes pushed to the Panel. When entered
// is set, it signals entered and waits for release on the first push, which
// holds that report open while the test queues more work.
type stateReportClient struct {
	remote.Client
	mu      sync.Mutex
	changes []remote.ServerStateChange
	delay   time.Duration

	entered chan struct{}
	release chan struct{}
	once    sync.Once
	calls   atomic.Int32
}

func (c *stateReportClient) PushServerStateChange(_ context.Context, _ string, sc remote.ServerStateChange) error {
	if c.entered != nil && c.calls.Add(1) == 1 {
		close(c.entered)
		<-c.release
	}
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	c.mu.Lock()
	c.changes = append(c.changes, sc)
	c.mu.Unlock()
	return nil
}

func (c *stateReportClient) snapshot() []remote.ServerStateChange {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]remote.ServerStateChange(nil), c.changes...)
}

func (c *stateReportClient) waitFor(t *testing.T, n int) []remote.ServerStateChange {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := c.snapshot()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d state reports, got %v", n, got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newStateReportServer(t *testing.T, client *stateReportClient, state string) (*Server, *stateReportEnvironment) {
	t.Helper()
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.AuthenticationToken = "test-token"
	cfg.System.CrashDetection.CrashDetectionEnabled = false
	config.Set(cfg)

	s, err := New(client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.CtxCancel)
	// Crashes are handled in the background, which can still be going on when the
	// next test changes the global configuration. Turn it off for the server too, so
	// that it does not try to restart it then.
	s.cfg.crashDetectionFromPanel = true
	s.cfg.CrashDetectionEnabled = false
	env := &stateReportEnvironment{state: state, bus: events.NewBus()}
	s.Environment = env
	s.resources.State.Store(state)
	fs, err := filesystem.New(filepath.Join(t.TempDir(), "data"), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.fs = fs
	return s, env
}

func formatChanges(changes []remote.ServerStateChange) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		out = append(out, c.PrevState+" -> "+c.NewState)
	}
	return out
}

func equalChanges(got []remote.ServerStateChange, want ...remote.ServerStateChange) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func change(prev, next string) remote.ServerStateChange {
	return remote.ServerStateChange{PrevState: prev, NewState: next}
}

// A normal stop goes running -> stopping -> offline. Even when the stopping
// report is still on its way to the Panel, the offline event that follows must
// be reported as stopping -> offline, never as running -> offline.
func TestStopIsReportedInOrder(t *testing.T) {
	for i := 0; i < 20; i++ {
		client := &stateReportClient{entered: make(chan struct{}), release: make(chan struct{})}
		s, env := newStateReportServer(t, client, environment.ProcessRunningState)
		s.StartEventListeners()

		env.SetState(environment.ProcessStoppingState)
		select {
		case <-client.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the stopping report was not sent")
		}
		env.SetState(environment.ProcessOfflineState)
		// Release the stopping report only once the offline event is queued
		// behind it.
		waitUntil(t, "the offline event is queued", func() bool { return s.queuedStateReports() >= 1 })
		close(client.release)

		waitUntil(t, "all state reports are handled", s.stateReportsIdle)
		got := client.snapshot()
		if !equalChanges(got,
			change(environment.ProcessRunningState, environment.ProcessStoppingState),
			change(environment.ProcessStoppingState, environment.ProcessOfflineState),
		) {
			t.Fatalf("stop reported as %v", formatChanges(got))
		}
	}
}

// A full start and stop cycle reported through the event listener keeps every
// transition in order.
func TestStateEventsAreReportedInOrder(t *testing.T) {
	for i := 0; i < 20; i++ {
		client := &stateReportClient{delay: time.Millisecond}
		s, env := newStateReportServer(t, client, environment.ProcessOfflineState)
		s.StartEventListeners()

		env.SetState(environment.ProcessStartingState)
		env.SetState(environment.ProcessRunningState)
		env.SetState(environment.ProcessStoppingState)
		env.SetState(environment.ProcessOfflineState)

		client.waitFor(t, 4)
		waitUntil(t, "all state reports are handled", s.stateReportsIdle)
		got := client.snapshot()
		if !equalChanges(got,
			change(environment.ProcessOfflineState, environment.ProcessStartingState),
			change(environment.ProcessStartingState, environment.ProcessRunningState),
			change(environment.ProcessRunningState, environment.ProcessStoppingState),
			change(environment.ProcessStoppingState, environment.ProcessOfflineState),
		) {
			t.Fatalf("cycle reported as %v", formatChanges(got))
		}
	}
}

// Concurrent OnStateChange calls for the same change report the transition
// once; the other calls see the state already tracked.
func TestConcurrentOnStateChangeReportsTransitionOnce(t *testing.T) {
	client := &stateReportClient{delay: time.Millisecond}
	s, env := newStateReportServer(t, client, environment.ProcessRunningState)
	env.SetState(environment.ProcessOfflineState)
	// SetState published an event, but no listener is registered, so only the
	// explicit calls below report it.

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.OnStateChange()
		}()
	}
	wg.Wait()

	got := client.snapshot()
	transitions := 0
	for _, c := range got {
		if c.PrevState == environment.ProcessRunningState && c.NewState == environment.ProcessOfflineState {
			transitions++
		}
		if c.PrevState != c.NewState && !(c.PrevState == environment.ProcessRunningState && c.NewState == environment.ProcessOfflineState) {
			t.Fatalf("unexpected report %s -> %s", c.PrevState, c.NewState)
		}
	}
	if transitions != 1 {
		t.Fatalf("running -> offline reported %d times: %v", transitions, formatChanges(got))
	}
}

// A periodic ReportPowerState that runs while a stop is still being reported
// must not report the stop itself, and must not report running -> offline.
func TestReportPowerStateDoesNotDuplicateQueuedStop(t *testing.T) {
	for i := 0; i < 20; i++ {
		client := &stateReportClient{entered: make(chan struct{}), release: make(chan struct{})}
		s, env := newStateReportServer(t, client, environment.ProcessRunningState)
		s.StartEventListeners()

		env.SetState(environment.ProcessStoppingState)
		select {
		case <-client.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the stopping report was not sent")
		}
		env.SetState(environment.ProcessOfflineState)

		var wg sync.WaitGroup
		for j := 0; j < 4; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := s.ReportPowerState(context.Background()); err != nil {
					t.Errorf("ReportPowerState: %v", err)
				}
			}()
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.OnStateChange()
			}()
		}
		// Release the stopping report only once the offline event and all the
		// ReportPowerState and OnStateChange calls are queued behind it.
		waitUntil(t, "the offline event and the calls are queued", func() bool { return s.queuedStateReports() >= 9 })
		close(client.release)
		wg.Wait()
		waitUntil(t, "all state reports are handled", s.stateReportsIdle)

		got := client.snapshot()
		offlineTransitions := 0
		for _, c := range got {
			if c.PrevState == environment.ProcessRunningState && c.NewState == environment.ProcessOfflineState {
				t.Fatalf("reported a false crash: %v", formatChanges(got))
			}
			if c.NewState == environment.ProcessOfflineState && c.PrevState != c.NewState {
				offlineTransitions++
				if c.PrevState != environment.ProcessStoppingState {
					t.Fatalf("offline reported from %s: %v", c.PrevState, formatChanges(got))
				}
			}
		}
		if !equalChanges(got[:2],
			change(environment.ProcessRunningState, environment.ProcessStoppingState),
			change(environment.ProcessStoppingState, environment.ProcessOfflineState),
		) {
			t.Fatalf("stop reported as %v", formatChanges(got))
		}
		if offlineTransitions != 1 {
			t.Fatalf("stopping -> offline reported %d times: %v", offlineTransitions, formatChanges(got))
		}
	}
}

// Reports queued before the server is destroyed do not leave callers waiting.
func TestStateReportReturnsWhenServerDestroyed(t *testing.T) {
	client := &stateReportClient{}
	s, _ := newStateReportServer(t, client, environment.ProcessOfflineState)
	s.CtxCancel()

	done := make(chan struct{})
	go func() {
		s.OnStateChange()
		_ = s.ReportPowerState(context.Background())
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("state report did not return after the server was destroyed")
	}
}

// With the Docker environment, state changes are recorded as they are made. A
// periodic sync that runs after a stop was made, while an earlier report is
// still on its way to the Panel, is queued after the stop and does not report
// the stop ahead of it.
func TestSyncAfterRecordedStopKeepsOrder(t *testing.T) {
	for i := 0; i < 20; i++ {
		client := &stateReportClient{entered: make(chan struct{}), release: make(chan struct{})}
		s, env := newStateReportServer(t, client, environment.ProcessRunningState)
		useStateChangeHook(s, env)
		s.StartEventListeners()

		env.SetState(environment.ProcessStartingState)
		select {
		case <-client.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the starting report was not sent")
		}
		env.SetState(environment.ProcessRunningState)
		env.SetState(environment.ProcessStoppingState)
		env.SetState(environment.ProcessOfflineState)

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.ReportPowerState(context.Background()); err != nil {
				t.Errorf("ReportPowerState: %v", err)
			}
		}()
		waitUntil(t, "every change and the sync are queued", func() bool { return s.queuedStateReports() >= 4 })
		close(client.release)
		wg.Wait()
		waitUntil(t, "all state reports are handled", s.stateReportsIdle)

		got := client.snapshot()
		if !equalChanges(got,
			change(environment.ProcessRunningState, environment.ProcessStartingState),
			change(environment.ProcessStartingState, environment.ProcessRunningState),
			change(environment.ProcessRunningState, environment.ProcessStoppingState),
			change(environment.ProcessStoppingState, environment.ProcessOfflineState),
			change(environment.ProcessOfflineState, environment.ProcessOfflineState),
		) {
			t.Fatalf("reported as %v", formatChanges(got))
		}
	}
}

// The time a server entered a state is noted when the state changes, not when
// the change is reported to the Panel, so a slow earlier report does not make a
// new stopping state look old to reconciliation.
func TestStateEnteredTimeDoesNotWaitForPanel(t *testing.T) {
	client := &stateReportClient{entered: make(chan struct{}), release: make(chan struct{})}
	s, env := newStateReportServer(t, client, environment.ProcessRunningState)
	useStateChangeHook(s, env)
	s.StartEventListeners()

	env.SetState(environment.ProcessStartingState)
	select {
	case <-client.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the starting report was not sent")
	}
	before := time.Now()
	env.SetState(environment.ProcessStoppingState)
	entered := s.stateEnteredAt()
	close(client.release)
	if entered.Before(before) {
		t.Fatalf("stopping was noted at %v, before it began at %v", entered, before)
	}
}

// ReportPowerState returns when its context ends while earlier reports are
// still being sent, and the abandoned sync is not sent later.
func TestReportPowerStateReturnsWhenContextEnds(t *testing.T) {
	client := &stateReportClient{entered: make(chan struct{}), release: make(chan struct{})}
	s, env := newStateReportServer(t, client, environment.ProcessRunningState)
	useStateChangeHook(s, env)

	env.SetState(environment.ProcessStartingState)
	select {
	case <-client.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the starting report was not sent")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.ReportPowerState(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected deadline exceeded, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReportPowerState did not return after its context ended")
	}
	close(client.release)
	waitUntil(t, "all state reports are handled", s.stateReportsIdle)
	if got := client.snapshot(); len(got) != 1 {
		t.Fatalf("abandoned sync was sent: %v", formatChanges(got))
	}
}
