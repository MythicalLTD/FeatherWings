package server

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/remote"
)

// stateReportKind tells the state report worker what a queued request does.
type stateReportKind int

const (
	// stateReportEvent reports the state carried by an environment state change
	// event, in the order the events were received.
	stateReportEvent stateReportKind = iota
	// stateReportCurrent is an explicit OnStateChange call: it reports the state
	// the environment has when the request is processed.
	stateReportCurrent
	// stateReportSync is a ReportPowerState call: it reports a missed transition
	// if tracking drifted, otherwise it re-sends the current state as a heartbeat.
	stateReportSync
)

type stateReportRequest struct {
	kind  stateReportKind
	state string
	ctx   context.Context
	// done receives the result; nil for requests nobody waits for.
	done chan error
	// abandoned is set when the caller stopped waiting for the request.
	abandoned atomic.Bool
}

// stateReporter runs every state report of one server on a single worker, in
// the order the requests were queued. Environment events are delivered to their
// handlers by separate goroutines, so without this the "offline" that follows a
// "stopping" could be handled first and be reported as "running" -> "offline",
// which the Panel treats as a crash. Concurrent OnStateChange and
// ReportPowerState calls could also read the same tracked state and report the
// same transition twice.
type stateReporter struct {
	once    sync.Once
	mu      sync.Mutex
	queue   []*stateReportRequest
	wake    chan struct{}
	stopped bool
	// recordedByHook is set when the environment records its state changes
	// directly, so the event listener does not queue them a second time.
	recordedByHook atomic.Bool
	// orderMu orders state changes recorded by the environment against
	// OnStateChange and ReportPowerState calls, which read the live state.
	orderMu sync.Mutex
	// recorded is the state of the last recorded state change.
	recorded    string
	hasRecorded bool
	// busy is true while the worker handles a request.
	busy bool
}

// recordStateChange queues a state change for reporting and notes when the
// server entered the new state. It is called from the environment while the
// state changes, or from the event listener for environments that do not record
// their changes directly. Either way it runs in the order of the changes and
// does not wait for the Panel.
func (s *Server) recordStateChange(st string) {
	r := &s.stateReports
	r.orderMu.Lock()
	defer r.orderMu.Unlock()
	if !r.hasRecorded || r.recorded != st {
		r.recorded = st
		r.hasRecorded = true
		s.noteStateEntered()
	}
	s.enqueueStateReport(&stateReportRequest{kind: stateReportEvent, state: st})
}

// submitOrderedStateReport queues a request that reads the live environment
// state when it runs, after every state change made before the call.
func (s *Server) submitOrderedStateReport(req *stateReportRequest) error {
	r := &s.stateReports
	r.orderMu.Lock()
	// Every state change made so far has been recorded and queued. A change
	// that was missed, for example an event the environment dropped, is
	// recorded here as observed, so the time spent in it is counted from now
	// and not from an earlier state.
	st := s.Environment.State()
	// Report the state observed now. Changes made after this call are recorded
	// after this request and are reported after it.
	req.state = st
	if !r.hasRecorded || r.recorded != st {
		r.recorded = st
		r.hasRecorded = true
		s.noteStateEntered()
	}
	err := s.submitStateReportLocked(req)
	return err
}

// queuedStateReports returns how many requests are waiting to be handled.
func (s *Server) queuedStateReports() int {
	r := &s.stateReports
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queue)
}

// stateReportsIdle reports whether no request is waiting or being handled.
func (s *Server) stateReportsIdle() bool {
	r := &s.stateReports
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queue) == 0 && !r.busy
}

// enqueueStateReport adds a request to the end of the server's queue and
// returns at once. It never blocks on the Panel.
func (s *Server) enqueueStateReport(req *stateReportRequest) {
	r := &s.stateReports
	r.once.Do(func() {
		r.wake = make(chan struct{}, 1)
		go s.runStateReports()
	})

	r.mu.Lock()
	stopped := r.stopped
	if !stopped {
		r.queue = append(r.queue, req)
	}
	r.mu.Unlock()

	if stopped {
		if req.done != nil {
			req.done <- s.Context().Err()
		}
		return
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// runStateReports processes queued state reports one at a time until the
// server is destroyed.
func (s *Server) runStateReports() {
	r := &s.stateReports
	for {
		select {
		case <-s.Context().Done():
			r.mu.Lock()
			r.stopped = true
			pending := r.queue
			r.queue = nil
			r.mu.Unlock()
			for _, req := range pending {
				if req.done != nil {
					req.done <- s.Context().Err()
				}
			}
			return
		case <-r.wake:
			for {
				r.mu.Lock()
				if len(r.queue) == 0 {
					r.busy = false
					r.mu.Unlock()
					break
				}
				req := r.queue[0]
				r.queue[0] = nil
				r.queue = r.queue[1:]
				r.busy = true
				r.mu.Unlock()

				if s.Context().Err() != nil {
					// The server was destroyed; drop what is left.
					r.mu.Lock()
					r.stopped = true
					pending := append([]*stateReportRequest{req}, r.queue...)
					r.queue = nil
					r.busy = false
					r.mu.Unlock()
					for _, p := range pending {
						if p.done != nil {
							p.done <- s.Context().Err()
						}
					}
					return
				}

				var err error
				if req.abandoned.Load() {
					err = req.ctx.Err()
				} else {
					err = s.handleStateReport(req)
				}
				if req.done != nil {
					req.done <- err
				}
			}
		}
	}
}

// submitStateReport queues a request and waits until it has been processed.
func (s *Server) submitStateReport(req *stateReportRequest) error {
	r := &s.stateReports
	r.orderMu.Lock()
	return s.submitStateReportLocked(req)
}

// submitStateReportLocked is submitStateReport with orderMu held; it releases it.
func (s *Server) submitStateReportLocked(req *stateReportRequest) error {
	req.done = make(chan error, 1)
	s.enqueueStateReport(req)
	s.stateReports.orderMu.Unlock()

	var reqDone <-chan struct{}
	if req.ctx != nil {
		reqDone = req.ctx.Done()
	}
	select {
	case err := <-req.done:
		return err
	case <-s.Context().Done():
		return s.Context().Err()
	case <-reqDone:
		// Stop waiting, and let the worker skip the request if it has not
		// started it yet.
		req.abandoned.Store(true)
		return req.ctx.Err()
	}
}

func (s *Server) handleStateReport(req *stateReportRequest) error {
	switch req.kind {
	case stateReportEvent:
		s.applyStateChange(req.state)
	case stateReportCurrent:
		s.applyStateChange(req.state)
	case stateReportSync:
		if s.resources.State.Load() != req.state {
			s.applyStateChange(req.state)
			return nil
		}
		sc := remote.ServerStateChange{PrevState: req.state, NewState: req.state}
		s.Log().WithField("state_change", sc).Debug("syncing server power state to panel")
		return s.client.PushServerStateChange(req.ctx, s.ID(), sc)
	}
	return nil
}

// OnStateChange reports the current state of the server. This function handles
// crash detection as well as reporting to event listeners for the server.
//
// The call is handled in order with the state change events received from the
// environment and with other calls that report the state, and returns once the
// change has been reported to the Panel.
func (s *Server) OnStateChange() {
	_ = s.submitOrderedStateReport(&stateReportRequest{kind: stateReportCurrent})
}

// applyStateChange records the new state, runs crash detection and pushes the
// change to the Panel. It only runs on the state report worker, so the tracked
// state is read and updated by one goroutine at a time and changes reach the
// Panel in the order they were queued.
func (s *Server) applyStateChange(st string) {
	prevState := s.resources.State.Load()
	// Update the currently tracked state for the server.
	s.resources.State.Store(st)

	// Emit the event to any listeners that are currently registered.
	if prevState != st {
		s.Log().WithField("status", st).Debug("saw server status change event")
		s.Events().Publish(StatusEvent, st)
	}

	// Reset the resource usage to 0 when the process fully stops so that all the UI
	// views in the Panel correctly display 0.
	if st == environment.ProcessOfflineState || st == environment.ProcessErrorState {
		s.resources.Reset()
		s.resetBandwidthLimiter()
		s.Events().Publish(StatsEvent, s.Proc())
	}

	// If server was in an online state, and is now in an offline state we should handle
	// that as a crash event. In that scenario, check the last crash time, and the crash
	// counter.
	//
	// In the event that we have passed the thresholds, don't do anything, otherwise
	// automatically attempt to start the process back up for the user. This is done in a
	// separate thread as to not block any actions currently taking place in the flow
	// that called this function.
	//
	// Transitioning to ProcessErrorState must NOT trigger crash restarts — the runtime
	// is unhealthy and auto-start would loop into the same failure.
	sc := remote.ServerStateChange{PrevState: prevState, NewState: st}
	if (prevState == environment.ProcessStartingState || prevState == environment.ProcessRunningState) && st == environment.ProcessOfflineState {
		s.Log().Info("detected server as entering a crashed state; running crash handler")

		// Tell the Panel how the process stopped so its crash history has the
		// exit code. This is read before the crash handler may restart it.
		if code, oom, err := s.Environment.ExitState(); err == nil {
			ec := int(code)
			sc.ExitCode = &ec
			sc.OomKilled = &oom
		}

		go func(server *Server) {
			if err := server.handleServerCrash(); err != nil {
				if IsTooFrequentCrashError(err) {
					server.Log().Info("did not restart server after crash; occurred too soon after the last")
				} else if IsMaxRestartsCrashError(err) {
					server.Log().Info("did not restart server after crash; maximum automatic restart limit reached")
				} else {
					s.PublishConsoleOutputFromDaemon("Server crash was detected but an error occurred while handling it.")
					server.Log().WithField("error", err).Error("failed to handle server crash")
				}
			}
		}(s)
	}

	// Push status update to Panel
	s.Log().WithField("state_change", sc).Debug("pushing server status change to panel")
	err := s.client.PushServerStateChange(context.Background(), s.ID(), sc)
	if err != nil {
		s.Log().WithField("error", err).Error("error pushing server status change to panel")
	}
}

// ReportPowerState re-reports the current container power state to the Panel so
// its database stays accurate even when a transition push was missed. If local
// tracking has drifted from the environment, this runs full OnStateChange
// handling (events / crash detection) instead of a silent heartbeat.
//
// The call is handled in order with the state change events received from the
// environment, so it does not report a transition that an event still waiting
// to be handled will report as well.
func (s *Server) ReportPowerState(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return s.submitOrderedStateReport(&stateReportRequest{kind: stateReportSync, ctx: ctx})
}
