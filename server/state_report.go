package server

import (
	"context"
	"sync"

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
					r.mu.Unlock()
					break
				}
				req := r.queue[0]
				r.queue[0] = nil
				r.queue = r.queue[1:]
				r.mu.Unlock()

				err := s.handleStateReport(req)
				if req.done != nil {
					req.done <- err
				}
			}
		}
	}
}

// submitStateReport queues a request and waits until it has been processed.
func (s *Server) submitStateReport(req *stateReportRequest) error {
	req.done = make(chan error, 1)
	s.enqueueStateReport(req)
	select {
	case err := <-req.done:
		return err
	case <-s.Context().Done():
		return s.Context().Err()
	}
}

func (s *Server) handleStateReport(req *stateReportRequest) error {
	switch req.kind {
	case stateReportEvent:
		s.applyStateChange(req.state)
	case stateReportCurrent:
		s.applyStateChange(s.Environment.State())
	case stateReportSync:
		st := s.Environment.State()
		if s.resources.State.Load() != st {
			s.applyStateChange(st)
			return nil
		}
		sc := remote.ServerStateChange{PrevState: st, NewState: st}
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
	_ = s.submitStateReport(&stateReportRequest{kind: stateReportCurrent})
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
		s.noteStateEntered()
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
	if (prevState == environment.ProcessStartingState || prevState == environment.ProcessRunningState) && st == environment.ProcessOfflineState {
		s.Log().Info("detected server as entering a crashed state; running crash handler")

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
	sc := remote.ServerStateChange{PrevState: prevState, NewState: st}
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
	return s.submitStateReport(&stateReportRequest{kind: stateReportSync, ctx: ctx})
}
