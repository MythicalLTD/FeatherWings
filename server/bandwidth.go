package server

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"

	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/events"
	"github.com/mythicalltd/featherwings/internal/bandwidth"
)

const (
	// bandwidthEvalInterval is how often a running server's quota is checked.
	bandwidthEvalInterval = 30 * time.Second
	// bandwidthRetryInterval is how long Wings waits before it tries to apply a
	// speed limit again after it failed.
	bandwidthRetryInterval = 5 * time.Minute
)

// speedLimiter applies speed limits inside a container's network namespace.
type speedLimiter interface {
	Supported() error
	Apply(ctx context.Context, nsPath string, rates bandwidth.Rates) error
	Limited(ctx context.Context, nsPath string) (bool, error)
}

var bandwidthShaper speedLimiter = bandwidth.NewShaper()

// networkNamespacer is implemented by environments whose containers have their
// own network namespace (Docker).
type networkNamespacer interface {
	NetworkNamespacePath(ctx context.Context) (string, error)
}

// bandwidthLimiter tracks the speed limit applied to a server's container and
// the state of its transfer quota.
type bandwidthLimiter struct {
	busy         atomic.Bool
	pendingForce atomic.Bool // a forced check arrived while another one ran

	mu          sync.Mutex
	gen         uint64          // bumped each time the container's namespace goes away
	known       bool            // applied reflects the running container
	touched     bool            // Wings ran tc on the running container
	probed      bool            // the running container was checked for a limit left from before a Wings restart
	probeAt     time.Time       // when that check last failed
	applied     bandwidth.Rates // Mbit/s in place per direction, 0 for none
	lastEval    time.Time
	lastAttempt time.Time
	lastErr     string
	stopPeriod  string // quota period in which the stop action ran or is running
}

// BandwidthStatus is the bandwidth state of a server, as returned by the API.
type BandwidthStatus struct {
	// Configured is false when the panel sent no bandwidth settings (older panels).
	Configured bool                  `json:"configured"`
	Period     BandwidthPeriodStatus `json:"period"`
	RateLimit  BandwidthRateStatus   `json:"rate_limit"`
}

// BandwidthPeriodStatus is the traffic of the current quota period.
type BandwidthPeriodStatus struct {
	Type         string `json:"type"`
	Start        string `json:"start"`
	RxBytes      uint64 `json:"rx_bytes"`
	TxBytes      uint64 `json:"tx_bytes"`
	CountedBytes uint64 `json:"counted_bytes"`
	Count        string `json:"count"`
	QuotaBytes   int64  `json:"quota_bytes"`
	Action       string `json:"action"`
	Exceeded     bool   `json:"exceeded"`
}

// BandwidthRateStatus is the speed limit of a server. ConfiguredMbit and
// ActiveMbit are the shared limit and the higher of the two directions in
// place, kept for clients that do not read the per-direction fields.
type BandwidthRateStatus struct {
	ConfiguredMbit int             `json:"configured_mbit"`
	Configured     bandwidth.Rates `json:"configured"`
	ThrottleMbit   int             `json:"throttle_mbit"`
	ActiveMbit     int             `json:"active_mbit"`
	Active         bandwidth.Rates `json:"active"`
	Throttled      bool            `json:"throttled"`
	// Supported is false when the host lacks the commands for speed limits. A
	// host that has them but cannot reach the namespace reports it in Error.
	Supported bool   `json:"supported"`
	Error     string `json:"error,omitempty"`
}

// recordBandwidth adds a stats reading to the daily traffic and checks the quota
// every bandwidthEvalInterval.
func (s *Server) recordBandwidth(st environment.Stats) {
	bandwidth.Default().Observe(s.ID(), st.Network.RxBytes, st.Network.TxBytes, time.Duration(st.Uptime)*time.Millisecond)
	s.bw.mu.Lock()
	due := time.Since(s.bw.lastEval) >= bandwidthEvalInterval
	s.bw.mu.Unlock()
	if due {
		go s.EnforceBandwidth(false)
	}
}

// observeBandwidthEvent records traffic readings and container starts from a
// raw environment event. It runs on the event loop before the event is handled
// in its own goroutine, so that readings are counted in the order they came.
func (s *Server) observeBandwidthEvent(v []byte) {
	var e events.Event
	if err := events.DecodeTo(v, &e); err != nil {
		return
	}
	switch e.Topic {
	case environment.ResourceEvent:
		var stats struct {
			Topic string
			Data  environment.Stats
		}
		if err := events.DecodeTo(v, &stats); err != nil {
			return
		}
		s.recordBandwidth(stats.Data)
	case environment.StateChangeEvent:
		if e.Data == environment.ProcessStartingState {
			bandwidth.Default().ContainerStarted(s.ID())
		}
	}
}

// resetBandwidthLimiter forgets the applied speed limit; called when the
// container stops, because its network namespace goes with it.
func (s *Server) resetBandwidthLimiter() {
	s.bw.mu.Lock()
	s.bw.gen++
	s.bw.known = false
	s.bw.touched = false
	s.bw.probed = false
	s.bw.probeAt = time.Time{}
	s.bw.applied = bandwidth.Rates{}
	s.bw.lastErr = ""
	s.bw.mu.Unlock()
}

// bandwidthUsage returns the configuration and the traffic of the current period.
func (s *Server) bandwidthUsage(now time.Time) (bandwidth.Config, bool, bandwidth.Counters, error) {
	cfg, ok := s.Config().BandwidthConfig()
	if !ok {
		cfg = bandwidth.Config{}.Normalized()
	}
	cfg = cfg.ForPeriod(now)
	usage, err := bandwidth.Default().Usage(s.ID(), cfg.PeriodStart(now))
	return cfg, ok, usage, err
}

// EnforceBandwidth checks the transfer quota and brings the container's speed
// limit in line with the configuration. With force set a failed limit is tried
// again right away instead of after bandwidthRetryInterval. A forced check that
// arrives while another check runs is run as soon as that one ends, so that it
// reads the new configuration.
func (s *Server) EnforceBandwidth(force bool) {
	if force {
		s.bw.pendingForce.Store(true)
	}
	for {
		if !s.bw.busy.CompareAndSwap(false, true) {
			return
		}
		run := s.bw.pendingForce.Swap(false) || force
		force = false
		func() {
			defer s.bw.busy.Store(false)
			s.enforceBandwidth(run)
		}()
		if !s.bw.pendingForce.Load() {
			return
		}
	}
}

func (s *Server) enforceBandwidth(force bool) {
	now := time.Now()
	s.bw.mu.Lock()
	s.bw.lastEval = now
	s.bw.mu.Unlock()

	cfg, configured, usage, err := s.bandwidthUsage(now)
	var desired bandwidth.Rates
	if configured {
		if err != nil {
			s.Log().WithField("error", err).Warn("bandwidth: could not read traffic for quota check")
			return
		}
		exceeded := cfg.Exceeded(usage)
		s.enforceQuotaStop(cfg, exceeded, now)
		desired = cfg.DesiredRates(exceeded)
	} else {
		// Older panels send no bandwidth block, and a panel can drop it: count
		// traffic and only remove a limit that Wings put on this container.
		s.bw.mu.Lock()
		touched := s.bw.touched
		s.bw.mu.Unlock()
		if !touched && !s.adoptLeftoverLimit(now) {
			return
		}
	}

	if !s.IsRunning() {
		return
	}
	s.applyBandwidthRates(desired, force, now)
}

// adoptLeftoverLimit checks a running container once for a speed limit that
// Wings put on it before Wings restarted, which the touched flag no longer
// shows. When it finds one, Wings owns that limit again, so that a limit the
// panel dropped while Wings was down is still removed. A container that never
// had a limit is only read, never changed. It reports whether a limit was found.
func (s *Server) adoptLeftoverLimit(now time.Time) bool {
	if !s.IsRunning() {
		return false
	}
	s.bw.mu.Lock()
	if s.bw.probed || (!s.bw.probeAt.IsZero() && now.Sub(s.bw.probeAt) < bandwidthRetryInterval) {
		s.bw.mu.Unlock()
		return false
	}
	gen := s.bw.gen
	s.bw.mu.Unlock()

	ns, ok := s.Environment.(networkNamespacer)
	if !ok || bandwidthShaper.Supported() != nil {
		// No namespace or no tc on this host: Wings cannot have put a limit there.
		s.bw.mu.Lock()
		if s.bw.gen == gen {
			s.bw.probed = true
		}
		s.bw.mu.Unlock()
		return false
	}

	ctx, cancel := context.WithTimeout(s.Context(), 30*time.Second)
	defer cancel()
	path, err := ns.NetworkNamespacePath(ctx)
	limited := false
	if err == nil {
		limited, err = bandwidthShaper.Limited(ctx, path)
	}

	s.bw.mu.Lock()
	defer s.bw.mu.Unlock()
	if s.bw.gen != gen {
		return false
	}
	if err != nil {
		if s.bw.probeAt.IsZero() {
			s.Log().WithField("error", err).Warn("bandwidth: could not check the container for a speed limit")
		}
		s.bw.probeAt = now
		return false
	}
	s.bw.probed, s.bw.probeAt = true, time.Time{}
	if limited {
		s.bw.touched, s.bw.known = true, false
	}
	return limited
}

// enforceQuotaStop stops a running server once per quota period when its quota
// is used up and the quota action is to stop it.
func (s *Server) enforceQuotaStop(cfg bandwidth.Config, exceeded bool, now time.Time) {
	key := cfg.PeriodKey(now)
	running := s.IsRunning()
	s.bw.mu.Lock()
	if !exceeded || cfg.QuotaAction != bandwidth.ActionStop {
		// Under the quota again (a new period, a higher quota or bonus traffic):
		// using up the new quota stops the server again.
		s.bw.stopPeriod = ""
		s.bw.mu.Unlock()
		return
	}
	if !running || s.bw.stopPeriod == key {
		s.bw.mu.Unlock()
		return
	}
	s.bw.stopPeriod = key
	s.bw.mu.Unlock()

	s.PublishConsoleOutputFromDaemon("Server has used its network transfer quota for this period, stopping process now.")
	go func() {
		if err := s.Environment.WaitForStop(s.Context(), time.Minute, true); err != nil {
			s.Log().WithField("error", err).Warn("bandwidth: failed to stop server after the transfer quota was used")
			// Let the next check try again while the server is still over its quota.
			s.bw.mu.Lock()
			if s.bw.stopPeriod == key {
				s.bw.stopPeriod = ""
			}
			s.bw.mu.Unlock()
		}
	}()
}

// applyBandwidthRates puts the desired speed limit on the running container.
func (s *Server) applyBandwidthRates(desired bandwidth.Rates, force bool, now time.Time) {
	s.bw.mu.Lock()
	if s.bw.known && s.bw.applied == desired {
		s.bw.mu.Unlock()
		return
	}
	if !force && s.bw.lastErr != "" && now.Sub(s.bw.lastAttempt) < bandwidthRetryInterval {
		s.bw.mu.Unlock()
		return
	}
	s.bw.lastAttempt = now
	gen := s.bw.gen
	s.bw.mu.Unlock()

	if err := bandwidthShaper.Supported(); err != nil {
		s.bw.mu.Lock()
		if s.bw.gen == gen {
			if desired.None() {
				// Nothing to remove on a host that cannot add limits.
				s.bw.known, s.bw.applied, s.bw.lastErr = true, bandwidth.Rates{}, ""
			} else {
				s.bw.lastErr = err.Error()
			}
		}
		s.bw.mu.Unlock()
		if !desired.None() {
			s.Log().WithField("error", err).Warn("bandwidth: cannot apply speed limit")
		}
		return
	}

	ns, ok := s.Environment.(networkNamespacer)
	if !ok {
		return
	}
	s.bw.mu.Lock()
	if s.bw.gen == gen {
		s.bw.touched = true
	}
	s.bw.mu.Unlock()

	ctx, cancel := context.WithTimeout(s.Context(), 30*time.Second)
	defer cancel()
	path, err := ns.NetworkNamespacePath(ctx)
	if err == nil {
		err = bandwidthShaper.Apply(ctx, path, desired)
	}

	s.bw.mu.Lock()
	defer s.bw.mu.Unlock()
	if s.bw.gen != gen {
		// The container went away while the limit was applied; the next check
		// applies it to the new container.
		return
	}
	if err != nil {
		if s.bw.lastErr != err.Error() {
			s.Log().WithFields(log.Fields{"error": err, "rate_in_mbit": desired.In, "rate_out_mbit": desired.Out}).Warn("bandwidth: failed to apply speed limit")
		}
		s.bw.lastErr = err.Error()
		s.bw.known = false
		return
	}
	if !desired.None() || (s.bw.known && !s.bw.applied.None()) {
		s.Log().WithFields(log.Fields{"rate_in_mbit": desired.In, "rate_out_mbit": desired.Out}).Info("bandwidth: applied speed limit to server")
	}
	s.bw.known, s.bw.applied, s.bw.lastErr = true, desired, ""
}

// checkBandwidthBeforeStart refuses to start a server whose quota is used up
// when the quota action is to stop it. When that quota applies and its traffic
// cannot be read, the start is refused too, so that a failed read never lets a
// server past its quota.
func (s *Server) checkBandwidthBeforeStart() error {
	cfg, configured, usage, err := s.bandwidthUsage(time.Now())
	if !configured || cfg.QuotaAction != bandwidth.ActionStop || cfg.QuotaBytes <= 0 {
		s.rearmQuotaStop()
		return nil
	}
	if err != nil {
		s.PublishConsoleOutputFromDaemon("Could not check this server's network transfer quota, so it was not started. Please try again in a moment.")
		return errors.WithMessage(err, "could not check the network transfer quota")
	}
	if !cfg.Exceeded(usage) {
		s.rearmQuotaStop()
		return nil
	}
	s.PublishConsoleOutputFromDaemon("Server has used its network transfer quota for this period and cannot be started until the next period begins.")
	return ErrBandwidthQuotaExceeded
}

// rearmQuotaStop lets the quota stop the server again. It runs when a start is
// allowed, so that a server started under a raised quota is stopped once it uses
// that quota up, even before a quota check has seen it under the quota.
func (s *Server) rearmQuotaStop() {
	s.bw.mu.Lock()
	s.bw.stopPeriod = ""
	s.bw.mu.Unlock()
}

// BandwidthStatus returns the traffic of the current period and the speed limit.
func (s *Server) BandwidthStatus() (BandwidthStatus, error) {
	now := time.Now()
	cfg, configured, usage, err := s.bandwidthUsage(now)
	if err != nil {
		return BandwidthStatus{}, err
	}
	exceeded := cfg.Exceeded(usage)
	st := BandwidthStatus{
		Configured: configured,
		Period: BandwidthPeriodStatus{
			Type:         cfg.QuotaPeriod,
			Start:        cfg.PeriodStart(now).Format(bandwidth.DayFormat),
			RxBytes:      usage.Rx,
			TxBytes:      usage.Tx,
			CountedBytes: cfg.Counted(usage),
			Count:        cfg.QuotaCount,
			QuotaBytes:   cfg.QuotaBytes,
			Action:       cfg.QuotaAction,
			Exceeded:     exceeded,
		},
		RateLimit: BandwidthRateStatus{
			ConfiguredMbit: cfg.RateLimitMbit,
			Configured:     cfg.ConfiguredRates(),
			ThrottleMbit:   cfg.ThrottleMbit,
			Supported:      bandwidthShaper.Supported() == nil,
		},
	}
	s.bw.mu.Lock()
	if s.bw.known {
		st.RateLimit.Active = s.bw.applied
	}
	st.RateLimit.Error = s.bw.lastErr
	s.bw.mu.Unlock()
	st.RateLimit.ActiveMbit = max(st.RateLimit.Active.In, st.RateLimit.Active.Out)
	st.RateLimit.Throttled = exceeded && cfg.QuotaAction == bandwidth.ActionThrottle && !st.RateLimit.Active.None() && st.RateLimit.Active != st.RateLimit.Configured
	return st, nil
}
