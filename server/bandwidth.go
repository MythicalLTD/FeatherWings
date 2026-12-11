package server

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apex/log"

	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/internal/bandwidth"
)

const (
	// bandwidthEvalInterval is how often a running server's quota is checked.
	bandwidthEvalInterval = 30 * time.Second
	// bandwidthRetryInterval is how long Wings waits before it tries to apply a
	// speed limit again after it failed.
	bandwidthRetryInterval = 5 * time.Minute
)

var bandwidthShaper = bandwidth.NewShaper()

// networkNamespacer is implemented by environments whose containers have their
// own network namespace (Docker).
type networkNamespacer interface {
	NetworkNamespacePath(ctx context.Context) (string, error)
}

// bandwidthLimiter tracks the speed limit applied to a server's container and
// the state of its transfer quota.
type bandwidthLimiter struct {
	busy atomic.Bool

	mu          sync.Mutex
	known       bool            // applied reflects the running container
	applied     bandwidth.Rates // Mbit/s in place per direction, 0 for none
	lastEval    time.Time
	lastAttempt time.Time
	lastErr     string
	stopPeriod  string // quota period in which the stop action already ran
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
	Supported      bool            `json:"supported"`
	Error          string          `json:"error,omitempty"`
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

// resetBandwidthLimiter forgets the applied speed limit; called when the
// container stops, because its network namespace goes with it.
func (s *Server) resetBandwidthLimiter() {
	s.bw.mu.Lock()
	s.bw.known = false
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
// again right away instead of after bandwidthRetryInterval.
func (s *Server) EnforceBandwidth(force bool) {
	if !s.bw.busy.CompareAndSwap(false, true) {
		return
	}
	defer s.bw.busy.Store(false)

	now := time.Now()
	s.bw.mu.Lock()
	s.bw.lastEval = now
	s.bw.mu.Unlock()

	cfg, configured, usage, err := s.bandwidthUsage(now)
	if err != nil {
		s.Log().WithField("error", err).Warn("bandwidth: could not read traffic for quota check")
		return
	}
	if !configured {
		// Older panels send no bandwidth block: count traffic, limit nothing.
		return
	}
	exceeded := cfg.Exceeded(usage)

	if exceeded && cfg.QuotaAction == bandwidth.ActionStop && s.IsRunning() {
		key := cfg.PeriodKey(now)
		s.bw.mu.Lock()
		first := s.bw.stopPeriod != key
		s.bw.stopPeriod = key
		s.bw.mu.Unlock()
		if first {
			s.PublishConsoleOutputFromDaemon("Server has used its network transfer quota for this period, stopping process now.")
			go func() {
				if err := s.Environment.WaitForStop(s.Context(), time.Minute, true); err != nil {
					s.Log().WithField("error", err).Warn("bandwidth: failed to stop server after the transfer quota was used")
				}
			}()
		}
	}

	if !s.IsRunning() {
		return
	}
	desired := cfg.DesiredRates(exceeded)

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
	s.bw.mu.Unlock()

	if err := bandwidthShaper.Supported(); err != nil {
		s.bw.mu.Lock()
		if desired.None() {
			// Nothing to remove on a host that cannot add limits.
			s.bw.known, s.bw.applied, s.bw.lastErr = true, bandwidth.Rates{}, ""
		} else {
			s.bw.lastErr = err.Error()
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
	ctx, cancel := context.WithTimeout(s.Context(), 30*time.Second)
	defer cancel()
	path, err := ns.NetworkNamespacePath(ctx)
	if err == nil {
		err = bandwidthShaper.Apply(ctx, path, desired)
	}

	s.bw.mu.Lock()
	defer s.bw.mu.Unlock()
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
// when the quota action is to stop it.
func (s *Server) checkBandwidthBeforeStart() error {
	cfg, configured, usage, err := s.bandwidthUsage(time.Now())
	if err != nil || !configured || cfg.QuotaAction != bandwidth.ActionStop || !cfg.Exceeded(usage) {
		return nil
	}
	s.PublishConsoleOutputFromDaemon("Server has used its network transfer quota for this period and cannot be started until the next period begins.")
	return ErrBandwidthQuotaExceeded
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
