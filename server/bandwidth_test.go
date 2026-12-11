package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/internal/bandwidth"
	"github.com/mythicalltd/featherwings/remote"
)

func bandwidthConfiguration(t *testing.T, bw map[string]any) remote.ServerConfigurationResponse {
	t.Helper()
	settings, err := json.Marshal(map[string]any{
		"uuid":      "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"build":     map[string]any{"disk_space": 1},
		"bandwidth": bw,
	})
	if err != nil {
		t.Fatal(err)
	}
	return remote.ServerConfigurationResponse{
		Settings:             settings,
		ProcessConfiguration: &remote.ProcessConfiguration{},
	}
}

// A quota stop ran in this period, then the quota was raised and the server
// started again before any quota check saw it under the new quota. Using up the
// new quota must stop it again, so the allowed start rearms the stop.
func TestStartUnderRaisedQuotaRearmsTheStop(t *testing.T) {
	s := newConfiguredServer(t)
	if err := s.SyncWithConfiguration(bandwidthConfiguration(t, map[string]any{
		"quota_bytes":  int64(1) << 40,
		"quota_period": "month",
		"quota_action": "stop",
	})); err != nil {
		t.Fatal(err)
	}

	s.bw.mu.Lock()
	s.bw.stopPeriod = "2026-12"
	s.bw.mu.Unlock()

	if err := s.checkBandwidthBeforeStart(); err != nil {
		t.Fatalf("start refused under the quota: %v", err)
	}
	s.bw.mu.Lock()
	defer s.bw.mu.Unlock()
	if s.bw.stopPeriod != "" {
		t.Fatalf("stop guard still set after an allowed start: %q", s.bw.stopPeriod)
	}
}

// Without a stop quota an allowed start clears the guard as well.
func TestStartWithoutStopQuotaClearsTheGuard(t *testing.T) {
	s := newConfiguredServer(t)
	s.bw.mu.Lock()
	s.bw.stopPeriod = "2026-12"
	s.bw.mu.Unlock()

	if err := s.checkBandwidthBeforeStart(); err != nil {
		t.Fatal(err)
	}
	s.bw.mu.Lock()
	defer s.bw.mu.Unlock()
	if s.bw.stopPeriod != "" {
		t.Fatalf("stop guard still set: %q", s.bw.stopPeriod)
	}
}

// limiterEnvironment is a running container with its own network namespace.
type limiterEnvironment struct {
	environment.ProcessEnvironment
}

func (limiterEnvironment) State() string { return environment.ProcessRunningState }

func (limiterEnvironment) NetworkNamespacePath(context.Context) (string, error) {
	return "/var/run/docker/netns/test", nil
}

// fakeLimiter stands in for tc: limited says whether the container carries a
// limit, and every Apply is recorded.
type fakeLimiter struct {
	limited bool
	probes  int
	applied []bandwidth.Rates
}

func (f *fakeLimiter) Supported() error { return nil }

func (f *fakeLimiter) Apply(_ context.Context, _ string, r bandwidth.Rates) error {
	f.applied = append(f.applied, r)
	f.limited = !r.None()
	return nil
}

func (f *fakeLimiter) Limited(context.Context, string) (bool, error) {
	f.probes++
	return f.limited, nil
}

func useFakeLimiter(t *testing.T, f *fakeLimiter) {
	t.Helper()
	prev := bandwidthShaper
	bandwidthShaper = f
	t.Cleanup(func() { bandwidthShaper = prev })
}

// Wings restarted while a limited container kept running, and the panel dropped
// the bandwidth block meanwhile. The new Wings process never ran tc on that
// container, yet it must still remove the limit that an earlier Wings left.
func TestLimitLeftBeforeWingsRestartIsRemoved(t *testing.T) {
	f := &fakeLimiter{limited: true}
	useFakeLimiter(t, f)
	s := newConfiguredServer(t)
	s.Environment = limiterEnvironment{}

	s.enforceBandwidth(false)

	if len(f.applied) != 1 || !f.applied[0].None() {
		t.Fatalf("leftover limit not removed, applied: %v", f.applied)
	}
	s.enforceBandwidth(false)
	if len(f.applied) != 1 || f.probes != 1 {
		t.Fatalf("container reconciled again: applied %v, probes %d", f.applied, f.probes)
	}
}

// A container that never had a limit is checked once and never changed.
func TestNeverLimitedContainerIsLeftAlone(t *testing.T) {
	f := &fakeLimiter{}
	useFakeLimiter(t, f)
	s := newConfiguredServer(t)
	s.Environment = limiterEnvironment{}

	s.enforceBandwidth(false)
	s.enforceBandwidth(false)

	if len(f.applied) != 0 {
		t.Fatalf("tc ran on a never-limited container: %v", f.applied)
	}
	if f.probes != 1 {
		t.Fatalf("container checked %d times, want once", f.probes)
	}
}
