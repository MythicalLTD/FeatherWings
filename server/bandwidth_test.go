package server

import (
	"encoding/json"
	"testing"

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
