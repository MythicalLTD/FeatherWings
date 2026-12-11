package docker

import (
	"errors"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
)

func TestCalculateDockerAbsoluteCpu(t *testing.T) {
	base := time.Date(2026, time.July, 13, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		stats    container.StatsResponse
		expected float64
	}{
		{
			name: "uses elapsed wall time",
			stats: func() container.StatsResponse {
				stats := cpuStatsResponse(base, 2*time.Second, 5_000_000_000, 6_000_000_000)
				stats.PreCPUStats.SystemUsage = 10_000_000_000
				stats.CPUStats.SystemUsage = 74_000_000_000
				stats.CPUStats.OnlineCPUs = 64
				return stats
			}(),
			expected: 50,
		},
		{
			name:     "multiple cores",
			stats:    cpuStatsResponse(base, time.Second, 5_000_000_000, 7_500_000_000),
			expected: 250,
		},
		{
			name:     "rounds to three decimal places",
			stats:    cpuStatsResponse(base, 3*time.Second, 5_000_000_000, 6_000_000_000),
			expected: 33.333,
		},
		{
			name:     "no CPU usage",
			stats:    cpuStatsResponse(base, time.Second, 5_000_000_000, 5_000_000_000),
			expected: 0,
		},
		{
			name:     "CPU counter reset",
			stats:    cpuStatsResponse(base, time.Second, 5_000_000_000, 1_000_000_000),
			expected: 0,
		},
		{
			name:     "missing previous timestamp",
			stats:    cpuStatsResponse(time.Time{}, time.Second, 5_000_000_000, 6_000_000_000),
			expected: 0,
		},
		{
			name:     "non-increasing timestamp",
			stats:    cpuStatsResponse(base, 0, 5_000_000_000, 6_000_000_000),
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := calculateDockerAbsoluteCpu(tt.stats); got != tt.expected {
				t.Fatalf("expected %v, got %v", tt.expected, got)
			}
		})
	}
}

func cpuStatsResponse(preRead time.Time, elapsed time.Duration, previous, current uint64) container.StatsResponse {
	return container.StatsResponse{
		Read:    preRead.Add(elapsed),
		PreRead: preRead,
		CPUStats: container.CPUStats{
			CPUUsage: container.CPUUsage{TotalUsage: current},
		},
		PreCPUStats: container.CPUStats{
			CPUUsage: container.CPUUsage{TotalUsage: previous},
		},
	}
}

// A failed inspect on a stats reconnect leaves the uptime unknown for the whole
// stream, instead of keeping the last stream's value or counting up from zero.
func TestUptimeStaysUnknownAfterFailedInspect(t *testing.T) {
	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// First stream: the inspect worked and readings move the uptime on.
	uptime := seedUptime(60_000, nil)
	uptime = advanceUptime(uptime, start, start.Add(time.Second))
	if uptime != 61_000 {
		t.Fatalf("known uptime = %d, want 61000", uptime)
	}

	// Reconnect: the inspect fails, so the old value is dropped.
	uptime = seedUptime(0, errors.New("inspect failed"))
	if uptime != 0 {
		t.Fatalf("uptime after a failed inspect = %d, want 0", uptime)
	}
	for i := 0; i < 5; i++ {
		pre := start.Add(time.Duration(i+2) * time.Second)
		uptime = advanceUptime(uptime, pre, pre.Add(time.Second))
		if uptime != 0 {
			t.Fatalf("reading %d moved an unknown uptime to %d", i, uptime)
		}
	}

	// The first reading of a stream has no PreRead and leaves the uptime as is.
	if got := advanceUptime(5_000, time.Time{}, start); got != 5_000 {
		t.Fatalf("uptime without PreRead = %d, want 5000", got)
	}
}
