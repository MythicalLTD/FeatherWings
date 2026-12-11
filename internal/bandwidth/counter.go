// Package bandwidth keeps daily network traffic totals for every server and
// applies the transfer quotas and speed limits that the Panel configures.
package bandwidth

import "time"

// DayFormat is the layout of a day key. Days are always UTC so that every node
// and the Panel agree on where a day starts.
const DayFormat = "2006-01-02"

// freshStartWindow is how long after a container start its counters are still
// counted in full when Wings has no earlier reading for it.
const freshStartWindow = 2 * time.Minute

// startTolerance is how far two start time estimates of the same container may
// differ. The estimate is derived from the uptime, which drifts a little.
const startTolerance = 30 * time.Second

// Counters is an amount of received (rx) and transmitted (tx) bytes, as seen from
// inside the server's container.
type Counters struct {
	Rx uint64 `json:"rx_bytes"`
	Tx uint64 `json:"tx_bytes"`
}

// Add returns the sum of two counters.
func (c Counters) Add(o Counters) Counters {
	return Counters{Rx: c.Rx + o.Rx, Tx: c.Tx + o.Tx}
}

// Sample is one reading of a container's cumulative network counters.
type Sample struct {
	Rx     uint64
	Tx     uint64
	Uptime time.Duration
	At     time.Time
}

// baseline is the previous reading the next delta is measured from.
type baseline struct {
	rx    uint64
	tx    uint64
	start time.Time
	ok    bool
}

// containerStart estimates when the container started, or the zero time if the
// uptime is unknown.
func (s Sample) containerStart() time.Time {
	if s.Uptime <= 0 {
		return time.Time{}
	}
	return s.At.Add(-s.Uptime)
}

// delta returns the traffic between the previous baseline and this sample, and
// the baseline for the next sample.
//
// Docker counters are cumulative since the container started. A new container
// (restart, reinstall, crash) starts again at zero: that is noticed when a counter
// goes down or when the estimated start time moves, and then the whole new value
// is traffic. Without any earlier reading only a container that has just started
// is counted in full, so that upgrading Wings does not book weeks of traffic on
// one day.
//
// newContainer is set for the first reading after Wings started a container.
// That reading is a new container even if its counters and start time look like
// the old one's, which happens when a container is replaced within seconds. Only
// an uptime that shows a container running for longer rules that out; an unknown
// uptime does not.
func delta(prev baseline, s Sample, newContainer bool) (Counters, baseline) {
	start := s.containerStart()
	next := baseline{rx: s.Rx, tx: s.Tx, start: start, ok: true}

	if newContainer && s.Uptime <= freshStartWindow {
		return Counters{Rx: s.Rx, Tx: s.Tx}, next
	}
	if !prev.ok {
		if s.Uptime > 0 && s.Uptime <= freshStartWindow {
			return Counters{Rx: s.Rx, Tx: s.Tx}, next
		}
		return Counters{}, next
	}

	restarted := s.Rx < prev.rx || s.Tx < prev.tx
	if !restarted && !start.IsZero() && !prev.start.IsZero() {
		diff := start.Sub(prev.start)
		if diff < 0 {
			diff = -diff
		}
		restarted = diff > startTolerance
	}
	if restarted {
		return Counters{Rx: s.Rx, Tx: s.Tx}, next
	}

	// Keep the first start estimate of a container so that drift does not add up.
	if !prev.start.IsZero() {
		next.start = prev.start
	}
	return Counters{Rx: s.Rx - prev.rx, Tx: s.Tx - prev.tx}, next
}
