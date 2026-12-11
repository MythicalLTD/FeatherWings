package bandwidth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestDeltaWithoutBaseline(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// A container that just started is counted in full.
	d, next := delta(baseline{}, Sample{Rx: 100, Tx: 50, Uptime: 30 * time.Second, At: now}, false)
	assert.Equal(t, Counters{Rx: 100, Tx: 50}, d)
	assert.True(t, next.ok)

	// One that has run for a long time is not, so that old traffic is not booked today.
	d, next = delta(baseline{}, Sample{Rx: 1 << 40, Tx: 1 << 30, Uptime: 72 * time.Hour, At: now}, false)
	assert.Equal(t, Counters{}, d)
	assert.Equal(t, uint64(1<<40), next.rx)

	// Unknown uptime is treated the same.
	d, _ = delta(baseline{}, Sample{Rx: 10, Tx: 10, At: now}, false)
	assert.Equal(t, Counters{}, d)
}

func TestDeltaNormalAndRestart(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	_, b := delta(baseline{}, Sample{Rx: 1000, Tx: 500, Uptime: time.Hour, At: now}, false)

	// Same container, a little uptime drift: only the difference counts.
	now = now.Add(time.Minute)
	d, b := delta(b, Sample{Rx: 1600, Tx: 700, Uptime: time.Hour + time.Minute + 3*time.Second, At: now}, false)
	assert.Equal(t, Counters{Rx: 600, Tx: 200}, d)

	// Counter went down: the container was replaced, so the new value is all new traffic.
	now = now.Add(time.Minute)
	d, b = delta(b, Sample{Rx: 40, Tx: 20, Uptime: 20 * time.Second, At: now}, false)
	assert.Equal(t, Counters{Rx: 40, Tx: 20}, d)

	// Restarted again between two readings and already past the old values.
	now = now.Add(10 * time.Minute)
	d, _ = delta(b, Sample{Rx: 5000, Tx: 3000, Uptime: time.Minute, At: now}, false)
	assert.Equal(t, Counters{Rx: 5000, Tx: 3000}, d)
}

func TestPolicy(t *testing.T) {
	c := Config{QuotaBytes: 1000, QuotaPeriod: "DAY", QuotaCount: "out", QuotaAction: "throttle", ThrottleMbit: 5, RateLimitMbit: 100}.Normalized()
	assert.Equal(t, PeriodDay, c.QuotaPeriod)
	assert.Equal(t, CountOut, c.QuotaCount)
	assert.Equal(t, ActionThrottle, c.QuotaAction)

	at := time.Date(2026, 12, 10, 23, 30, 0, 0, time.FixedZone("x", -3*3600))
	assert.Equal(t, "2026-12-11", c.PeriodKey(at), "periods follow UTC")

	assert.Equal(t, uint64(700), c.Counted(Counters{Rx: 300, Tx: 700}))
	assert.False(t, c.Exceeded(Counters{Rx: 5000, Tx: 999}))
	assert.True(t, c.Exceeded(Counters{Tx: 1000}))
	assert.Equal(t, Rates{In: 100, Out: 100}, c.DesiredRates(false))
	assert.Equal(t, Rates{In: 5, Out: 5}, c.DesiredRates(true))

	m := Config{QuotaPeriod: "weird", QuotaCount: "", QuotaAction: "explode"}.Normalized()
	assert.Equal(t, PeriodMonth, m.QuotaPeriod)
	assert.Equal(t, CountBoth, m.QuotaCount)
	assert.Equal(t, ActionNotify, m.QuotaAction)
	assert.Equal(t, "2026-12", m.PeriodKey(at.UTC()))
	assert.False(t, m.HasLimits())
	assert.False(t, m.Exceeded(Counters{Rx: 1 << 50}), "no quota is never exceeded")

	n := Config{QuotaBytes: 10, QuotaAction: ActionNotify, ThrottleMbit: 1}
	assert.True(t, n.DesiredRates(true).None(), "notify never slows the server")
}

func TestPolicySeparateDirections(t *testing.T) {
	c := Config{RateLimitMbit: 100, RateLimitInMbit: 200, RateLimitOutMbit: -4}.Normalized()
	assert.Equal(t, 0, c.RateLimitOutMbit)
	assert.Equal(t, Rates{In: 200, Out: 100}, c.ConfiguredRates(), "a direction without its own limit uses the shared one")

	only := Config{RateLimitOutMbit: 30}
	assert.True(t, only.HasLimits())
	assert.Equal(t, Rates{In: 0, Out: 30}, only.DesiredRates(false))

	th := Config{RateLimitInMbit: 3, RateLimitOutMbit: 50, QuotaBytes: 1, QuotaAction: ActionThrottle, ThrottleMbit: 10}
	assert.Equal(t, Rates{In: 3, Out: 10}, th.DesiredRates(true), "the throttle never raises a lower limit")
	assert.Equal(t, Rates{In: 3, Out: 50}, th.DesiredRates(false))
}

func TestPolicyBonus(t *testing.T) {
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	c := Config{QuotaBytes: 100, BonusBytes: 50, BonusPeriod: "2026-12"}
	assert.Equal(t, int64(150), c.ForPeriod(at).QuotaBytes)
	assert.Equal(t, int64(100), c.ForPeriod(at.AddDate(0, 1, 0)).QuotaBytes, "the bonus ends with its period")
	assert.True(t, c.ForPeriod(at).Exceeded(Counters{Rx: 150}))
	assert.False(t, c.ForPeriod(at).Exceeded(Counters{Rx: 149}))

	d := Config{QuotaBytes: 100, QuotaPeriod: PeriodDay, BonusBytes: 5, BonusPeriod: "2026-12-11"}
	assert.Equal(t, int64(105), d.ForPeriod(at).QuotaBytes)
	assert.Equal(t, int64(100), d.ForPeriod(at.Add(24*time.Hour)).QuotaBytes)

	u := Config{BonusBytes: 50, BonusPeriod: "2026-12"}
	assert.Equal(t, int64(0), u.ForPeriod(at).QuotaBytes, "no quota stays unlimited")
}

func TestDeltaNewContainer(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	_, b := delta(baseline{}, Sample{Rx: 100, Tx: 50, Uptime: 10 * time.Second, At: now}, false)

	// Replaced within seconds: higher counters and a close start time look like
	// the old container, but Wings started a new one, so all of it is new.
	now = now.Add(15 * time.Second)
	d, b := delta(b, Sample{Rx: 200, Tx: 80, Uptime: 5 * time.Second, At: now}, true)
	assert.Equal(t, Counters{Rx: 200, Tx: 80}, d)

	// The next reading of that container counts only the difference again.
	now = now.Add(10 * time.Second)
	d, b = delta(b, Sample{Rx: 260, Tx: 90, Uptime: 15 * time.Second, At: now}, false)
	assert.Equal(t, Counters{Rx: 60, Tx: 10}, d)

	// A start that attached to a container running for minutes is not counted again.
	now = now.Add(5 * time.Minute)
	d, _ = delta(b, Sample{Rx: 300, Tx: 100, Uptime: 5*time.Minute + 15*time.Second, At: now}, true)
	assert.Equal(t, Counters{Rx: 40, Tx: 10}, d)

	// The first reading of a new container with an unknown uptime is new too,
	// even with counters above the old container's in both directions.
	now = now.Add(time.Minute)
	d, _ = delta(b, Sample{Rx: 400, Tx: 150, At: now}, true)
	assert.Equal(t, Counters{Rx: 400, Tx: 150}, d)
}

func TestDeltaUnknownUptimeIsNotARestart(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	_, b := delta(baseline{}, Sample{Rx: 1000, Tx: 500, Uptime: time.Hour, At: now}, false)

	// After a stats reconnect whose uptime could not be read, the reading has no
	// uptime: only the difference counts, not the container's whole traffic.
	now = now.Add(5 * time.Minute)
	d, _ := delta(b, Sample{Rx: 1300, Tx: 600, At: now}, false)
	assert.Equal(t, Counters{Rx: 300, Tx: 100}, d)
}
