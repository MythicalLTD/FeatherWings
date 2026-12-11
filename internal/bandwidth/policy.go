package bandwidth

import (
	"strings"
	"time"
)

const (
	PeriodDay   = "day"
	PeriodMonth = "month"

	CountBoth = "both"
	CountIn   = "in"
	CountOut  = "out"

	ActionNotify   = "notify"
	ActionThrottle = "throttle"
	ActionStop     = "stop"
)

// Config is the bandwidth block the Panel sends with a server's configuration.
// Every field is optional; zero values mean no limit.
type Config struct {
	// RateLimitMbit caps the server's network speed in both directions, in Mbit/s.
	RateLimitMbit int `json:"rate_limit_mbit"`
	// RateLimitInMbit caps the traffic the server receives (its download), in
	// Mbit/s. When set it replaces RateLimitMbit for that direction.
	RateLimitInMbit int `json:"rate_limit_in_mbit"`
	// RateLimitOutMbit caps the traffic the server sends (its upload), in
	// Mbit/s. When set it replaces RateLimitMbit for that direction.
	RateLimitOutMbit int `json:"rate_limit_out_mbit"`
	// QuotaBytes is the traffic allowed per period. 0 means unlimited.
	QuotaBytes int64 `json:"quota_bytes"`
	// QuotaPeriod is "day" or "month" (calendar, UTC). Defaults to month.
	QuotaPeriod string `json:"quota_period"`
	// QuotaCount is the traffic that counts towards the quota: "both" (default),
	// "in" (received by the server) or "out" (sent by the server).
	QuotaCount string `json:"quota_count"`
	// QuotaAction runs when the quota is used up: "notify" (default, the Panel
	// tells the owner), "throttle" (ThrottleMbit until the period ends) or "stop"
	// (the server is stopped and cannot start until the period ends).
	QuotaAction string `json:"quota_action"`
	// ThrottleMbit is the speed applied by the throttle action.
	ThrottleMbit int `json:"throttle_mbit"`
	// BonusBytes is extra traffic an admin granted on top of QuotaBytes. It
	// only counts in the period named by BonusPeriod, so it ends by itself.
	BonusBytes int64 `json:"bonus_bytes"`
	// BonusPeriod is the PeriodKey of the period BonusBytes is for, such as
	// 2026-12 or 2026-12-10.
	BonusPeriod string `json:"bonus_period"`
}

// Normalized returns a copy with unknown or missing values replaced by defaults.
func (c Config) Normalized() Config {
	c.QuotaPeriod = strings.ToLower(strings.TrimSpace(c.QuotaPeriod))
	if c.QuotaPeriod != PeriodDay {
		c.QuotaPeriod = PeriodMonth
	}
	c.QuotaCount = strings.ToLower(strings.TrimSpace(c.QuotaCount))
	if c.QuotaCount != CountIn && c.QuotaCount != CountOut {
		c.QuotaCount = CountBoth
	}
	c.QuotaAction = strings.ToLower(strings.TrimSpace(c.QuotaAction))
	if c.QuotaAction != ActionThrottle && c.QuotaAction != ActionStop {
		c.QuotaAction = ActionNotify
	}
	if c.RateLimitMbit < 0 {
		c.RateLimitMbit = 0
	}
	if c.RateLimitInMbit < 0 {
		c.RateLimitInMbit = 0
	}
	if c.RateLimitOutMbit < 0 {
		c.RateLimitOutMbit = 0
	}
	if c.ThrottleMbit < 0 {
		c.ThrottleMbit = 0
	}
	if c.QuotaBytes < 0 {
		c.QuotaBytes = 0
	}
	if c.BonusBytes < 0 {
		c.BonusBytes = 0
	}
	c.BonusPeriod = strings.TrimSpace(c.BonusPeriod)
	return c
}

// ForPeriod returns the config with the bonus traffic added to the quota when
// the bonus is for the period that t falls in. A server without a quota has
// nothing to add the bonus to and stays unlimited.
func (c Config) ForPeriod(t time.Time) Config {
	c = c.Normalized()
	if c.QuotaBytes > 0 && c.BonusBytes > 0 && c.BonusPeriod == c.PeriodKey(t) {
		c.QuotaBytes += c.BonusBytes
	}
	c.BonusBytes, c.BonusPeriod = 0, ""
	return c
}

// HasLimits reports whether the config asks for any speed limit or quota.
func (c Config) HasLimits() bool {
	return c.RateLimitMbit > 0 || c.RateLimitInMbit > 0 || c.RateLimitOutMbit > 0 || c.QuotaBytes > 0
}

// Rates is a speed limit per direction in Mbit/s; 0 means no limit.
type Rates struct {
	// In is the traffic the server receives.
	In int `json:"in_mbit"`
	// Out is the traffic the server sends.
	Out int `json:"out_mbit"`
}

// None reports whether neither direction is limited.
func (r Rates) None() bool {
	return r.In == 0 && r.Out == 0
}

// ConfiguredRates returns the speed limit per direction without the throttle.
func (c Config) ConfiguredRates() Rates {
	c = c.Normalized()
	r := Rates{In: c.RateLimitMbit, Out: c.RateLimitMbit}
	if c.RateLimitInMbit > 0 {
		r.In = c.RateLimitInMbit
	}
	if c.RateLimitOutMbit > 0 {
		r.Out = c.RateLimitOutMbit
	}
	return r
}

// PeriodStart returns the first day of the quota period that t falls in.
func (c Config) PeriodStart(t time.Time) time.Time {
	t = t.UTC()
	if c.Normalized().QuotaPeriod == PeriodDay {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// PeriodKey identifies the quota period that t falls in, such as 2026-12 or 2026-12-10.
func (c Config) PeriodKey(t time.Time) string {
	if c.Normalized().QuotaPeriod == PeriodDay {
		return c.PeriodStart(t).Format(DayFormat)
	}
	return c.PeriodStart(t).Format("2006-01")
}

// Counted returns the bytes that count towards the quota.
func (c Config) Counted(u Counters) uint64 {
	switch c.Normalized().QuotaCount {
	case CountIn:
		return u.Rx
	case CountOut:
		return u.Tx
	default:
		return u.Rx + u.Tx
	}
}

// Exceeded reports whether the usage has reached the quota.
func (c Config) Exceeded(u Counters) bool {
	return c.QuotaBytes > 0 && c.Counted(u) >= uint64(c.QuotaBytes)
}

// DesiredRates returns the speed limit per direction that should be in place.
// The throttle applies to both directions and only ever lowers a limit.
func (c Config) DesiredRates(exceeded bool) Rates {
	c = c.Normalized()
	r := c.ConfiguredRates()
	if exceeded && c.QuotaAction == ActionThrottle && c.ThrottleMbit > 0 {
		r.In = lowerRate(r.In, c.ThrottleMbit)
		r.Out = lowerRate(r.Out, c.ThrottleMbit)
	}
	return r
}

// lowerRate returns the lower of two limits, where 0 means no limit.
func lowerRate(rate, limit int) int {
	if rate == 0 || limit < rate {
		return limit
	}
	return rate
}
