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
	if c.ThrottleMbit < 0 {
		c.ThrottleMbit = 0
	}
	if c.QuotaBytes < 0 {
		c.QuotaBytes = 0
	}
	return c
}

// HasLimits reports whether the config asks for any speed limit or quota.
func (c Config) HasLimits() bool {
	return c.RateLimitMbit > 0 || c.QuotaBytes > 0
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

// DesiredRate returns the speed limit in Mbit/s that should be in place, 0 for none.
func (c Config) DesiredRate(exceeded bool) int {
	c = c.Normalized()
	rate := c.RateLimitMbit
	if exceeded && c.QuotaAction == ActionThrottle && c.ThrottleMbit > 0 {
		if rate == 0 || c.ThrottleMbit < rate {
			rate = c.ThrottleMbit
		}
	}
	return rate
}
