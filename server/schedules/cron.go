package schedules

import (
	"strconv"
	"strings"
	"time"

	"emperror.dev/errors"
)

// Cron is a parsed five field cron expression: minute, hour, day of month,
// month and day of week. Names (jan-dec, sun-sat) are accepted, as are ranges,
// lists and steps. Both 0 and 7 mean Sunday.
type Cron struct {
	minute, hour, dom, month, dow uint64
	// domAny and dowAny record whether the field was a wildcard. When both day
	// fields are restricted a time matches when either of them matches.
	domAny, dowAny bool
	expr           string
}

var monthNames = map[string]int{"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}
var dayNames = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

var cronMacros = map[string]string{
	"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *",
	"@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *",
}

// ParseCron parses a five field cron expression.
func ParseCron(expr string) (*Cron, error) {
	expr = strings.TrimSpace(expr)
	if m, ok := cronMacros[strings.ToLower(expr)]; ok {
		expr = m
	}
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return nil, errors.Errorf("schedules: cron expression must have 5 fields, got %d", len(fields))
	}
	c := &Cron{expr: strings.Join(fields, " ")}
	var err error
	if c.minute, _, err = parseCronField(fields[0], 0, 59, nil); err != nil {
		return nil, errors.WrapIf(err, "minute")
	}
	if c.hour, _, err = parseCronField(fields[1], 0, 23, nil); err != nil {
		return nil, errors.WrapIf(err, "hour")
	}
	if c.dom, c.domAny, err = parseCronField(fields[2], 1, 31, nil); err != nil {
		return nil, errors.WrapIf(err, "day of month")
	}
	if c.month, _, err = parseCronField(fields[3], 1, 12, monthNames); err != nil {
		return nil, errors.WrapIf(err, "month")
	}
	if c.dow, c.dowAny, err = parseCronField(fields[4], 0, 7, dayNames); err != nil {
		return nil, errors.WrapIf(err, "day of week")
	}
	if c.dow&(1<<7) != 0 {
		c.dow = (c.dow | 1) &^ (1 << 7)
	}
	return c, nil
}

func (c *Cron) String() string { return c.expr }

func parseCronValue(s string, names map[string]int) (int, error) {
	if names != nil {
		if v, ok := names[strings.ToLower(s)]; ok {
			return v, nil
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, errors.Errorf("invalid value %q", s)
	}
	return v, nil
}

func parseCronField(field string, min, max int, names map[string]int) (uint64, bool, error) {
	var bits uint64
	wildcard := false
	for _, part := range strings.Split(field, ",") {
		if part == "" {
			return 0, false, errors.New("empty list entry")
		}
		rng, step := part, 1
		if i := strings.IndexByte(part, '/'); i >= 0 {
			rng = part[:i]
			s, err := strconv.Atoi(part[i+1:])
			if err != nil || s <= 0 || s > max {
				return 0, false, errors.Errorf("invalid step in %q", part)
			}
			step = s
		}
		lo, hi := min, max
		switch {
		case rng == "*" || rng == "?":
			if step == 1 {
				wildcard = true
			}
		case strings.Contains(rng, "-"):
			a, b, _ := strings.Cut(rng, "-")
			var err error
			if lo, err = parseCronValue(a, names); err != nil {
				return 0, false, err
			}
			if hi, err = parseCronValue(b, names); err != nil {
				return 0, false, err
			}
		default:
			v, err := parseCronValue(rng, names)
			if err != nil {
				return 0, false, err
			}
			lo = v
			hi = v
			if strings.Contains(part, "/") {
				hi = max
			}
		}
		if lo < min || hi > max || lo > hi {
			return 0, false, errors.Errorf("value out of range in %q (allowed %d-%d)", part, min, max)
		}
		for v := lo; v <= hi; v += step {
			bits |= 1 << uint(v)
		}
	}
	return bits, wildcard, nil
}

func (c *Cron) dayMatches(t time.Time) bool {
	dom := c.dom&(1<<uint(t.Day())) != 0
	dow := c.dow&(1<<uint(t.Weekday())) != 0
	if c.domAny || c.dowAny {
		return dom && dow
	}
	return dom || dow
}

// Matches reports whether t, truncated to the minute, is a time the
// expression fires at.
func (c *Cron) Matches(t time.Time) bool {
	return c.month&(1<<uint(t.Month())) != 0 && c.dayMatches(t) &&
		c.hour&(1<<uint(t.Hour())) != 0 && c.minute&(1<<uint(t.Minute())) != 0
}

// Next returns the first time strictly after t that the expression fires at,
// in the location of t. The zero time is returned when there is none within
// five years (for example "0 0 30 2 *").
func (c *Cron) Next(t time.Time) time.Time {
	loc := t.Location()
	t = t.Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(5, 0, 0)
	for t.Before(limit) {
		if c.month&(1<<uint(t.Month())) == 0 {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, loc)
			continue
		}
		if !c.dayMatches(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, loc)
			continue
		}
		if c.hour&(1<<uint(t.Hour())) == 0 {
			t = t.Truncate(time.Hour).Add(time.Hour)
			continue
		}
		if c.minute&(1<<uint(t.Minute())) == 0 {
			t = t.Add(time.Minute)
			continue
		}
		return t
	}
	return time.Time{}
}
