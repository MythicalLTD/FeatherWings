package schedules

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func at(s string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04", s, time.UTC)
	if err != nil {
		panic(err)
	}
	return t
}

func TestParseCronErrors(t *testing.T) {
	for _, expr := range []string{"", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "5-1 * * * *", "a * * * *", "1,,2 * * * *"} {
		_, err := ParseCron(expr)
		require.Error(t, err, expr)
	}
}

func TestCronMatches(t *testing.T) {
	cases := []struct {
		expr  string
		time  string
		match bool
	}{
		{"* * * * *", "2026-12-11 13:37", true},
		{"*/15 * * * *", "2026-12-11 13:45", true},
		{"*/15 * * * *", "2026-12-11 13:46", false},
		{"5/20 * * * *", "2026-12-11 13:45", true},
		{"0 9 * * mon-fri", "2026-12-11 09:00", true},  // Friday
		{"0 9 * * mon-fri", "2026-12-12 09:00", false}, // Saturday
		{"0 0 * * 7", "2026-12-13 00:00", true},        // Sunday as 7
		{"0 0 * * 0", "2026-12-13 00:00", true},
		{"0 0 * * SUN", "2026-12-13 00:00", true},
		{"0 0 * * 5-7", "2026-12-13 00:00", true},
		{"30 4 1,15 * *", "2026-12-15 04:30", true},
		{"0 0 * dec *", "2026-12-01 00:00", true},
		{"0 0 * jan-mar *", "2026-12-01 00:00", false},
		// Both day fields restricted: either may match.
		{"0 0 13 * fri", "2026-12-11 00:00", true},
		{"0 0 13 * fri", "2026-12-13 00:00", true},
		{"0 0 13 * fri", "2026-12-12 00:00", false},
		// A restricted day of month with a wildcard weekday must match itself.
		{"0 0 13 * *", "2026-12-11 00:00", false},
		{"@hourly", "2026-12-11 05:00", true},
	}
	for _, c := range cases {
		cr, err := ParseCron(c.expr)
		require.NoError(t, err, c.expr)
		require.Equal(t, c.match, cr.Matches(at(c.time)), "%s at %s", c.expr, c.time)
	}
}

func TestCronNext(t *testing.T) {
	cr, err := ParseCron("0 9 * * mon-fri")
	require.NoError(t, err)
	require.Equal(t, at("2026-12-14 09:00"), cr.Next(at("2026-12-11 09:00")))
	require.Equal(t, at("2026-12-11 09:00"), cr.Next(at("2026-12-11 08:59")))

	cr, _ = ParseCron("0 0 29 2 *")
	require.Equal(t, at("2028-02-29 00:00"), cr.Next(at("2026-12-11 00:00")))

	cr, _ = ParseCron("0 0 30 2 *")
	require.True(t, cr.Next(at("2026-12-11 00:00")).IsZero())
}

func TestInterpolate(t *testing.T) {
	vars := map[string]string{"server_uuid": "abc", "match": "Steve", "count": "3"}
	require.Equal(t, "say hi Steve (abc) 3", Interpolate("say hi {{match}} ({{ server_uuid }}) {{count}}", vars))
	require.Equal(t, "keep {{unknown}} and {{ bad-name }}", Interpolate("keep {{unknown}} and {{ bad-name }}", vars))
	require.Equal(t, "", Interpolate("", vars))
}
