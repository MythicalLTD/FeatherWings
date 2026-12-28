package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConsoleThrottleCountsLongLines(t *testing.T) {
	ct := newConsoleThrottle(10, time.Hour)
	require.True(t, ct.AllowBytes(0))
	require.True(t, ct.AllowBytes(1024))
	require.True(t, ct.AllowBytes(1025), "counts as two")
	require.True(t, ct.AllowBytes(6*1024))
	require.False(t, ct.AllowBytes(1))

	// A line that is larger than the whole limit is still shown.
	ct = newConsoleThrottle(10, time.Hour)
	require.True(t, ct.AllowBytes(64*1024))
	require.False(t, ct.AllowBytes(1))
}
