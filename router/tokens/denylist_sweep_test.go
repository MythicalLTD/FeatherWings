package tokens

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDenylistForgetsOldEntries(t *testing.T) {
	resetDenylistState(t, time.Now().Add(-time.Hour))
	now := time.Now()
	denylist.Store("old", now.Add(-denylistRetention-time.Minute))
	userDenylist.Store("server:old", now.Add(-denylistRetention-time.Minute))
	userDenylist.Store("server:recent", now.Add(-denylistRetention+time.Hour))

	denylistSweep.Lock()
	denylistSweep.last = time.Time{}
	denylistSweep.Unlock()
	DenyForServer("server", "new")

	_, ok := denylist.Load("old")
	require.False(t, ok)
	_, ok = userDenylist.Load("server:old")
	require.False(t, ok)
	for _, user := range []string{"recent", "new"} {
		_, ok = userDenylist.Load("server:" + user)
		require.True(t, ok, user)
	}
}
