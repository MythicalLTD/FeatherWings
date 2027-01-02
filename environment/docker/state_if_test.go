package docker

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/remote"
)

func TestSetStateIf(t *testing.T) {
	e := newReattachEnvironment(t, &reattachDaemon{})
	var changes []string
	e.SetStateChangeHook(func(s string) { changes = append(changes, s) })

	e.SetState(environment.ProcessStoppingState)
	require.False(t, e.SetStateIf(environment.ProcessStartingState, environment.ProcessRunningState))
	require.Equal(t, environment.ProcessStoppingState, e.State())

	e.SetState(environment.ProcessStartingState)
	require.True(t, e.SetStateIf(environment.ProcessStartingState, environment.ProcessRunningState))
	require.Equal(t, []string{
		environment.ProcessStoppingState, environment.ProcessStartingState, environment.ProcessRunningState,
	}, changes)
}

// The process is killed when it has to be, also when the caller has given up.
func TestWaitForStopKillsAfterContextIsCanceled(t *testing.T) {
	d := &reattachDaemon{inspect: func(_ int, killed bool) (int, string) {
		if killed {
			return http.StatusOK, inspectStopped
		}
		return http.StatusOK, inspectRunning
	}}
	e := newReattachEnvironment(t, d)
	e.meta = &Metadata{Stop: remote.ProcessStopConfiguration{Type: remote.ProcessStopSignal, Value: "TERM"}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	require.NoError(t, e.WaitForStop(ctx, time.Second, true))
	d.mu.Lock()
	defer d.mu.Unlock()
	require.True(t, d.killed)
}
