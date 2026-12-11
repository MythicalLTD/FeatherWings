package server

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/remote"
)

func configurationWith(t *testing.T, extra map[string]any) remote.ServerConfigurationResponse {
	t.Helper()
	settings := map[string]any{
		"uuid":  "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		"build": map[string]any{"disk_space": 1},
	}
	for k, v := range extra {
		settings[k] = v
	}
	b, err := json.Marshal(settings)
	require.NoError(t, err)
	return remote.ServerConfigurationResponse{Settings: b, ProcessConfiguration: &remote.ProcessConfiguration{}}
}

func newPolicyServer(t *testing.T, extra map[string]any) *Server {
	t.Helper()
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	require.NoError(t, err)
	cfg.AuthenticationToken = "test-token"
	cfg.System.CrashDetection.Timeout = 60
	cfg.System.CrashDetection.MaxRestarts = 3
	config.Set(cfg)
	s, err := New(nil)
	require.NoError(t, err)
	require.NoError(t, s.SyncWithConfiguration(configurationWith(t, extra)))
	return s
}

func TestCrashLimitsUseNodeDefaultsWithoutPolicy(t *testing.T) {
	s := newPolicyServer(t, nil)
	require.Nil(t, s.Config().CrashPolicy)
	require.Equal(t, crashLimits{cooldown: 60, maxRestarts: 3}, s.Config().crashLimits())
}

func TestCrashLimitsUsePanelPolicy(t *testing.T) {
	s := newPolicyServer(t, map[string]any{
		"crash_policy": map[string]any{"max_restarts": 5, "window_seconds": 600, "cooldown_seconds": 10},
	})
	require.Equal(t, crashLimits{cooldown: 10, maxRestarts: 5, window: 600}, s.Config().crashLimits())

	// Unset fields keep the node values, and out of range values are clamped.
	s = newPolicyServer(t, map[string]any{
		"crash_policy": map[string]any{"max_restarts": 999999, "cooldown_seconds": -4},
	})
	require.Equal(t, crashLimits{cooldown: 60, maxRestarts: maxCrashPolicyRestarts}, s.Config().crashLimits())
}

func TestDevicesFromPanelConfiguration(t *testing.T) {
	s := newPolicyServer(t, map[string]any{
		"devices": []map[string]any{
			{"host_path": "/dev/net/tun", "container_path": "/dev/net/tun", "permissions": "rwm"},
			{"host_path": "/dev/fuse", "cgroup_permissions": "mr"},
			{"host_path": "/etc/shadow", "container_path": "/dev/x"},
			{"host_path": "/dev/../etc/passwd"},
			{"host_path": "/dev/dri", "permissions": "rwx"},
		},
	})
	require.Len(t, s.Config().Devices, 5, "the raw configuration keeps what the panel sent")
	require.Equal(t, []environment.Device{
		{HostPath: "/dev/net/tun", ContainerPath: "/dev/net/tun", Permissions: "rwm"},
		{HostPath: "/dev/fuse", ContainerPath: "/dev/fuse", Permissions: "rm"},
	}, s.sanitizedDevices())

	// A panel that sends no devices leaves the container without any.
	s = newPolicyServer(t, nil)
	require.Nil(t, s.sanitizedDevices())
}

func TestCrashStateChangeCarriesExitState(t *testing.T) {
	client := &stateReportClient{}
	s, env := newStateReportServer(t, client, environment.ProcessRunningState)
	env.exit = &testExitState{code: 137, oom: true}
	env.SetState(environment.ProcessOfflineState)
	s.OnStateChange()
	changes := client.waitFor(t, 1)
	last := changes[len(changes)-1]
	require.Equal(t, environment.ProcessRunningState, last.PrevState)
	require.Equal(t, environment.ProcessOfflineState, last.NewState)
	require.NotNil(t, last.ExitCode)
	require.Equal(t, 137, *last.ExitCode)
	require.NotNil(t, last.OomKilled)
	require.True(t, *last.OomKilled)

	// A normal stop does not carry an exit state.
	client2 := &stateReportClient{}
	s2, env2 := newStateReportServer(t, client2, environment.ProcessStoppingState)
	env2.exit = &testExitState{code: 0}
	env2.SetState(environment.ProcessOfflineState)
	s2.OnStateChange()
	c2 := client2.waitFor(t, 1)
	require.Nil(t, c2[len(c2)-1].ExitCode)
	require.Nil(t, c2[len(c2)-1].OomKilled)
}

func TestCrashWindowResetsRestartCounter(t *testing.T) {
	var h CrashHandler
	h.IncrementConsecutiveRestarts()
	h.IncrementConsecutiveRestarts()
	h.SetLastCrash(time.Now().Add(-time.Hour))
	h.resetOutsideWindow(0, time.Now())
	require.Equal(t, 2, h.ConsecutiveRestarts(), "no window keeps counting")
	h.resetOutsideWindow(7200, time.Now())
	require.Equal(t, 2, h.ConsecutiveRestarts(), "a crash within the window keeps counting")
	h.resetOutsideWindow(60, time.Now())
	require.Equal(t, 0, h.ConsecutiveRestarts(), "a crash outside the window starts again")
}
