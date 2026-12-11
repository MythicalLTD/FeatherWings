package router

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server"
	"github.com/mythicalltd/featherwings/server/schedules"
)

const (
	scheduleRouterServer = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	scheduleWrite        = "11111111-aaaa-4aaa-8aaa-000000000001"
	scheduleSleep        = "11111111-aaaa-4aaa-8aaa-000000000002"
	scheduleDenied       = "11111111-aaaa-4aaa-8aaa-000000000003"
	scheduleOnline       = "11111111-aaaa-4aaa-8aaa-000000000004"
	scheduleSynced       = "11111111-aaaa-4aaa-8aaa-000000000005"
)

type scheduleRouterTest struct {
	*denylistRouterTest
	server   *server.Server
	settings json.RawMessage
}

func newScheduleRouterTest(t *testing.T) *scheduleRouterTest {
	t.Helper()
	previous := config.Get()
	t.Cleanup(func() { config.Set(previous) })
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	require.NoError(t, err)
	cfg.AuthenticationToken = "test-token"
	cfg.PanelLocation = "http://panel.test"
	cfg.System.Data = t.TempDir()
	cfg.System.RootDirectory = t.TempDir()
	cfg.System.TmpDirectory = t.TempDir()
	cfg.System.User.Uid = os.Getuid()
	cfg.System.User.Gid = os.Getgid()
	config.Set(cfg)
	initTestDatabase(t)

	settings, err := json.Marshal(map[string]any{
		"uuid":  scheduleRouterServer,
		"meta":  map[string]any{"name": "Lobby"},
		"build": map[string]any{"disk_space": 0},
		"egg":   map[string]any{"file_denylist": []string{"/plugins/secret.yml"}},
	})
	require.NoError(t, err)
	client := backupTestRemoteClient{}
	manager := server.NewEmptyManager(client)
	s, err := manager.InitServer(scheduleRouterServer, remote.ServerConfigurationResponse{Settings: settings, ProcessConfiguration: &remote.ProcessConfiguration{}})
	require.NoError(t, err)
	s.Environment = backupTestEnvironment{}
	t.Cleanup(s.CleanupForDestroy)
	manager.Add(s)
	srv := httptest.NewServer(Configure(manager, client))
	t.Cleanup(srv.Close)
	root := s.Filesystem().Path()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "plugins"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "plugins/secret.yml"), []byte("token: abc"), 0o644))
	return &scheduleRouterTest{denylistRouterTest: &denylistRouterTest{url: srv.URL, root: root}, server: s, settings: settings}
}

func (d *scheduleRouterTest) list(t *testing.T) map[string]schedules.Status {
	t.Helper()
	status, body := d.do(t, http.MethodGet, "/api/servers/"+scheduleRouterServer+"/schedules", nil)
	require.Equal(t, http.StatusOK, status, string(body))
	var out struct {
		Schedules []schedules.Status `json:"schedules"`
	}
	require.NoError(t, json.Unmarshal(body, &out))
	m := map[string]schedules.Status{}
	for _, s := range out.Schedules {
		m[s.UUID] = s
	}
	return m
}

func (d *scheduleRouterTest) waitStatus(t *testing.T, id string, runs int) schedules.RunRecord {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		st := d.list(t)[id]
		if !st.Running && len(st.History) >= runs {
			return st.History[len(st.History)-1]
		}
		require.True(t, time.Now().Before(deadline), "schedule %s did not finish", id)
		time.Sleep(25 * time.Millisecond)
	}
}

func TestDaemonSchedulesEndpoints(t *testing.T) {
	d := newScheduleRouterTest(t)
	base := "/api/servers/" + scheduleRouterServer + "/schedules"

	require.Empty(t, d.list(t))

	status, body := d.do(t, http.MethodPut, base, map[string]any{"schedules": []map[string]any{
		{"uuid": scheduleWrite, "name": "bad", "enabled": true, "cron": "99 * * * *", "steps": []any{}},
	}})
	require.Equal(t, http.StatusUnprocessableEntity, status, string(body))

	status, body = d.do(t, http.MethodPut, base, map[string]any{"schedules": []map[string]any{
		{"uuid": scheduleWrite, "name": "Write", "enabled": true, "cron": "0 4 * * mon-fri", "steps": []any{
			map[string]any{"type": "set_variable", "payload": map[string]any{"name": "who", "value": "{{server_name}}"}},
			map[string]any{"type": "file_write", "payload": map[string]any{"path": "out/{{schedule_name}}.txt", "content": "{{who}} {{server_uuid}} {{nope}}"}},
		}},
		{"uuid": scheduleSleep, "name": "Sleep", "steps": []any{map[string]any{"type": "sleep", "payload": map[string]any{"seconds": 30}}}},
		{"uuid": scheduleDenied, "name": "Denied", "steps": []any{map[string]any{"type": "file_write", "payload": map[string]any{"path": "plugins/secret.yml", "content": "x"}}}},
		{"uuid": scheduleOnline, "name": "Online", "only_when_online": true, "steps": []any{}},
	}})
	require.Equal(t, http.StatusOK, status, string(body))
	l := d.list(t)
	require.Len(t, l, 4)
	require.NotNil(t, l[scheduleWrite].NextRunAt)
	require.Nil(t, l[scheduleSleep].NextRunAt)
	saved := filepath.Join(config.Get().System.RootDirectory, "schedules", scheduleRouterServer+".json")
	require.FileExists(t, saved)

	// Manual run with placeholders.
	status, body = d.do(t, http.MethodPost, base+"/"+scheduleWrite+"/trigger", nil)
	require.Equal(t, http.StatusAccepted, status, string(body))
	rec := d.waitStatus(t, scheduleWrite, 1)
	require.Equal(t, schedules.StatusSuccess, rec.Status, rec.Error)
	require.Equal(t, "manual", rec.Trigger)
	b, err := os.ReadFile(filepath.Join(d.root, "out/Write.txt"))
	require.NoError(t, err)
	require.Equal(t, "Lobby "+scheduleRouterServer+" {{nope}}", string(b))

	// Denylisted file writes fail and leave the file alone.
	status, _ = d.do(t, http.MethodPost, base+"/"+scheduleDenied+"/trigger", map[string]any{})
	require.Equal(t, http.StatusAccepted, status)
	rec = d.waitStatus(t, scheduleDenied, 1)
	require.Equal(t, schedules.StatusFailed, rec.Status)
	b, _ = os.ReadFile(filepath.Join(d.root, "plugins/secret.yml"))
	require.Equal(t, "token: abc", string(b))

	// Overlap guard and abort.
	status, _ = d.do(t, http.MethodPost, base+"/"+scheduleSleep+"/trigger", nil)
	require.Equal(t, http.StatusAccepted, status)
	status, _ = d.do(t, http.MethodPost, base+"/"+scheduleSleep+"/trigger", nil)
	require.Equal(t, http.StatusConflict, status)
	status, _ = d.do(t, http.MethodPost, base+"/"+scheduleSleep+"/abort", nil)
	require.Equal(t, http.StatusAccepted, status)
	rec = d.waitStatus(t, scheduleSleep, 1)
	require.Equal(t, schedules.StatusAborted, rec.Status)
	status, _ = d.do(t, http.MethodPost, base+"/"+scheduleSleep+"/abort", nil)
	require.Equal(t, http.StatusConflict, status)

	// The server is offline, so the online-only schedule is skipped unless forced.
	status, _ = d.do(t, http.MethodPost, base+"/"+scheduleOnline+"/trigger", nil)
	require.Equal(t, http.StatusConflict, status)
	status, _ = d.do(t, http.MethodPost, base+"/"+scheduleOnline+"/trigger", map[string]any{"force": true})
	require.Equal(t, http.StatusAccepted, status)
	rec = d.waitStatus(t, scheduleOnline, 2)
	require.Equal(t, schedules.StatusSuccess, rec.Status)

	status, _ = d.do(t, http.MethodPost, base+"/00000000-0000-4000-8000-000000000000/trigger", nil)
	require.Equal(t, http.StatusNotFound, status)
	status, _ = d.do(t, http.MethodPost, base+"/"+scheduleWrite+"/trigger", "not an object")
	require.Equal(t, http.StatusBadRequest, status)

	// Sync adds without removing.
	status, body = d.do(t, http.MethodPost, base+"/sync", map[string]any{"schedules": []map[string]any{{"uuid": scheduleSynced, "name": "Synced", "steps": []any{}}}})
	require.Equal(t, http.StatusOK, status, string(body))
	require.Len(t, d.list(t), 5)

	status, _ = d.do(t, http.MethodDelete, base+"/"+scheduleSynced, nil)
	require.Equal(t, http.StatusNoContent, status)
	status, _ = d.do(t, http.MethodDelete, base+"/"+scheduleSynced, nil)
	require.Equal(t, http.StatusNotFound, status)
	require.Len(t, d.list(t), 4)

	// A new server object for the same server loads the saved schedules.
	other, err := server.NewEmptyManager(backupTestRemoteClient{}).InitServer(scheduleRouterServer, remote.ServerConfigurationResponse{Settings: d.settings, ProcessConfiguration: &remote.ProcessConfiguration{}})
	require.NoError(t, err)
	require.Len(t, other.Schedules().List(), 4)
	require.True(t, other.Schedules().Stop(time.Second))
	other.CtxCancel()

	// Deleting the server stops the engine and removes the saved schedules.
	status, _ = d.do(t, http.MethodPost, base+"/"+scheduleSleep+"/trigger", nil)
	require.Equal(t, http.StatusAccepted, status)
	start := time.Now()
	d.server.CleanupForDestroy()
	require.Less(t, time.Since(start), 5*time.Second)
	require.NoFileExists(t, saved)
	_, err = d.server.Schedules().Trigger(scheduleWrite, "manual", true)
	require.ErrorIs(t, err, schedules.ErrStopped)
}
