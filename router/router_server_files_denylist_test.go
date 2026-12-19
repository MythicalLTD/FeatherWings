package router

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server"
)

const denylistTestServerUuid = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

type denylistRouterTest struct {
	url    string
	root   string
	server *server.Server
}

// newDenylistRouterTest starts the router with one server whose files live in a
// temporary directory and whose egg denylists plugins/secret.yml.
func newDenylistRouterTest(t *testing.T) *denylistRouterTest {
	t.Helper()
	previous := config.Get()
	t.Cleanup(func() { config.Set(previous) })

	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	require.NoError(t, err)
	cfg.AuthenticationToken = "test-token"
	cfg.PanelLocation = "http://panel.test"
	cfg.System.Data = t.TempDir()
	cfg.System.User.Uid = os.Getuid()
	cfg.System.User.Gid = os.Getgid()
	config.Set(cfg)
	initTestDatabase(t)

	settings, err := json.Marshal(map[string]any{
		"uuid":  denylistTestServerUuid,
		"build": map[string]any{"disk_space": 0},
		"egg":   map[string]any{"file_denylist": []string{"/plugins/secret.yml", "/locked/", "/vault/"}},
	})
	require.NoError(t, err)
	manager := server.NewEmptyManager(nil)
	s, err := manager.InitServer(denylistTestServerUuid, remote.ServerConfigurationResponse{Settings: settings, ProcessConfiguration: &remote.ProcessConfiguration{}})
	require.NoError(t, err)
	t.Cleanup(s.CtxCancel)
	manager.Add(s)

	srv := httptest.NewServer(Configure(manager, nil))
	t.Cleanup(srv.Close)

	root := s.Filesystem().Path()
	for name, content := range map[string]string{
		"plugins/secret.yml": "token: abc",
		"plugins/ok.txt":     "ok",
		"plain/a.txt":        "a",
		"plain/sub/b.txt":    "b",
	} {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
		// Do not depend on the umask of the process running the tests.
		require.NoError(t, os.Chmod(p, 0o644))
	}
	require.NoError(t, os.Mkdir(filepath.Join(root, "locked"), 0o755))
	return &denylistRouterTest{url: srv.URL, root: root, server: s}
}

func (d *denylistRouterTest) do(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req, err := http.NewRequest(method, d.url+path, &buf)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(res.Body)
	return res.StatusCode, out.Bytes()
}

func TestRenameChecksDirectoryContents(t *testing.T) {
	d := newDenylistRouterTest(t)
	base := "/api/servers/" + denylistTestServerUuid + "/files/rename"

	status, _ := d.do(t, http.MethodPut, base, map[string]any{
		"root":  "/",
		"files": []map[string]string{{"from": "plugins", "to": "moved"}},
	})
	require.Equal(t, http.StatusForbidden, status)
	require.FileExists(t, filepath.Join(d.root, "plugins/secret.yml"))
	require.NoDirExists(t, filepath.Join(d.root, "moved"))

	status, _ = d.do(t, http.MethodPut, base, map[string]any{
		"root":  "/",
		"files": []map[string]string{{"from": "plain", "to": "plugins"}},
	})
	// plugins already exists, so the destination is taken either way, but it
	// must never be a success.
	require.GreaterOrEqual(t, status, http.StatusBadRequest)

	status, _ = d.do(t, http.MethodPut, base, map[string]any{
		"root":  "/",
		"files": []map[string]string{{"from": "plain", "to": "renamed"}},
	})
	require.Equal(t, http.StatusNoContent, status)
	require.FileExists(t, filepath.Join(d.root, "renamed/sub/b.txt"))
}

func TestCreateDirectoryRefusesDenylistedPath(t *testing.T) {
	d := newDenylistRouterTest(t)
	base := "/api/servers/" + denylistTestServerUuid + "/files/create-directory"

	status, _ := d.do(t, http.MethodPost, base, map[string]string{"name": "secret.yml", "path": "/plugins"})
	require.Equal(t, http.StatusForbidden, status)
	require.FileExists(t, filepath.Join(d.root, "plugins/secret.yml"))

	status, _ = d.do(t, http.MethodPost, base, map[string]string{"name": "fresh", "path": "/plugins"})
	require.Equal(t, http.StatusNoContent, status)
	require.DirExists(t, filepath.Join(d.root, "plugins/fresh"))
}

// A denylist entry for a directory ("vault/") applies to a new directory of that
// name, and to an existing one, also when it is empty.
func TestDirectoryDenylistEntriesApplyToEmptyDirectories(t *testing.T) {
	d := newDenylistRouterTest(t)
	prefix := "/api/servers/" + denylistTestServerUuid + "/files/"

	status, _ := d.do(t, http.MethodPost, prefix+"create-directory", map[string]string{"name": "vault", "path": "/"})
	require.Equal(t, http.StatusForbidden, status)
	require.NoDirExists(t, filepath.Join(d.root, "vault"))

	status, _ = d.do(t, http.MethodPost, prefix+"chmod", map[string]any{
		"root":  "/",
		"files": []map[string]string{{"file": "locked", "mode": "700"}},
	})
	require.Equal(t, http.StatusForbidden, status)
	st, err := os.Stat(filepath.Join(d.root, "locked"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o755), st.Mode().Perm())

	status, _ = d.do(t, http.MethodPut, prefix+"rename", map[string]any{
		"root":  "/",
		"files": []map[string]string{{"from": "locked", "to": "unlocked"}},
	})
	require.Equal(t, http.StatusForbidden, status)
	require.DirExists(t, filepath.Join(d.root, "locked"))

	status, _ = d.do(t, http.MethodPut, prefix+"rename", map[string]any{
		"root":  "/",
		"files": []map[string]string{{"from": "plain", "to": "vault"}},
	})
	require.Equal(t, http.StatusForbidden, status)
	require.DirExists(t, filepath.Join(d.root, "plain"))
}

func TestChmodRefusesDenylistedFile(t *testing.T) {
	d := newDenylistRouterTest(t)
	base := "/api/servers/" + denylistTestServerUuid + "/files/chmod"
	secret := filepath.Join(d.root, "plugins/secret.yml")
	before, err := os.Stat(secret)
	require.NoError(t, err)

	status, _ := d.do(t, http.MethodPost, base, map[string]any{
		"root": "/",
		"files": []map[string]string{
			{"file": "plain/a.txt", "mode": "600"},
			{"file": "plugins/secret.yml", "mode": "777"},
		},
	})
	require.Equal(t, http.StatusForbidden, status)
	after, err := os.Stat(secret)
	require.NoError(t, err)
	require.Equal(t, before.Mode(), after.Mode())
	// Nothing in the request is applied when one file is refused.
	plain, err := os.Stat(filepath.Join(d.root, "plain/a.txt"))
	require.NoError(t, err)
	require.NotEqual(t, os.FileMode(0o600), plain.Mode().Perm())
}

// A search answers with one JSON array, also when it goes into subdirectories.
func TestSearchAnswersOnce(t *testing.T) {
	d := newDenylistRouterTest(t)
	status, body := d.do(t, http.MethodGet, "/api/servers/"+denylistTestServerUuid+"/files/search?directory=/&pattern=b.txt", nil)
	require.Equal(t, http.StatusOK, status)
	var found []map[string]any
	require.NoError(t, json.Unmarshal(body, &found), string(body))
	require.Len(t, found, 1)
}
