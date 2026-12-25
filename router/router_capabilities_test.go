package router

import (
	"archive/tar"
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
	_ "github.com/glebarez/go-sqlite"
	"github.com/gorilla/websocket"
	"github.com/klauspost/pgzip"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/router/tokens"
)

func (d *denylistRouterTest) api(p string) string {
	return "/api/servers/" + denylistTestServerUuid + p
}

func TestInstallAndBackupAbortWhenIdle(t *testing.T) {
	d := newDenylistRouterTest(t)
	status, body := d.do(t, http.MethodPost, d.api("/install/abort"), nil)
	require.Equal(t, http.StatusConflict, status, string(body))
	require.Contains(t, string(body), "server is not installing")

	status, body = d.do(t, http.MethodPost, d.api("/backup/0b6c3a51-2d0e-4c55-8f33-6b1b37f2e7a2/abort"), nil)
	require.Equal(t, http.StatusConflict, status, string(body))
	require.Contains(t, string(body), "backup is not being created")

	status, _ = d.do(t, http.MethodDelete, d.api("/backup/0b6c3a51-2d0e-4c55-8f33-6b1b37f2e7a2/abort"), nil)
	require.Equal(t, http.StatusConflict, status)

	status, _ = d.do(t, http.MethodPost, d.api("/backup/not-a-uuid/abort"), nil)
	require.Equal(t, http.StatusBadRequest, status)
}

func TestFileLinesEndpoint(t *testing.T) {
	d := newDenylistRouterTest(t)
	require.NoError(t, os.WriteFile(filepath.Join(d.root, "plain", "lines.txt"), []byte("l1\nl2\nl3\n"), 0o644))

	status, body := d.do(t, http.MethodGet, d.api("/files/lines?file=plain/lines.txt&start_line=2&end_line=3"), nil)
	require.Equal(t, http.StatusOK, status, string(body))
	var res struct {
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
		Content   string `json:"content"`
		EOF       bool   `json:"eof"`
	}
	require.NoError(t, json.Unmarshal(body, &res))
	require.Equal(t, 2, res.StartLine)
	require.Equal(t, 3, res.EndLine)
	require.Equal(t, "l2\nl3\n", res.Content)
	require.True(t, res.EOF)

	for _, q := range []string{"start_line=0&end_line=1", "start_line=3&end_line=2", "start_line=1&end_line=20000", "start_line=a&end_line=2"} {
		status, _ = d.do(t, http.MethodGet, d.api("/files/lines?file=plain/lines.txt&"+q), nil)
		require.Equal(t, http.StatusBadRequest, status, q)
	}
	status, _ = d.do(t, http.MethodGet, d.api("/files/lines?file=plugins/secret.yml&start_line=1&end_line=1"), nil)
	require.Equal(t, http.StatusForbidden, status)
	status, _ = d.do(t, http.MethodGet, d.api("/files/lines?file=missing.txt&start_line=1&end_line=1"), nil)
	require.Equal(t, http.StatusNotFound, status)
	status, _ = d.do(t, http.MethodGet, d.api("/files/lines?file=plain/lines.txt&start_line=1&end_line=3&max_size=2"), nil)
	require.Equal(t, http.StatusRequestEntityTooLarge, status)
}

func TestFileStatEndpoint(t *testing.T) {
	d := newDenylistRouterTest(t)
	status, body := d.do(t, http.MethodPost, d.api("/files/stat"), map[string]any{
		"root":  "/plugins",
		"files": []string{"ok.txt", "secret.yml", "missing", "../plain"},
	})
	require.Equal(t, http.StatusOK, status, string(body))
	var res struct {
		Entries []struct {
			Name      string `json:"name"`
			Size      int64  `json:"size"`
			Directory bool   `json:"directory"`
		} `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(body, &res))
	require.Len(t, res.Entries, 2)
	require.Equal(t, "ok.txt", res.Entries[0].Name)
	require.EqualValues(t, 2, res.Entries[0].Size)
	require.Equal(t, "../plain", res.Entries[1].Name)
	require.True(t, res.Entries[1].Directory)
}

func TestLargestDirectoriesEndpoint(t *testing.T) {
	d := newDenylistRouterTest(t)
	require.NoError(t, os.WriteFile(filepath.Join(d.root, "plain", "sub", "big.bin"), bytes.Repeat([]byte("x"), 4096), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(d.root, "vault"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(d.root, "vault", "huge.bin"), bytes.Repeat([]byte("x"), 8192), 0o644))

	status, body := d.do(t, http.MethodGet, d.api("/files/largest-directories"), nil)
	require.Equal(t, http.StatusOK, status, string(body))
	var res []struct {
		Name          string `json:"name"`
		DirectorySize int64  `json:"directory_size"`
	}
	require.NoError(t, json.Unmarshal(body, &res))
	require.NotEmpty(t, res)
	require.Equal(t, "plain/sub", res[0].Name)
	require.EqualValues(t, 4097, res[0].DirectorySize)
	for _, e := range res {
		require.NotContains(t, e.Name, "vault")
	}

	status, _ = d.do(t, http.MethodGet, d.api("/files/largest_directories?directory=vault"), nil)
	require.Equal(t, http.StatusForbidden, status)
	status, _ = d.do(t, http.MethodGet, d.api("/files/largest-directories?directory=plain/a.txt"), nil)
	require.Equal(t, http.StatusExpectationFailed, status)
}

func TestCreateSymlinkEndpoint(t *testing.T) {
	d := newDenylistRouterTest(t)
	status, body := d.do(t, http.MethodPost, d.api("/files/create-symlink"), map[string]any{"root": "/plain", "link": "to-ok", "target": "../plugins/ok.txt"})
	require.Equal(t, http.StatusOK, status, string(body))
	target, err := os.Readlink(filepath.Join(d.root, "plain", "to-ok"))
	require.NoError(t, err)
	require.Equal(t, "../plugins/ok.txt", target)

	status, _ = d.do(t, http.MethodPost, d.api("/files/create-symlink"), map[string]any{"root": "/plain", "link": "to-ok", "target": "a.txt"})
	require.Equal(t, http.StatusExpectationFailed, status)
	status, _ = d.do(t, http.MethodPost, d.api("/files/create_symlink"), map[string]any{"path": "/plain", "link": "s", "target": "../plugins/secret.yml"})
	require.Equal(t, http.StatusForbidden, status)
	status, _ = d.do(t, http.MethodPost, d.api("/files/create-symlink"), map[string]any{"root": "/", "link": "p", "target": "plugins"})
	require.Equal(t, http.StatusForbidden, status)
	status, _ = d.do(t, http.MethodPost, d.api("/files/create-symlink"), map[string]any{"root": "/plain", "link": "esc", "target": "../../../etc/passwd"})
	require.Equal(t, http.StatusBadRequest, status)
	status, _ = d.do(t, http.MethodPost, d.api("/files/create-symlink"), map[string]any{"root": "/plain", "link": "m", "target": "missing"})
	require.Equal(t, http.StatusNotFound, status)
}

func TestPatchEndpoint(t *testing.T) {
	d := newDenylistRouterTest(t)
	require.NoError(t, os.WriteFile(filepath.Join(d.root, "plain", "a.txt"), []byte("a\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(d.root, "plain", "sub", "b.txt"), []byte("b\n"), 0o644))
	patch := "diff --git a/plain/a.txt b/plain/a.txt\n--- a/plain/a.txt\n+++ b/plain/a.txt\n@@ -1 +1,2 @@\n a\n+added\n" +
		"diff --git a/plain/new.txt b/plain/new.txt\nnew file mode 100644\n--- /dev/null\n+++ b/plain/new.txt\n@@ -0,0 +1 @@\n+fresh\n"
	status, body := d.do(t, http.MethodPost, d.api("/files/patch"), map[string]any{
		"format": "git",
		"source": map[string]any{"type": "inline", "data": patch},
	})
	require.Equal(t, http.StatusOK, status, string(body))
	require.JSONEq(t, `{"patched":2}`, string(body))
	b, err := os.ReadFile(filepath.Join(d.root, "plain", "a.txt"))
	require.NoError(t, err)
	require.Equal(t, "a\nadded\n", string(b))
	b, err = os.ReadFile(filepath.Join(d.root, "plain", "new.txt"))
	require.NoError(t, err)
	require.Equal(t, "fresh\n", string(b))

	// A failing hunk leaves every file alone.
	bad := "--- a/plain/a.txt\n+++ b/plain/a.txt\n@@ -1 +1 @@\n-a\n+z\n--- a/plain/sub/b.txt\n+++ b/plain/sub/b.txt\n@@ -1 +1 @@\n-nope\n+z\n"
	status, body = d.do(t, http.MethodPost, d.api("/files/patch"), map[string]any{"format": "git", "source": map[string]any{"type": "inline", "data": bad}})
	require.Equal(t, http.StatusExpectationFailed, status, string(body))
	b, _ = os.ReadFile(filepath.Join(d.root, "plain", "a.txt"))
	require.Equal(t, "a\nadded\n", string(b))

	// Patches read from a file, with strip 0 and a root.
	require.NoError(t, os.WriteFile(filepath.Join(d.root, "plain", "p.diff"), []byte("--- sub/b.txt\n+++ sub/b.txt\n@@ -1 +1 @@\n-b\n+B\n"), 0o644))
	status, body = d.do(t, http.MethodPost, d.api("/files/patch"), map[string]any{"root": "/plain", "format": "git", "strip": 0, "source": map[string]any{"type": "file", "path": "p.diff"}})
	require.Equal(t, http.StatusOK, status, string(body))
	b, _ = os.ReadFile(filepath.Join(d.root, "plain", "sub", "b.txt"))
	require.Equal(t, "B\n", string(b))

	// Denylisted files cannot be patched, created or used as the source.
	deny := "--- a/plugins/secret.yml\n+++ b/plugins/secret.yml\n@@ -1 +1 @@\n-token: abc\n+token: x\n"
	status, _ = d.do(t, http.MethodPost, d.api("/files/patch"), map[string]any{"format": "git", "source": map[string]any{"type": "inline", "data": deny}})
	require.Equal(t, http.StatusForbidden, status)
	b, _ = os.ReadFile(filepath.Join(d.root, "plugins", "secret.yml"))
	require.Equal(t, "token: abc", string(b))
	status, _ = d.do(t, http.MethodPost, d.api("/files/patch"), map[string]any{"format": "git", "source": map[string]any{"type": "file", "path": "plugins/secret.yml"}})
	require.Equal(t, http.StatusForbidden, status)

	status, _ = d.do(t, http.MethodPost, d.api("/files/patch"), map[string]any{"format": "bsdiff", "source": map[string]any{"type": "inline", "data": "x"}})
	require.Equal(t, http.StatusExpectationFailed, status)
	status, _ = d.do(t, http.MethodPost, d.api("/files/patch"), map[string]any{"format": "git", "source": map[string]any{"type": "inline", "data": "--- a/missing\n+++ b/missing\n@@ -1 +1 @@\n-a\n+b\n"}})
	require.Equal(t, http.StatusNotFound, status)
}

func TestSqliteQueryEndpoint(t *testing.T) {
	d := newDenylistRouterTest(t)
	dbPath := filepath.Join(d.root, "plain", "data.db")
	db, err := sql.Open("sqlite", dbPath)
	require.NoError(t, err)
	_, err = db.Exec("CREATE TABLE players (id INTEGER PRIMARY KEY, name TEXT, score REAL, avatar BLOB); INSERT INTO players (name, score, avatar) VALUES ('alice', 1.5, x'00ff'), ('bob', 2, NULL), ('carol', 3, NULL)")
	require.NoError(t, err)
	require.NoError(t, db.Close())

	status, body := d.do(t, http.MethodPost, d.api("/files/sqlite-query"), map[string]any{"file": "plain/data.db", "query": "SELECT id, name, score, avatar FROM players ORDER BY id", "rows": 2})
	require.Equal(t, http.StatusOK, status, string(body))
	var res struct {
		Results []struct {
			Columns []struct {
				Name string `json:"name"`
			} `json:"columns"`
			Rows      [][]any `json:"rows"`
			Truncated bool    `json:"truncated"`
		} `json:"results"`
	}
	require.NoError(t, json.Unmarshal(body, &res))
	require.Len(t, res.Results, 1)
	r := res.Results[0]
	require.Len(t, r.Columns, 4)
	require.Equal(t, "name", r.Columns[1].Name)
	require.Len(t, r.Rows, 2)
	require.True(t, r.Truncated)
	require.Equal(t, "alice", r.Rows[0][1])
	require.Equal(t, map[string]any{"type": "blob", "base64": "AP8="}, r.Rows[0][3])

	// Writes are refused, both by flag and by the read-only connection.
	status, _ = d.do(t, http.MethodPost, d.api("/files/sqlite_query"), map[string]any{"file": "plain/data.db", "query": "DELETE FROM players", "read_only": false})
	require.Equal(t, http.StatusBadRequest, status)
	status, body = d.do(t, http.MethodPost, d.api("/files/sqlite-query"), map[string]any{"file": "plain/data.db", "query": "DELETE FROM players"})
	require.Equal(t, http.StatusBadRequest, status, string(body))
	status, body = d.do(t, http.MethodPost, d.api("/files/sqlite-query"), map[string]any{"file": "plain/data.db", "query": "SELECT count(*) FROM players"})
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, string(body), "[[3]]")

	status, _ = d.do(t, http.MethodPost, d.api("/files/sqlite-query"), map[string]any{"file": "plain/a.txt", "query": "SELECT 1"})
	require.Equal(t, http.StatusExpectationFailed, status)
	status, _ = d.do(t, http.MethodPost, d.api("/files/sqlite-query"), map[string]any{"file": "plugins/secret.yml", "query": "SELECT 1"})
	require.Equal(t, http.StatusForbidden, status)
	status, _ = d.do(t, http.MethodPost, d.api("/files/sqlite-query"), map[string]any{"file": "missing.db", "query": "SELECT 1"})
	require.Equal(t, http.StatusNotFound, status)
	status, _ = d.do(t, http.MethodPost, d.api("/files/sqlite-query"), map[string]any{"file": "plain/data.db", "query": "SELEC nonsense"})
	require.Equal(t, http.StatusBadRequest, status)
}

func signFileToken(t *testing.T, filePath string, scope tokens.JwtScope) string {
	t.Helper()
	payload := tokens.FilePayload{
		Payload: jwt.Payload{
			IssuedAt:       jwt.NumericDate(time.Now().Add(2 * time.Second)),
			ExpirationTime: jwt.NumericDate(time.Now().Add(time.Hour)),
		},
		FilePath:   filePath,
		ServerUuid: denylistTestServerUuid,
		UserUuid:   "5f0d6a8e-8a51-4a53-a0de-91c1d1e6b0a3",
		UniqueId:   "unique",
		Scoped:     tokens.Scoped{Scope: string(scope)},
	}
	b, err := jwt.Sign(payload, config.GetJwtAlgorithm())
	require.NoError(t, err)
	return string(b)
}

func TestDownloadDirectory(t *testing.T) {
	d := newDenylistRouterTest(t)
	res, err := http.Get(d.url + "/download/directory?token=" + signFileToken(t, "/plugins", tokens.FileDownload))
	require.NoError(t, err)
	defer res.Body.Close()
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Equal(t, "application/gzip", res.Header.Get("Content-Type"))
	require.Equal(t, `attachment; filename="plugins.tar.gz"`, res.Header.Get("Content-Disposition"))
	gz, err := pgzip.NewReader(res.Body)
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		names = append(names, h.Name)
	}
	sort.Strings(names)
	require.Equal(t, []string{"ok.txt"}, names)

	res2, err := http.Get(d.url + "/download/directory?archive_format=zip&token=" + signFileToken(t, "/", tokens.FileDownload))
	require.NoError(t, err)
	body, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	require.Equal(t, http.StatusOK, res2.StatusCode)
	require.Equal(t, "application/zip", res2.Header.Get("Content-Type"))
	require.True(t, bytes.HasPrefix(body, []byte("PK")))
	require.False(t, bytes.Contains(body, []byte("secret.yml")))

	for _, c := range []struct {
		token  string
		status int
	}{
		{signFileToken(t, "/locked", tokens.FileDownload), http.StatusForbidden},
		{signFileToken(t, "/plain/a.txt", tokens.FileDownload), http.StatusNotFound},
		{signFileToken(t, "/missing", tokens.FileDownload), http.StatusNotFound},
		{signFileToken(t, "/plain", tokens.FileUpload), http.StatusNotFound},
	} {
		r, err := http.Get(d.url + "/download/directory?token=" + c.token)
		require.NoError(t, err)
		r.Body.Close()
		require.Equal(t, c.status, r.StatusCode)
	}
	r, err := http.Get(d.url + "/download/directory?archive_format=rar&token=" + signFileToken(t, "/plain", tokens.FileDownload))
	require.NoError(t, err)
	r.Body.Close()
	require.Equal(t, http.StatusBadRequest, r.StatusCode)
}

func dialAggregate(t *testing.T, d *denylistRouterTest, p string, auth bool) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	h := http.Header{}
	if auth {
		h.Set("Authorization", "Bearer test-token")
	}
	return websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(d.url, "http")+p, h)
}

func TestServersUtilizationWS(t *testing.T) {
	d := newDenylistRouterTest(t)
	_, res, err := dialAggregate(t, d, "/api/servers/utilization/ws", false)
	require.Error(t, err)
	require.Equal(t, http.StatusUnauthorized, res.StatusCode)

	conn, _, err := dialAggregate(t, d, "/api/servers/utilization/ws", true)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, msg, err := conn.ReadMessage()
	require.NoError(t, err)
	var out map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(msg, &out))
	require.Contains(t, out, denylistTestServerUuid)
}

func TestSystemLogsWS(t *testing.T) {
	d := newDenylistRouterTest(t)
	logDir := t.TempDir()
	cfg := config.Get()
	cfg.System.LogDirectory = logDir
	config.Set(cfg)
	logFile := filepath.Join(logDir, "wings.log")
	require.NoError(t, os.WriteFile(logFile, []byte("one\ntwo\nthree\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(d.root, "outside.log"), []byte("x\n"), 0o644))

	status, body := d.do(t, http.MethodGet, "/api/system/logs", nil)
	require.Equal(t, http.StatusOK, status, string(body))
	require.Contains(t, string(body), `"name":"wings.log"`)

	conn, _, err := dialAggregate(t, d, "/api/system/logs/wings.log/ws?lines=2", true)
	require.NoError(t, err)
	defer conn.Close()
	read := func() string {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, msg, err := conn.ReadMessage()
		require.NoError(t, err)
		return string(msg)
	}
	require.Equal(t, "two", read())
	require.Equal(t, "three", read())
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0o644)
	require.NoError(t, err)
	_, err = f.WriteString("four\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	require.Equal(t, "four", read())

	for _, name := range []string{"..%2Foutside.log", "missing.log", "..", "%2E%2E"} {
		_, res, err := dialAggregate(t, d, "/api/system/logs/"+name+"/ws", true)
		require.Error(t, err, name)
		if res != nil {
			require.NotEqual(t, http.StatusSwitchingProtocols, res.StatusCode, name)
		}
	}
}

func TestWSPermissionsAndInvalidate(t *testing.T) {
	d := newDenylistRouterTest(t)
	user := "11111111-1111-4111-8111-111111111111"
	t.Cleanup(func() { tokens.ClearPushedPermissionsForUser(user) })

	status, body := d.do(t, http.MethodPost, d.api("/ws/permissions"), map[string]any{
		"user_permissions": []map[string]any{{"user": user, "permissions": []string{"websocket.connect", "control.console"}, "ignored_files": []string{"/x"}}},
	})
	require.Equal(t, http.StatusOK, status, string(body))
	o, ok := tokens.GetPushedPermissions(denylistTestServerUuid, user)
	require.True(t, ok)
	require.Equal(t, []string{"websocket.connect", "control.console"}, o.Permissions)
	require.Equal(t, []string{"/x"}, o.IgnoredFiles)

	// Leaving ignored_files out keeps the patterns, an empty list removes them,
	// and either way open SFTP sessions end.
	old := time.Now().Add(-time.Minute)
	for _, tc := range []struct {
		push map[string]any
		want []string
	}{
		{map[string]any{"user": user, "permissions": []string{"websocket.connect"}}, []string{"/x"}},
		{map[string]any{"user": user, "permissions": []string{"websocket.connect"}, "ignored_files": []string{}}, nil},
	} {
		sftp := d.server.Sftp().Context(user)
		status, body = d.do(t, http.MethodPost, d.api("/ws/permissions"), map[string]any{"user_permissions": []map[string]any{tc.push}})
		require.Equal(t, http.StatusOK, status, string(body))
		require.Equal(t, tc.want, tokens.EffectiveIgnoredFiles(denylistTestServerUuid, user, old, []string{"/own"}))
		require.Error(t, sftp.Err())
	}

	status, _ = d.do(t, http.MethodPost, d.api("/ws/permissions"), map[string]any{"user_permissions": []map[string]any{{"permissions": []string{}}}})
	require.Equal(t, http.StatusBadRequest, status)

	status, body = d.do(t, http.MethodPost, "/api/permissions/invalidate", map[string]any{"as_of": time.Now().Unix(), "users": []string{user}})
	require.Equal(t, http.StatusOK, status, string(body))
	_, ok = tokens.GetPushedPermissions(denylistTestServerUuid, user)
	require.False(t, ok)

	tokens.SetPushedPermissions(denylistTestServerUuid, user, []string{"*"}, nil)
	status, _ = d.do(t, http.MethodPost, "/api/permissions/invalidate", map[string]any{"servers": map[string]any{"type": "uuids", "uuids": []string{denylistTestServerUuid}}})
	require.Equal(t, http.StatusOK, status)
	_, ok = tokens.GetPushedPermissions(denylistTestServerUuid, user)
	require.False(t, ok)

	for _, sel := range []any{"all", []string{denylistTestServerUuid}, map[string]any{"type": "all"}} {
		status, _ = d.do(t, http.MethodPost, "/api/permissions/invalidate", map[string]any{"servers": sel})
		require.Equal(t, http.StatusOK, status)
	}
	status, _ = d.do(t, http.MethodPost, "/api/permissions/invalidate", map[string]any{"servers": map[string]any{"type": "bogus"}})
	require.Equal(t, http.StatusBadRequest, status)

	status, _ = d.do(t, http.MethodPost, "/api/permissions/invalidate", map[string]any{"revoke_users": []string{user}})
	require.Equal(t, http.StatusOK, status)
}
