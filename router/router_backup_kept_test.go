package router

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apex/log"
	"github.com/gbrlsnchs/jwt/v3"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/router/middleware"
	"github.com/mythicalltd/featherwings/router/tokens"
	wserver "github.com/mythicalltd/featherwings/server"
)

const (
	keptSourceServer = "1a2b3c4d-1111-4222-8333-444455556666"
	keptTargetServer = "9f8e7d6c-aaaa-4bbb-8ccc-ddddeeeeffff"
	keptBackup       = "7c6b5a49-3e2d-4c1b-9a08-f7e6d5c4b3a2"
)

func setKeptBackupConfig(t *testing.T) *config.Configuration {
	t.Helper()
	previous := config.Get()
	t.Cleanup(func() { config.Set(previous) })
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	require.NoError(t, err)
	cfg.AuthenticationToken = "test-token"
	cfg.System.Data = t.TempDir()
	cfg.System.BackupDirectory = t.TempDir()
	cfg.System.User.Uid = os.Getuid()
	cfg.System.User.Gid = os.Getgid()
	config.Set(cfg)
	return cfg
}

// writeKeptBackup writes a gzip tar archive with the given files as a local
// backup of keptSourceServer.
func writeKeptBackup(t *testing.T, cfg *config.Configuration, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(cfg.System.BackupDirectory, keptSourceServer)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	p := filepath.Join(dir, keptBackup+".tar.gz")
	f, err := os.Create(p)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg, ModTime: time.Now()}))
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())
	return p
}

func newKeptTargetServer(t *testing.T, client backupTestRemoteClient) *wserver.Server {
	t.Helper()
	settings, err := json.Marshal(map[string]any{"uuid": keptTargetServer})
	require.NoError(t, err)
	s, err := wserver.NewEmptyManager(client).InitServer(keptTargetServer, remote.ServerConfigurationResponse{Settings: settings, ProcessConfiguration: &remote.ProcessConfiguration{}})
	require.NoError(t, err)
	t.Cleanup(s.CtxCancel)
	s.Environment = backupTestEnvironment{}
	return s
}

func restoreRequest(t *testing.T, s *wserver.Server, client backupTestRemoteClient, body string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/servers/"+keptTargetServer+"/backup/"+keptBackup+"/restore", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Params = gin.Params{{Key: "server", Value: keptTargetServer}, {Key: "backup", Value: keptBackup}}
	c.Set("server", s)
	c.Set("api_client", client)
	c.Set("logger", log.WithField("test", t.Name()))
	return c, w
}

// A local backup of another server is restored onto this server when the
// panel names the source server.
func TestRestoreLocalBackupFromSourceServer(t *testing.T) {
	cfg := setKeptBackupConfig(t)
	writeKeptBackup(t, cfg, map[string]string{"world/level.dat": "level-data", "server.properties": "motd=kept"})

	client := backupTestRemoteClient{restoreStatus: make(chan string, 1)}
	s := newKeptTargetServer(t, client)
	old := filepath.Join(s.Filesystem().Path(), "old.txt")
	require.NoError(t, os.WriteFile(old, []byte("old"), 0o644))

	c, w := restoreRequest(t, s, client, `{"adapter":"wings","truncate_directory":true,"source_server":"`+keptSourceServer+`"}`)
	postServerRestoreBackup(c)
	require.Empty(t, c.Errors)
	require.Equal(t, http.StatusAccepted, c.Writer.Status(), w.Body.String())

	select {
	case got := <-client.restoreStatus:
		require.Equal(t, keptBackup, got)
	case <-time.After(10 * time.Second):
		t.Fatal("restore did not report back to the panel")
	}
	require.Eventually(t, func() bool { return !s.IsRestoring() }, 5*time.Second, 20*time.Millisecond)

	data, err := os.ReadFile(filepath.Join(s.Filesystem().Path(), "server.properties"))
	require.NoError(t, err)
	require.Equal(t, "motd=kept", string(data))
	data, err = os.ReadFile(filepath.Join(s.Filesystem().Path(), "world", "level.dat"))
	require.NoError(t, err)
	require.Equal(t, "level-data", string(data))
	_, err = os.Stat(old)
	require.True(t, os.IsNotExist(err), "truncate_directory should remove the old files")
	// The source archive stays where it is.
	_, err = os.Stat(filepath.Join(cfg.System.BackupDirectory, keptSourceServer, keptBackup+".tar.gz"))
	require.NoError(t, err)
}

// Without source_server the backup is looked up under this server, as before.
func TestRestoreWithoutSourceServerLooksUnderThisServer(t *testing.T) {
	cfg := setKeptBackupConfig(t)
	writeKeptBackup(t, cfg, map[string]string{"a.txt": "a"})
	client := backupTestRemoteClient{restoreStatus: make(chan string, 1)}
	s := newKeptTargetServer(t, client)

	c, _ := restoreRequest(t, s, client, `{"adapter":"wings"}`)
	postServerRestoreBackup(c)
	require.NotEmpty(t, c.Errors, "the backup of another server must not be found without source_server")
	require.False(t, s.IsRestoring())
}

func TestRestoreRejectsInvalidSourceServer(t *testing.T) {
	setKeptBackupConfig(t)
	client := backupTestRemoteClient{restoreStatus: make(chan string, 1)}
	s := newKeptTargetServer(t, client)

	for _, bad := range []string{"../etc", "not-a-uuid", keptSourceServer + "/..", "11111111111111111111111111111111"} {
		c, w := restoreRequest(t, s, client, `{"adapter":"wings","source_server":"`+bad+`"}`)
		postServerRestoreBackup(c)
		require.Equal(t, http.StatusBadRequest, w.Code, "source_server %q: %s", bad, w.Body.String())
		require.False(t, s.IsRestoring())
	}
}

func newKeptDeleteRouter(t *testing.T, servers ...*wserver.Server) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	client := backupTestRemoteClient{}
	m := wserver.NewEmptyManager(client)
	for _, s := range servers {
		m.Add(s)
	}
	r := gin.New()
	r.Use(middleware.AttachRequestID(), middleware.CaptureErrors(), middleware.AttachServerManager(m), middleware.AttachApiClient(client))
	r.DELETE("/api/backups/:server/:backup", deleteKeptBackup)
	return r
}

func TestDeleteKeptBackup(t *testing.T) {
	cfg := setKeptBackupConfig(t)
	p := writeKeptBackup(t, cfg, map[string]string{"a.txt": "a"})
	r := newKeptDeleteRouter(t)

	do := func(serverID, backupID string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/backups/"+serverID+"/"+backupID, nil))
		return w.Code
	}

	require.Equal(t, http.StatusBadRequest, do("not-a-uuid", keptBackup))
	require.Equal(t, http.StatusBadRequest, do(keptSourceServer, "not-a-backup"))
	require.Equal(t, http.StatusNoContent, do(keptSourceServer, keptBackup))
	_, err := os.Stat(p)
	require.True(t, os.IsNotExist(err))
	require.Equal(t, http.StatusNotFound, do(keptSourceServer, keptBackup))
}

func TestDeleteKeptBackupRefusesExistingServer(t *testing.T) {
	cfg := setKeptBackupConfig(t)
	p := writeKeptBackup(t, cfg, map[string]string{"a.txt": "a"})
	s, err := wserver.New(backupTestRemoteClient{})
	require.NoError(t, err)
	s.Config().Uuid = keptSourceServer
	r := newKeptDeleteRouter(t, s)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/backups/"+keptSourceServer+"/"+keptBackup, nil))
	require.Equal(t, http.StatusConflict, w.Code)
	_, err = os.Stat(p)
	require.NoError(t, err)
}

func signKeptToken(t *testing.T, serverID string, kept bool) string {
	t.Helper()
	payload := tokens.BackupPayload{
		Payload: jwt.Payload{
			IssuedAt:       jwt.NumericDate(time.Now().Add(2 * time.Second)),
			ExpirationTime: jwt.NumericDate(time.Now().Add(15 * time.Minute)),
		},
		ServerUuid: serverID,
		UserUuid:   "5f0d6a8e-8a51-4a53-a0de-91c1d1e6b0a3",
		BackupUuid: keptBackup,
		UniqueId:   "kept-unique-id",
		Kept:       kept,
		Scoped:     tokens.Scoped{Scope: string(tokens.BackupDownload)},
	}
	b, err := jwt.Sign(payload, config.GetJwtAlgorithm())
	require.NoError(t, err)
	return string(b)
}

// A backup kept after its server was deleted can be downloaded with a token
// the panel marked as kept; other tokens still need the server to exist.
func TestDownloadKeptBackup(t *testing.T) {
	cfg := setKeptBackupConfig(t)
	writeKeptBackup(t, cfg, map[string]string{"a.txt": "a"})
	client := backupTestRemoteClient{}
	m := wserver.NewEmptyManager(client)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(middleware.AttachRequestID(), middleware.CaptureErrors(), middleware.AttachServerManager(m), middleware.AttachApiClient(client))
	r.GET("/download/backup", getDownloadBackup)

	get := func(token string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/download/backup?token="+token, nil))
		return w.Code
	}

	require.Equal(t, http.StatusNotFound, get(signKeptToken(t, keptSourceServer, false)))
	require.Equal(t, http.StatusOK, get(signKeptToken(t, keptSourceServer, true)))
	require.Equal(t, http.StatusNotFound, get(signKeptToken(t, "../../etc", true)))
	require.Equal(t, http.StatusNotFound, get(signKeptToken(t, strings.ToUpper(keptSourceServer), true)))
}

func TestIsTruthyQuery(t *testing.T) {
	for _, v := range []string{"1", "true", "TRUE", "yes", "on"} {
		require.True(t, isTruthyQuery(v), v)
	}
	for _, v := range []string{"", "0", "false", "no", "maybe"} {
		require.False(t, isTruthyQuery(v), v)
	}
}
