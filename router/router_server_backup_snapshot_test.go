package router

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server"
)

const (
	snapshotRouterServer = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	snapshotRouterBackup = "aaaaaaaa-1111-4aaa-8aaa-aaaaaaaaaaaa"
	snapshotRouterOther  = "bbbbbbbb-2222-4bbb-8bbb-bbbbbbbbbbbb"
)

// fakeRouterRestic only knows the snapshot tagged with snapshotRouterBackup.
const fakeRouterRestic = "#!/bin/sh\n" +
	"echo \"$@\" >> \"$FAKE_DIR/args.log\"\n" +
	"case \"$1\" in\n" +
	"snapshots)\n" +
	"  case \"$*\" in *backup:" + snapshotRouterBackup + "*) [ -f \"$FAKE_DIR/forgot\" ] && { echo '[]'; exit 0; }; " +
	"echo '[{\"id\":\"snap1\",\"tags\":[\"server:" + snapshotRouterServer + "\",\"backup:" + snapshotRouterBackup + "\"]}]' ;; *) echo '[]' ;; esac\n" +
	"  exit 0 ;;\n" +
	"dump) cat \"$FAKE_DIR/dump.tar\"; exit 0 ;;\n" +
	"forget) shift; echo \"$@\" > \"$FAKE_DIR/forgot\"; exit 0 ;;\n" +
	"esac\n" +
	"echo \"unknown command $1\" >&2\nexit 2\n"

type snapshotRouterTest struct {
	*denylistRouterTest
	fake    string
	restore chan string
}

func newSnapshotRouterTest(t *testing.T) *snapshotRouterTest {
	t.Helper()
	previous := config.Get()
	t.Cleanup(func() { config.Set(previous) })

	fake := t.TempDir()
	bin := filepath.Join(fake, "restic")
	require.NoError(t, os.WriteFile(bin, []byte(fakeRouterRestic), 0o755))

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range map[string]string{
		"restored.txt":       "hello",
		"nested/deep/x.txt":  "x",
		"plugins/secret.yml": "replaced",
	} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg, ModTime: time.Now()}))
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, os.WriteFile(filepath.Join(fake, "dump.tar"), buf.Bytes(), 0o644))

	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	require.NoError(t, err)
	cfg.AuthenticationToken = "test-token"
	cfg.PanelLocation = "http://panel.test"
	cfg.System.Data = t.TempDir()
	cfg.System.TmpDirectory = t.TempDir()
	cfg.System.User.Uid = os.Getuid()
	cfg.System.User.Gid = os.Getgid()
	cfg.System.Backups.Restic = config.ResticBackups{
		Enabled: true, Binary: bin, Repository: filepath.Join(fake, "repo"), Password: "pw", Host: "featherwings",
		Env: map[string]string{"FAKE_DIR": fake},
	}
	config.Set(cfg)
	initTestDatabase(t)

	settings, err := json.Marshal(map[string]any{
		"uuid":  snapshotRouterServer,
		"build": map[string]any{"disk_space": 0},
		"egg":   map[string]any{"file_denylist": []string{"/plugins/secret.yml"}},
	})
	require.NoError(t, err)
	client := backupTestRemoteClient{restoreStatus: make(chan string, 1)}
	manager := server.NewEmptyManager(client)
	s, err := manager.InitServer(snapshotRouterServer, remote.ServerConfigurationResponse{Settings: settings, ProcessConfiguration: &remote.ProcessConfiguration{}})
	require.NoError(t, err)
	s.Environment = backupTestEnvironment{}
	t.Cleanup(s.CtxCancel)
	manager.Add(s)

	srv := httptest.NewServer(Configure(manager, client))
	t.Cleanup(srv.Close)
	root := s.Filesystem().Path()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "plugins"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "plugins/secret.yml"), []byte("original"), 0o644))
	return &snapshotRouterTest{denylistRouterTest: &denylistRouterTest{url: srv.URL, root: root}, fake: fake, restore: client.restoreStatus}
}

func TestSnapshotBackupRestoreThroughRouter(t *testing.T) {
	d := newSnapshotRouterTest(t)
	base := "/api/servers/" + snapshotRouterServer + "/backup/"

	status, body := d.do(t, http.MethodPost, base+snapshotRouterOther+"/restore", map[string]any{"adapter": "restic"})
	require.Equal(t, http.StatusNotFound, status, string(body))

	status, body = d.do(t, http.MethodPost, base+snapshotRouterBackup+"/restore", map[string]any{"adapter": "restic"})
	require.Equal(t, http.StatusAccepted, status, string(body))
	select {
	case id := <-d.restore:
		require.Equal(t, snapshotRouterBackup, id)
	case <-time.After(20 * time.Second):
		t.Fatal("restore did not finish")
	}

	b, err := os.ReadFile(filepath.Join(d.root, "restored.txt"))
	require.NoError(t, err)
	require.Equal(t, "hello", string(b))
	require.FileExists(t, filepath.Join(d.root, "nested/deep/x.txt"))
	// The denylisted file is never overwritten by a restore.
	b, err = os.ReadFile(filepath.Join(d.root, "plugins/secret.yml"))
	require.NoError(t, err)
	require.Equal(t, "original", string(b))
}

func TestSnapshotBackupDeleteThroughRouter(t *testing.T) {
	d := newSnapshotRouterTest(t)
	base := "/api/servers/" + snapshotRouterServer + "/backup/"

	status, body := d.do(t, http.MethodDelete, base+snapshotRouterBackup, nil)
	require.Less(t, status, 300, string(body))
	forgot, err := os.ReadFile(filepath.Join(d.fake, "forgot"))
	require.NoError(t, err)
	require.Contains(t, string(forgot), "snap1")

	// Once removed it is gone.
	status, _ = d.do(t, http.MethodDelete, base+snapshotRouterBackup, nil)
	require.Equal(t, http.StatusNotFound, status)
}

func TestSnapshotBackupRestoreRejectsDisabledAdapter(t *testing.T) {
	d := newSnapshotRouterTest(t)
	status, body := d.do(t, http.MethodPost, "/api/servers/"+snapshotRouterServer+"/backup/"+snapshotRouterBackup+"/restore", map[string]any{"adapter": "kopia"})
	require.GreaterOrEqual(t, status, 400, string(body))
	require.False(t, strings.Contains(string(body), "pw"))
}
