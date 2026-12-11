package schedules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

func newFilesTarget(t *testing.T) (*fakeTarget, string) {
	t.Helper()
	cfg := &config.Configuration{AuthenticationToken: "abc", System: config.SystemConfiguration{RootDirectory: t.TempDir(), DiskCheckInterval: 150}}
	cfg.System.User.Uid = os.Getuid()
	cfg.System.User.Gid = os.Getgid()
	config.Set(cfg)
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for name, content := range map[string]string{
		"server.properties":  "motd=Old MOTD\nmax-players=20\n",
		"plugins/secret.yml": "token: abc",
		"vault/key.txt":      "k",
		"logs/a.log":         "a",
		"logs/b.log":         "b",
		"world/level.dat":    "level",
	} {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	fs, err := filesystem.New(root, 0, []string{"/plugins/secret.yml", "/vault/"})
	require.NoError(t, err)
	ft := newFakeTarget()
	ft.files = FilesystemOps{FS: fs}
	return ft, root
}

func readFile(t *testing.T, root, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, name))
	require.NoError(t, err)
	return string(b)
}

func TestFileSteps(t *testing.T) {
	ft, root := newFilesTarget(t)
	rec, _ := runOnce(t, ft, `[
		{"type":"file_write","payload":{"path":"notes/run.txt","content":"run by {{schedule_name}}\n"}},
		{"type":"file_write","payload":{"path":"notes/run.txt","content":"again\n","mode":"append"}},
		{"type":"file_copy","payload":{"source":"server.properties","destination":"backup","name":"server.properties.bak"}},
		{"type":"file_patch","payload":{"path":"server.properties","mode":"regex","search":"max-players=\\d+","replace":"max-players=50"}},
		{"type":"file_patch","payload":{"path":"server.properties","search":"Old","replace":"New"}},
		{"type":"command","payload":{"command":"replacements={{patch_replacements}}"}},
		{"type":"file_compress","payload":{"root":"/","files":["world"],"name":"world-{{date}}","extension":"tar.gz"}},
		{"type":"command","payload":{"command":"archive={{archive_name}}"}},
		{"type":"file_delete","payload":{"paths":["logs/a.log"]}},
		{"type":"file_delete","payload":{"paths":["logs/b.log"],"use_trash":true}}
	]`)
	require.Equal(t, StatusSuccess, rec.Status, rec.Error)
	require.Equal(t, "run by test\nagain\n", readFile(t, root, "notes/run.txt"))
	require.Equal(t, "motd=Old MOTD\nmax-players=20\n", readFile(t, root, "backup/server.properties.bak"))
	require.Equal(t, "motd=New MOTD\nmax-players=50\n", readFile(t, root, "server.properties"))
	require.Equal(t, "replacements=1", ft.commands[0])
	require.True(t, strings.HasPrefix(ft.commands[1], "archive=/world-"), ft.commands[1])
	require.FileExists(t, filepath.Join(root, strings.TrimPrefix(ft.commands[1], "archive=")))
	require.NoFileExists(t, filepath.Join(root, "logs/a.log"))
	require.NoFileExists(t, filepath.Join(root, "logs/b.log"))
}

func TestFileStepsRespectDenylist(t *testing.T) {
	for name, js := range map[string]string{
		"write":         `[{"type":"file_write","payload":{"path":"plugins/secret.yml","content":"x"}}]`,
		"write dir":     `[{"type":"file_write","payload":{"path":"vault/new.txt","content":"x"}}]`,
		"traversal":     `[{"type":"file_write","payload":{"path":"../../plugins/secret.yml","content":"x"}}]`,
		"copy from":     `[{"type":"file_copy","payload":{"source":"plugins/secret.yml","destination":"copied.yml"}}]`,
		"copy to":       `[{"type":"file_copy","payload":{"source":"server.properties","destination":"plugins/secret.yml","overwrite":true}}]`,
		"delete":        `[{"type":"file_delete","payload":{"paths":["plugins/secret.yml"]}}]`,
		"delete dir":    `[{"type":"file_delete","payload":{"paths":["vault"]}}]`,
		"delete root":   `[{"type":"file_delete","payload":{"paths":["/"]}}]`,
		"compress":      `[{"type":"file_compress","payload":{"root":"/","files":["plugins/secret.yml"]}}]`,
		"patch":         `[{"type":"file_patch","payload":{"path":"plugins/secret.yml","search":"abc","replace":"x"}}]`,
		"no overwrite":  `[{"type":"file_copy","payload":{"source":"server.properties","destination":"world/level.dat"}}]`,
		"patch missing": `[{"type":"file_patch","payload":{"path":"server.properties","search":"nothing","replace":"x","fail_if_unchanged":true}}]`,
	} {
		ft, root := newFilesTarget(t)
		rec, _ := runOnce(t, ft, js)
		require.Equal(t, StatusFailed, rec.Status, name)
		require.Equal(t, "token: abc", readFile(t, root, "plugins/secret.yml"), name)
		require.Equal(t, "k", readFile(t, root, "vault/key.txt"), name)
		require.Equal(t, "level", readFile(t, root, "world/level.dat"), name)
		require.NoFileExists(t, filepath.Join(root, "copied.yml"), name)
	}
}

func TestFileDeleteKeepsDenylistedChildren(t *testing.T) {
	ft, root := newFilesTarget(t)
	rec, _ := runOnce(t, ft, `[{"type":"file_delete","payload":{"paths":["plugins"]}}]`)
	require.Equal(t, StatusSuccess, rec.Status, rec.Error)
	require.Equal(t, "token: abc", readFile(t, root, "plugins/secret.yml"))
}
