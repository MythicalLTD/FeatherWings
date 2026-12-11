package filesystem

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
)

func newSelectionFs(t *testing.T, denylist []string, files ...string) *Filesystem {
	t.Helper()
	config.Set(&config.Configuration{AuthenticationToken: "abc", System: config.SystemConfiguration{RootDirectory: "/server", DiskCheckInterval: 150}})
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for _, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f))
		if f[len(f)-1] == '/' {
			require.NoError(t, os.MkdirAll(p, 0o755))
			continue
		}
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte("x"), 0o644))
	}
	fs, err := New(root, 0, denylist)
	require.NoError(t, err)
	return fs
}

func TestSelectBackupEntriesNoIgnore(t *testing.T) {
	fs := newSelectionFs(t, nil, "a.txt", "dir/b.txt", "empty/")
	sel, err := fs.SelectBackupEntries(context.Background(), "")
	require.NoError(t, err)
	require.Empty(t, sel.Excluded)
	require.Equal(t, 3, sel.Files)
}

func TestSelectBackupEntriesCollapsesDirectories(t *testing.T) {
	fs := newSelectionFs(t, nil, "keep.txt", "logs/a.log", "logs/old/b.log", "cache/x/y.bin", "cache/z.bin", "world/level.dat", "world/tmp.log")
	sel, err := fs.SelectBackupEntries(context.Background(), "*.log\ncache/\n")
	require.NoError(t, err)
	// logs keeps nothing so it collapses, world keeps level.dat so only the file is listed.
	require.Equal(t, []string{"cache/", "logs/", "world/tmp.log"}, sel.Excluded)
	require.Equal(t, 2, sel.Files)
}

func TestSelectBackupEntriesNegation(t *testing.T) {
	fs := newSelectionFs(t, nil, "logs/a.log", "logs/keep.log", "logs/sub/c.log")
	sel, err := fs.SelectBackupEntries(context.Background(), "logs/*\n!logs/keep.log\n")
	require.NoError(t, err)
	require.Equal(t, []string{"logs/a.log", "logs/sub/"}, sel.Excluded)
	require.Equal(t, 1, sel.Files)
}

func TestSelectBackupEntriesDenylist(t *testing.T) {
	fs := newSelectionFs(t, []string{"/plugins/secret.yml", "/vault/"}, "plugins/secret.yml", "plugins/ok.yml", "vault/a/b.txt", "server.properties")
	sel, err := fs.SelectBackupEntries(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, []string{"plugins/secret.yml", "vault/"}, sel.Excluded)
	require.Equal(t, 2, sel.Files)
}

func TestSelectBackupEntriesEmptyDirectories(t *testing.T) {
	fs := newSelectionFs(t, nil, "empty/", "tmp/", "nested/inner/")
	sel, err := fs.SelectBackupEntries(context.Background(), "tmp/\n")
	require.NoError(t, err)
	require.Equal(t, []string{"tmp/"}, sel.Excluded)
	require.Equal(t, 2, sel.Files)
}

func TestSelectBackupEntriesDoesNotFollowSymlinks(t *testing.T) {
	fs := newSelectionFs(t, nil, "a.txt")
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "o.log"), []byte("o"), 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(fs.Path(), "link")))
	sel, err := fs.SelectBackupEntries(context.Background(), "*.log\n")
	require.NoError(t, err)
	require.Empty(t, sel.Excluded)
	require.Equal(t, 2, sel.Files)
}

func TestSelectBackupEntriesCanceled(t *testing.T) {
	fs := newSelectionFs(t, nil, "a.txt", "b.txt")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := fs.SelectBackupEntries(ctx, "")
	require.ErrorIs(t, err, context.Canceled)
}
