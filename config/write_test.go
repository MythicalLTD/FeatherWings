package config

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func requireOnlyFiles(t *testing.T, dir string, n int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, n, "a temporary file was left behind")
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yml")

	require.NoError(t, writeFileAtomic(p, []byte("one")))
	st, err := os.Stat(p)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	// An existing file keeps its mode.
	require.NoError(t, os.Chmod(p, 0o640))
	require.NoError(t, writeFileAtomic(p, []byte("two")))
	st, err = os.Stat(p)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o640), st.Mode().Perm())
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "two", string(b))
	requireOnlyFiles(t, dir, 1)
}

func TestWriteFileAtomicFollowsSymlink(t *testing.T) {
	dir, linkDir := t.TempDir(), t.TempDir()
	target, link := filepath.Join(dir, "real.yml"), filepath.Join(linkDir, "config.yml")
	require.NoError(t, os.Symlink(target, link))

	// The target does not exist at first.
	for _, content := range []string{"one", "two"} {
		require.NoError(t, writeFileAtomic(link, []byte(content)))
		st, err := os.Lstat(link)
		require.NoError(t, err)
		require.NotZero(t, st.Mode()&os.ModeSymlink, "the symlink was replaced")
		b, err := os.ReadFile(target)
		require.NoError(t, err)
		require.Equal(t, content, string(b))
	}
}

func TestWriteFileAtomicRenameErrors(t *testing.T) {
	previous := renameFile
	t.Cleanup(func() { renameFile = previous })

	for _, tt := range []struct {
		err  error
		want string
	}{{syscall.EBUSY, "new"}, {syscall.EIO, "old"}} {
		dir := t.TempDir()
		p := filepath.Join(dir, "config.yml")
		require.NoError(t, os.WriteFile(p, []byte("old"), 0o600))
		renameFile = func(string, string) error { return &os.LinkError{Op: "rename", Err: tt.err} }

		err := writeFileAtomic(p, []byte("new"))
		require.Equal(t, tt.want == "old", err != nil)
		b, rerr := os.ReadFile(p)
		require.NoError(t, rerr)
		require.Equal(t, tt.want, string(b))
		requireOnlyFiles(t, dir, 1)
	}
}

func TestConfigureTimezoneKeepsDigitsAndHyphens(t *testing.T) {
	for _, zone := range []string{"America/Port-au-Prince", "EST5EDT", "Etc/GMT+2", "Europe/Vienna"} {
		Set(&Configuration{AuthenticationToken: "test", System: SystemConfiguration{Timezone: zone}})
		require.NoError(t, ConfigureTimezone(), zone)
		require.Equal(t, zone, Get().System.Timezone)
	}
}
