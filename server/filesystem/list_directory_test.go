package filesystem

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestListDirectoryHidesDenylistedNames(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "open.txt"), []byte("ok"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "secret.txt"), []byte("no"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(root, "hidden"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "hidden", "a.txt"), []byte("no"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(root, "visible"), 0o755))

	fs, err := New(root, 0, []string{"secret.txt", "hidden/"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = fs.UnixFS().Close() })

	stats, err := fs.ListDirectory(".", false)
	require.NoError(t, err)
	names := make([]string, len(stats))
	for i, st := range stats {
		names[i] = st.Name()
	}
	require.ElementsMatch(t, []string{"open.txt", "visible"}, names)
	require.NotContains(t, names, "secret.txt")
	require.NotContains(t, names, "hidden")
}
