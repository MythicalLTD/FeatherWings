package filesystem

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/internal/ufs"
)

// Files cannot be hidden from the disk limit in deeply nested directories, and
// everything works again once those are deleted.
func TestDeepDirectoriesCountAsOverTheLimit(t *testing.T) {
	fs, rfs := NewFs()
	root := filepath.Join(rfs.root, "server")
	fs.diskCheckInterval = time.Minute
	fs.SetDiskLimit(1 << 20)
	require.NoError(t, os.WriteFile(filepath.Join(root, "z.txt"), make([]byte, 100), 0o644))
	require.NoError(t, os.MkdirAll(root+strings.Repeat("/d", 300), 0o755))

	size, err := fs.DirectorySize("/")
	require.ErrorIs(t, err, ufs.ErrWalkTooDeep)
	require.EqualValues(t, 100, size, "the other files are still counted")

	_, err = fs.updateCachedDiskUsage()
	require.Error(t, err)
	require.False(t, fs.HasSpaceAvailable(true))
	require.Error(t, (&Archive{Filesystem: fs}).Stream(context.Background(), io.Discard))
	require.NoError(t, fs.Chown("/"))

	require.NoError(t, fs.Delete("/d"))
	_, err = fs.updateCachedDiskUsage()
	require.NoError(t, err)
	require.EqualValues(t, 100, fs.CachedUsage())
	require.True(t, fs.HasSpaceAvailable(true))
}
