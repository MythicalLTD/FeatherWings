package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

func TestFailedLocalBackupIsRemoved(t *testing.T) {
	config.Set(&config.Configuration{
		AuthenticationToken: "t",
		System:              config.SystemConfiguration{BackupDirectory: t.TempDir()},
	})
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "a.txt"), []byte("data"), 0o644))
	fsys, err := filesystem.New(root, 0, nil)
	require.NoError(t, err)

	b := NewLocal(nil, "6a3c2f6e-1b7d-4c8e-9f0a-2d4b6c8e0f12", "5b1d7c3e-8a2f-4d6b-9c0e-1f3a5b7d9e24", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = b.Generate(ctx, fsys, "")
	require.ErrorIs(t, err, context.Canceled)
	require.NoFileExists(t, b.Path())

	_, err = b.Generate(context.Background(), fsys, "")
	require.NoError(t, err)
	require.FileExists(t, b.Path())
}
