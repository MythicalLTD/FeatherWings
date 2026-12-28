package database

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
)

func TestInitializeUsesDurableSettings(t *testing.T) {
	config.Set(&config.Configuration{
		AuthenticationToken: "test",
		System:              config.SystemConfiguration{RootDirectory: t.TempDir()},
	})
	require.NoError(t, Initialize())
	sql, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sql.Close() })

	var mode string
	require.NoError(t, db.Raw("PRAGMA journal_mode").Scan(&mode).Error)
	require.Equal(t, "wal", mode)
	var synchronous, timeout int
	require.NoError(t, db.Raw("PRAGMA synchronous").Scan(&synchronous).Error)
	require.Equal(t, 1, synchronous)
	require.NoError(t, db.Raw("PRAGMA busy_timeout").Scan(&timeout).Error)
	require.Equal(t, 5000, timeout)
	require.FileExists(t, filepath.Join(config.Get().System.RootDirectory, "wings.db"))
}
