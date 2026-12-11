package router

import (
	"context"
	"io"
	"net/http"
	"os"

	"emperror.dev/errors"
	"github.com/gin-gonic/gin"
	"github.com/klauspost/pgzip"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server/backup"
)

// snapshotBackup is a backup stored in a restic or kopia repository.
type snapshotBackup interface {
	backup.BackupInterface
	backup.Exporter
}

func isSnapshotAdapter(a backup.AdapterType) bool {
	return a == backup.ResticAdapter || a == backup.KopiaAdapter
}

// locateSnapshotBackup finds the snapshot of a backup in the repository of the
// given adapter. The error wraps os.ErrNotExist when there is none.
func locateSnapshotBackup(ctx context.Context, adapter backup.AdapterType, client remote.Client, backupUUID, serverID string) (snapshotBackup, error) {
	switch adapter {
	case backup.ResticAdapter:
		if !config.Get().System.Backups.Restic.Enabled {
			return nil, errors.New("router/backups: the restic adapter is not enabled on this node")
		}
		return backup.LocateRestic(ctx, client, backupUUID, serverID)
	case backup.KopiaAdapter:
		if !config.Get().System.Backups.Kopia.Enabled {
			return nil, errors.New("router/backups: the kopia adapter is not enabled on this node")
		}
		return backup.LocateKopia(ctx, client, backupUUID, serverID)
	}
	return nil, errors.New("router/backups: provided adapter is not a snapshot adapter: " + string(adapter))
}

// findSnapshotBackup looks for the backup in every enabled snapshot adapter.
// It returns nil without an error when no adapter holds it.
func findSnapshotBackup(ctx context.Context, client remote.Client, backupUUID, serverID string) (snapshotBackup, error) {
	for _, a := range []backup.AdapterType{backup.ResticAdapter, backup.KopiaAdapter} {
		if (a == backup.ResticAdapter && !config.Get().System.Backups.Restic.Enabled) ||
			(a == backup.KopiaAdapter && !config.Get().System.Backups.Kopia.Enabled) {
			continue
		}
		b, err := locateSnapshotBackup(ctx, a, client, backupUUID, serverID)
		if err == nil {
			return b, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return nil, nil
}

// removeSnapshotBackup removes the backup from every enabled snapshot adapter
// that holds it and reports whether one did.
func removeSnapshotBackup(ctx context.Context, client remote.Client, backupUUID, serverID string) (bool, error) {
	found := false
	for _, a := range []backup.AdapterType{backup.ResticAdapter, backup.KopiaAdapter} {
		if (a == backup.ResticAdapter && !config.Get().System.Backups.Restic.Enabled) ||
			(a == backup.KopiaAdapter && !config.Get().System.Backups.Kopia.Enabled) {
			continue
		}
		b, err := locateSnapshotBackup(ctx, a, client, backupUUID, serverID)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return found, err
		}
		if err := b.Remove(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return found, err
		}
		found = true
	}
	return found, nil
}

// serveSnapshotDownload streams a snapshot backup as a tar.gz archive. The
// archive is produced while it is sent, so ranges are not supported.
func serveSnapshotDownload(c *gin.Context, b snapshotBackup) {
	c.Header("Content-Type", "application/gzip")
	c.Header("Content-Disposition", "attachment; filename=\""+b.Identifier()+".tar.gz\"")
	if c.Request.Method == http.MethodHead {
		c.Status(http.StatusOK)
		return
	}
	c.Status(http.StatusOK)
	gw, _ := pgzip.NewWriterLevel(c.Writer, pgzip.BestSpeed)
	pr, pw := io.Pipe()
	go func() {
		_ = pw.CloseWithError(b.Export(c.Request.Context(), pw))
	}()
	if _, err := io.Copy(gw, pr); err != nil {
		_ = pr.CloseWithError(err)
		_ = c.Error(err)
		return
	}
	_ = gw.Close()
}
