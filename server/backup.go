package server

import (
	"archive/tar"
	"github.com/mythicalltd/featherwings/internal/metrics"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/docker/docker/client"

	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server/backup"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

// Notifies the panel of a backup's state and returns an error if one is encountered
// while performing this action.
func (s *Server) notifyPanelOfBackup(uuid string, ad *backup.ArchiveDetails, successful bool) error {
	if err := s.client.SetBackupStatus(s.Context(), uuid, ad.ToRequest(successful)); err != nil {
		if !remote.IsRequestError(err) {
			s.Log().WithFields(log.Fields{
				"backup": uuid,
				"error":  err,
			}).Error("failed to notify panel of backup status due to wings error")
			return err
		}

		return errors.New(err.Error())
	}

	return nil
}

// serverwideIgnoreFiles is the preferred ignore file, followed by legacy names from
// Pelican (.pelicanignore) and Pterodactyl (.pteroignore) for migrated servers.
var serverwideIgnoreFiles = []string{
	".featherpanelignore",
	".pelicanignore",
	".pteroignore",
}

// Get all of the ignored files for a server based on its ignore file in the root.
// Prefers .featherpanelignore, then falls back to .pelicanignore / .pteroignore.
func (s *Server) getServerwideIgnoredFiles() (string, error) {
	var firstErr error
	for _, name := range serverwideIgnoreFiles {
		f, st, err := s.Filesystem().File(name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if st.Mode()&os.ModeSymlink != 0 || st.Size() > filesystem.MaxIgnoreLength {
			// Don't read a symlinked ignore file, or a file larger than the maximum list size.
			_ = f.Close()
			continue
		}
		b, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := filesystem.ValidateIgnore(string(b)); err != nil {
			return "", errors.WrapIf(err, "backup: invalid server-wide ignore file")
		}
		return string(b), nil
	}
	if firstErr != nil {
		return "", firstErr
	}
	return "", nil
}

// Backup performs a server backup and then emits the event over the server
// websocket. We let the actual backup system handle notifying the panel of the
// status, but that won't emit a websocket event.
func (s *Server) Backup(b backup.BackupInterface) (err error) {
	metrics.BackupsInProgress.Inc()
	defer metrics.BackupsInProgress.Dec()
	failed := true
	defer func() {
		if failed {
			metrics.BackupsTotal.WithLabelValues("failure").Inc()
		} else {
			metrics.BackupsTotal.WithLabelValues("success").Inc()
		}
	}()

	ignored := b.Ignored()
	if b.Ignored() == "" {
		if i, err := s.getServerwideIgnoredFiles(); err != nil {
			log.WithField("server", s.ID()).WithField("error", err).Warn("failed to get server-wide ignored files")
		} else {
			ignored = i
		}
	}

	ctx, abort := s.aborts.startBackup(s.Context(), b.Identifier())
	ad, err := b.Generate(ctx, s.Filesystem(), ignored)
	aborted := s.aborts.finishBackup(b.Identifier(), abort)
	if err == nil && aborted {
		// The abort arrived after the archive was finished; drop it so that
		// the result matches what the caller was told.
		_ = b.Remove()
		err = ErrBackupAborted
	}
	if err != nil {
		if aborted {
			_ = b.Remove()
			err = errors.Append(ErrBackupAborted, err)
			s.Log().WithField("backup", b.Identifier()).Info("backup was aborted")
		}
		if err := s.notifyPanelOfBackup(b.Identifier(), &backup.ArchiveDetails{}, false); err != nil {
			s.Log().WithFields(log.Fields{
				"backup": b.Identifier(),
				"error":  err,
			}).Warn("failed to notify panel of failed backup state")
		} else {
			s.Log().WithField("backup", b.Identifier()).Info("notified panel of failed backup state")
		}

		s.Events().Publish(BackupCompletedEvent+":"+b.Identifier(), map[string]interface{}{
			"uuid":          b.Identifier(),
			"is_successful": false,
			"is_aborted":    aborted,
			"checksum":      "",
			"checksum_type": "sha1",
			"file_size":     0,
		})

		return errors.WrapIf(err, "backup: error while generating server backup")
	}

	// Try to notify the panel about the status of this backup. If for some reason this request
	// fails, delete the archive from the daemon and return that error up the chain to the caller.
	if notifyError := s.notifyPanelOfBackup(b.Identifier(), ad, true); notifyError != nil {
		_ = b.Remove()

		s.Log().WithField("error", notifyError).Info("failed to notify panel of successful backup state")
		return errors.WrapIf(notifyError, "backup: failed to notify panel of successful backup")
	} else {
		s.Log().WithField("backup", b.Identifier()).Info("notified panel of successful backup state")
	}

	// Emit an event over the socket so we can update the backup in realtime on
	// the frontend for the server.
	s.Events().Publish(BackupCompletedEvent+":"+b.Identifier(), map[string]interface{}{
		"uuid":          b.Identifier(),
		"is_successful": true,
		"checksum":      ad.Checksum,
		"checksum_type": "sha1",
		"file_size":     ad.Size,
	})

	failed = false
	return nil
}

// RestoreBackup calls the Restore function on the provided backup. Once this
// restoration is completed an event is emitted to the websocket to notify the
// Panel that is has been completed. If truncate is set, all of the server's
// files are deleted once it has stopped, before the backup is restored.
//
// In addition to the websocket event an API call is triggered to notify the
// Panel of the new state.
func (s *Server) RestoreBackup(b backup.BackupInterface, reader io.ReadCloser, truncate bool) (err error) {
	// Local backups will not pass a reader through to this function, so check first
	// to make sure it is a valid reader before trying to close it.
	if reader != nil {
		defer reader.Close()
	}
	// Send an API call to the Panel as soon as this function is done running so that
	// the Panel is informed of the restoration status of this backup.
	defer func() {
		if rerr := s.client.SendRestorationStatus(s.Context(), b.Identifier(), s.ID(), err == nil); rerr != nil {
			s.Log().WithField("error", rerr).WithField("backup", b.Identifier()).Error("failed to notify Panel of backup restoration status")
		}
	}()

	// Don't try to restore the server until we have completely stopped the running
	// instance, otherwise you'll likely hit all types of write errors. The server
	// cannot be started again while it is being restored.
	if s.Environment.State() != environment.ProcessOfflineState {
		if err = s.Environment.WaitForStop(s.Context(), 2*time.Minute, false); err != nil {
			if !client.IsErrNotFound(err) {
				return errors.WrapIf(err, "server/backup: restore: failed to wait for container stop")
			}
		}
	}

	if truncate {
		s.Log().Info("deleting server files before restoring backup")
		if err = s.Filesystem().TruncateRootDirectory(); err != nil {
			return errors.WrapIf(err, "server/backup: restore: failed to delete server files")
		}
	}

	// Snapshot adapters (restic, kopia) skip entries on the egg denylist while
	// restoring, so a backup never overwrites a protected path.
	if rf, ok := b.(backup.RestoreFilterer); ok {
		fsys := s.Filesystem()
		rf.SetRestoreFilter(func(p string, dir bool) bool {
			if fsys.IsIgnored("/"+p) != nil {
				return false
			}
			return !dir || fsys.IsIgnored("/"+p+"/") == nil
		})
	}

	// PBS (and similar) adapters can restore an entire archive directly into the
	// server data directory without a local tar stream.
	if dr, ok := b.(backup.DirectRestorer); ok {
		s.Log().Info("starting direct restoration process for server backup")
		s.Events().Publish(DaemonMessageEvent, "(restoring): restoring from Proxmox Backup Server…")
		err = dr.RestoreDirect(s.Context(), s.Filesystem().Path())
		return errors.WithStackIf(err)
	}

	// Attempt to restore the backup to the server by running through each entry
	// in the file one at a time and writing them to the disk.
	s.Log().Debug("starting file writing process for backup restoration")
	err = b.Restore(s.Context(), reader, func(file string, info fs.FileInfo, r io.ReadCloser) error {
		defer r.Close()
		s.Events().Publish(DaemonMessageEvent, "(restoring): "+file)
		return s.restoreEntry(file, info, r)
	})

	return errors.WithStackIf(err)
}

// restoreEntry restores a single entry of a backup archive.
func (s *Server) restoreEntry(file string, info fs.FileInfo, r io.Reader) error {
	switch {
	case info.IsDir():
		return s.Filesystem().CreateDirectory(file, "/")
	case info.Mode()&fs.ModeSymlink != 0:
		h, ok := info.Sys().(*tar.Header)
		if !ok || h.Linkname == "" {
			return nil
		}
		if err := s.Filesystem().CreateDirectory(filepath.Dir(file), "/"); err != nil {
			return err
		}
		// A file or link already at this path is replaced so the restored
		// server matches the backup; a directory there is kept.
		if err := s.Filesystem().ReplaceWithSymlink(h.Linkname, file); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		return nil
	case !info.Mode().IsRegular():
		// Hard links, devices and other special files are not restored.
		return nil
	}

	// TODO: since this will be called a lot, it may be worth adding an optimized
	// Write with Chtimes method to the UnixFS that is able to re-use the
	// same dirfd and file name.
	if err := s.Filesystem().Write(file, r, info.Size(), info.Mode()); err != nil {
		return err
	}
	atime := info.ModTime()
	return s.Filesystem().Chtimes(file, atime, atime)
}
