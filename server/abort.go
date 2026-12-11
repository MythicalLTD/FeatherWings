package server

import (
	"context"
	"sync"

	"emperror.dev/errors"
)

// ErrInstallAborted is returned by an installation that was aborted through
// the API.
var ErrInstallAborted = errors.New("install: installation process was aborted")

// ErrBackupAborted is returned by a backup that was aborted through the API.
var ErrBackupAborted = errors.New("backup: backup process was aborted")

// abortRegistry tracks the cancel functions of operations that may be aborted
// through the API while they run.
type abortRegistry struct {
	mu      sync.Mutex
	backups map[string]*abortEntry
	install *abortEntry
}

type abortEntry struct {
	cancel  context.CancelFunc
	aborted bool
}

// startBackup registers a cancellable context for the backup id.
func (r *abortRegistry) startBackup(parent context.Context, id string) (context.Context, *abortEntry) {
	ctx, cancel := context.WithCancel(parent)
	e := &abortEntry{cancel: cancel}
	r.mu.Lock()
	if r.backups == nil {
		r.backups = make(map[string]*abortEntry)
	}
	r.backups[id] = e
	r.mu.Unlock()
	return ctx, e
}

// finishBackup removes the backup id, if it is still registered to e, and
// reports whether the backup was aborted.
func (r *abortRegistry) finishBackup(id string, e *abortEntry) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.backups[id] == e {
		delete(r.backups, id)
	}
	e.cancel()
	return e.aborted
}

// abortBackup cancels the running backup id, returning false if it is not
// running.
func (r *abortRegistry) abortBackup(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.backups[id]
	if !ok {
		return false
	}
	e.aborted = true
	e.cancel()
	delete(r.backups, id)
	return true
}

func (r *abortRegistry) backupRunning(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.backups[id]
	return ok
}

// startInstall registers a cancellable context for the installation.
func (r *abortRegistry) startInstall(parent context.Context) (context.Context, *abortEntry) {
	ctx, cancel := context.WithCancel(parent)
	e := &abortEntry{cancel: cancel}
	r.mu.Lock()
	r.install = e
	r.mu.Unlock()
	return ctx, e
}

// finishInstall clears the installation if it is still registered to e and
// reports whether it was aborted.
func (r *abortRegistry) finishInstall(e *abortEntry) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.install == e {
		r.install = nil
	}
	e.cancel()
	return e.aborted
}

func (r *abortRegistry) abortInstall() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.install == nil {
		return false
	}
	r.install.aborted = true
	r.install.cancel()
	r.install = nil
	return true
}

func (r *abortRegistry) installAborted(e *abortEntry) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return e != nil && e.aborted
}

// AbortBackup stops the backup with the given identifier while it is being
// created. It returns false if no such backup is being created.
func (s *Server) AbortBackup(id string) bool {
	return s.aborts.abortBackup(id)
}

// IsBackupRunning reports whether the backup with the identifier is being
// created.
func (s *Server) IsBackupRunning(id string) bool {
	return s.aborts.backupRunning(id)
}

// AbortInstall stops the running installation process, removing its
// container. It returns false if the server is not installing.
func (s *Server) AbortInstall() bool {
	if !s.IsInstalling() {
		return false
	}
	return s.aborts.abortInstall()
}
