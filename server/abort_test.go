package server

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"emperror.dev/errors"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server/backup"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

type abortTestClient struct {
	remote.Client
	mu       sync.Mutex
	statuses map[string]bool
}

func (c *abortTestClient) SetBackupStatus(_ context.Context, id string, data remote.BackupRequest) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.statuses == nil {
		c.statuses = map[string]bool{}
	}
	c.statuses[id] = data.Successful
	return nil
}

// blockingBackup blocks in Generate until its context is canceled or release
// is closed.
type blockingBackup struct {
	backup.BackupInterface
	id      string
	started chan struct{}
	release chan struct{}
	removed atomic.Bool
}

func (b *blockingBackup) Identifier() string                    { return b.id }
func (b *blockingBackup) Ignored() string                       { return "" }
func (b *blockingBackup) WithLogContext(map[string]interface{}) {}
func (b *blockingBackup) Remove() error                         { b.removed.Store(true); return nil }
func (b *blockingBackup) Generate(ctx context.Context, _ *filesystem.Filesystem, _ string) (*backup.ArchiveDetails, error) {
	close(b.started)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-b.release:
		return &backup.ArchiveDetails{Checksum: "abc", ChecksumType: "sha1", Size: 1}, nil
	}
}

func newAbortTestServer(t *testing.T) (*Server, *abortTestClient) {
	t.Helper()
	s, _, _ := newRestoreTestServer(t)
	c := &abortTestClient{}
	s.client = c
	return s, c
}

func TestAbortBackupWhileRunning(t *testing.T) {
	s, client := newAbortTestServer(t)
	b := &blockingBackup{id: "b1", started: make(chan struct{}), release: make(chan struct{})}

	require.False(t, s.AbortBackup("b1"))
	done := make(chan error, 1)
	go func() { done <- s.Backup(b) }()
	<-b.started
	require.True(t, s.IsBackupRunning("b1"))
	require.True(t, s.AbortBackup("b1"))
	require.False(t, s.AbortBackup("b1"), "a second abort finds nothing running")

	select {
	case err := <-done:
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrBackupAborted), err.Error())
	case <-time.After(5 * time.Second):
		t.Fatal("backup did not stop after abort")
	}
	require.True(t, b.removed.Load())
	require.False(t, s.IsBackupRunning("b1"))
	client.mu.Lock()
	successful, notified := client.statuses["b1"]
	client.mu.Unlock()
	require.True(t, notified)
	require.False(t, successful)
}

func TestBackupCompletesWithoutAbort(t *testing.T) {
	s, client := newAbortTestServer(t)
	b := &blockingBackup{id: "b2", started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- s.Backup(b) }()
	<-b.started
	close(b.release)
	require.NoError(t, <-done)
	require.False(t, b.removed.Load())
	require.False(t, s.AbortBackup("b2"))
	client.mu.Lock()
	require.True(t, client.statuses["b2"])
	client.mu.Unlock()
}

func TestAbortRegistryConcurrent(t *testing.T) {
	var r abortRegistry
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		id := string(rune('a' + i%26))
		go func() {
			defer wg.Done()
			ctx, e := r.startBackup(context.Background(), id)
			r.abortBackup(id)
			_ = ctx.Err()
			r.finishBackup(id, e)
		}()
		go func() {
			defer wg.Done()
			ctx, e := r.startInstall(context.Background())
			r.abortInstall()
			_ = ctx.Err()
			r.installAborted(e)
			r.finishInstall(e)
		}()
	}
	wg.Wait()
	require.False(t, r.abortInstall())
}

func TestAbortRegistryInstall(t *testing.T) {
	var r abortRegistry
	require.False(t, r.abortInstall())
	ctx, e := r.startInstall(context.Background())
	require.False(t, r.installAborted(e))
	require.True(t, r.abortInstall())
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.True(t, r.installAborted(e))
	require.True(t, r.finishInstall(e))

	// A finished installation can no longer be aborted, and finishing an old
	// entry does not clear a newer one.
	_, e1 := r.startInstall(context.Background())
	_, e2 := r.startInstall(context.Background())
	require.False(t, r.finishInstall(e1))
	require.True(t, r.abortInstall())
	require.True(t, r.finishInstall(e2))
}

func TestAbortInstallWhenNotInstalling(t *testing.T) {
	s, _ := newAbortTestServer(t)
	require.False(t, s.AbortInstall())
	// Even with a registered context, nothing is aborted unless the server is
	// marked as installing.
	_, e := s.aborts.startInstall(context.Background())
	require.False(t, s.AbortInstall())
	require.True(t, s.StartInstalling())
	require.True(t, s.AbortInstall())
	require.True(t, s.aborts.finishInstall(e))
	s.installing.Store(false)
}
