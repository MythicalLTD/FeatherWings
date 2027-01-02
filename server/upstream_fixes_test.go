package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	dockerclient "github.com/docker/docker/client"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/remote"
)

type failingStatusClient struct{ remote.Client }

var errPanelDown = errors.New("panel is down")

func (failingStatusClient) SetBackupStatus(context.Context, string, remote.BackupRequest) error {
	return errPanelDown
}

// A backup the Panel could not be told about is removed, so it did not succeed.
func TestBackupFailsWhenPanelCannotBeNotified(t *testing.T) {
	s, _ := newAbortTestServer(t)
	s.client = failingStatusClient{}
	b := &blockingBackup{id: "b3", started: make(chan struct{}), release: make(chan struct{})}
	close(b.release)

	require.ErrorIs(t, s.Backup(b), errPanelDown)
	require.True(t, b.removed.Load())
}

// The installer container is removed after the server was deleted, which cancels
// the server's context.
func TestRemoveContainerAfterServerIsDeleted(t *testing.T) {
	var removed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "_installer") {
			removed.Store(true)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	p := newInstallerTestProcess(t, &fakeInstallerDocker{})
	c, err := dockerclient.NewClientWithOpts(dockerclient.WithHost(strings.Replace(srv.URL, "http://", "tcp://", 1)))
	require.NoError(t, err)
	defer c.Close()
	p.client = c
	p.Server.CtxCancel()

	require.NoError(t, p.RemoveContainer())
	require.True(t, removed.Load())
}

// The last known disk usage is kept when the quota cannot be read.
func TestProcKeepsDiskUsageWhenQuotaLookupFails(t *testing.T) {
	s, _ := newAbortTestServer(t)
	config.Update(func(c *config.Configuration) { c.System.Quotas.Enabled = true })
	previous := getQuota
	t.Cleanup(func() { getQuota = previous })

	getQuota = func(string) (int64, error) { return 1234, nil }
	require.EqualValues(t, 1234, s.Proc().Disk)
	getQuota = func(string) (int64, error) { return -1, errors.New("lookup failed") }
	require.EqualValues(t, 1234, s.Proc().Disk)
}
