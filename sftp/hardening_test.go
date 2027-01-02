package sftp

import (
	"io"
	"net"
	"os"
	"strconv"
	"testing"

	"github.com/apex/log"
	pkgsftp "github.com/pkg/sftp"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/server"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

// Listings that the client has closed do not count towards the limit.
func TestClosedDirectoryListingsReleaseTheirSlot(t *testing.T) {
	h := newListingHandler(t)
	server, client := net.Pipe()
	rs := pkgsftp.NewRequestServer(server, h.Handlers())
	go func() { _ = rs.Serve() }()
	defer rs.Close()
	c, err := pkgsftp.NewClientPipe(client, client)
	require.NoError(t, err)
	defer c.Close()

	for i := 0; i < maxOpenDirs*2; i++ {
		_, err := c.ReadDir("/")
		require.NoError(t, err)
	}
	require.Zero(t, h.openDirs.Load())
}

func newListingHandler(t *testing.T) *Handler {
	t.Helper()
	setSessionTestConfig(t)
	fsys, err := filesystem.New(t.TempDir(), 0, nil)
	require.NoError(t, err)
	srv, err := server.New(nil)
	require.NoError(t, err)
	return &Handler{server: srv, fs: fsys, permissions: []string{"*"}, events: &eventHandler{}, logger: log.WithField("subsystem", "sftp")}
}

func TestOpenDirectoryListingsHoldASlot(t *testing.T) {
	h := newListingHandler(t)

	var first pkgsftp.ListerAt
	for i := 0; i < maxOpenDirs; i++ {
		l, err := h.Filelist(&pkgsftp.Request{Method: "List", Filepath: "/"})
		require.NoError(t, err)
		if first == nil {
			first = l
		}
	}
	_, err := h.Filelist(&pkgsftp.Request{Method: "List", Filepath: "/"})
	require.Error(t, err)
	require.NoError(t, first.(io.Closer).Close())
	_, err = h.Filelist(&pkgsftp.Request{Method: "List", Filepath: "/"})
	require.NoError(t, err)
}

func TestListAtNegativeOffset(t *testing.T) {
	n, err := ListerAt(make([]os.FileInfo, 1)).ListAt(make([]os.FileInfo, 1), -1)
	require.Zero(t, n)
	require.ErrorIs(t, err, io.EOF)
}

func TestRepeatedWritesAreLoggedOnce(t *testing.T) {
	eh := &eventHandler{}
	a := FileAction{Entity: "/a"}
	first := eh.isRepeatedWrite(server.ActivitySftpWrite, a)
	minute := eh.minute
	second := eh.isRepeatedWrite(server.ActivitySftpWrite, a)
	if eh.minute.Equal(minute) {
		require.False(t, first)
		require.True(t, second)
	}
	require.False(t, eh.isRepeatedWrite(server.ActivitySftpCreate, a), "another event")
	require.False(t, eh.isRepeatedWrite(server.ActivitySftpWrite, FileAction{Entity: "/b"}))
	for range 2 {
		require.False(t, eh.isRepeatedWrite(server.ActivitySftpDelete, a), "only writes are merged")
	}

	for i := 0; i < maxRememberedWrites*2; i++ {
		eh.isRepeatedWrite(server.ActivitySftpWrite, FileAction{Entity: strconv.Itoa(i)})
	}
	require.LessOrEqual(t, len(eh.writes), maxRememberedWrites)
}
