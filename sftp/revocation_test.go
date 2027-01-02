package sftp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/mythicalltd/featherwings/server"
)

const harnessUser = "3f1c2a4e-5b6d-4e7f-8a9b-0c1d2e3f4a5b"

func newRevocationHarness(t *testing.T) (*server.Server, *ssh.Client) {
	t.Helper()
	setSessionTestConfig(t)
	srv, err := server.New(nil)
	require.NoError(t, err)
	t.Cleanup(func() { srv.Sftp().CancelAll() })
	manager := server.NewEmptyManager(nil)
	manager.Add(srv)
	return srv, dialSessionHarness(t, startSessionHarness(t, &SFTPServer{manager: manager}, srv.ID()))
}

// Revoking a user's access closes the connection, so that no new channel can be
// opened with the permissions it was authenticated with.
func TestRevokedUserCannotOpenANewChannel(t *testing.T) {
	srv, client := newRevocationHarness(t)

	sess, err := client.NewSession()
	require.NoError(t, err)
	require.NoError(t, sess.RequestSubsystem("sftp"))

	closed := make(chan struct{})
	go func() { _ = client.Wait(); close(closed) }()
	srv.Sftp().Cancel(harnessUser)

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stayed open after access was revoked")
	}
	_, err = client.NewSession()
	require.Error(t, err)
}

// Revoking another user leaves the connection open.
func TestRevokingAnotherUserKeepsTheConnection(t *testing.T) {
	srv, client := newRevocationHarness(t)
	sess, err := client.NewSession()
	require.NoError(t, err)
	defer sess.Close()

	srv.Sftp().Cancel("someone-else")
	time.Sleep(50 * time.Millisecond)

	second, err := client.NewSession()
	require.NoError(t, err)
	require.NoError(t, second.Close())
}

func TestChannelsPerConnectionAreLimited(t *testing.T) {
	_, client := newRevocationHarness(t)

	var first *ssh.Session
	for i := 0; i < maxChannelsPerConnection; i++ {
		sess, err := client.NewSession()
		require.NoError(t, err)
		if first == nil {
			first = sess
		}
	}
	_, err := client.NewSession()
	require.Error(t, err)

	// Closing one makes room again.
	require.NoError(t, first.Close())
	require.Eventually(t, func() bool {
		sess, err := client.NewSession()
		if err != nil {
			return false
		}
		_ = sess.Close()
		return true
	}, 5*time.Second, 10*time.Millisecond)
}
