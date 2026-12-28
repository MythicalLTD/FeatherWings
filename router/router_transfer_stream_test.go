package router

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apex/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/server/filesystem"
	"github.com/mythicalltd/featherwings/server/transfer"
)

// The checksum covers the whole archive, wherever the reads of the request end:
// extracting can stop before the last bytes of the gzip stream have arrived.
func TestTransferChecksumCoversLastBytes(t *testing.T) {
	initTestDatabase(t)

	// Without Docker the transfer fails after the checksum was verified, so check
	// the result of the verification itself.
	logger := log.Log.(*log.Logger)
	handler, level := logger.Handler, logger.Level
	t.Cleanup(func() { log.SetHandler(handler); log.SetLevel(level) })
	var verified atomic.Bool
	log.SetLevel(log.DebugLevel)
	log.SetHandler(log.HandlerFunc(func(e *log.Entry) error {
		if e.Message == "archive checksum verified" {
			verified.Store(true)
		}
		return nil
	}))

	// Build the archive like a source node does: how the gzip stream ends depends
	// on the library that writes it. Identifying the format reads a small archive
	// to its end, so use a larger one that does not compress.
	newTransferHarness(t, &transferTestPanel{})
	random := make([]byte, 256<<10)
	_, err := rand.Read(random)
	require.NoError(t, err)
	source, err := filesystem.New(t.TempDir(), 0, nil)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(source.Path(), "received.bin"), random, 0o644))
	var buf bytes.Buffer
	require.NoError(t, (&filesystem.Archive{Filesystem: source}).Stream(context.Background(), &buf))
	archive := buf.Bytes()
	sum := sha256.Sum256(archive)

	for tail := 1; tail <= 24; tail++ {
		h := newTransferHarness(t, &transferTestPanel{})
		config.Update(func(c *config.Configuration) { c.System.Transfers.PerformChecksumChecks = true })
		verified.Store(false)

		body, contentType := transferTestMultipart(t, archive, hex.EncodeToString(sum[:]))
		b := body.Bytes()
		split := bytes.Index(b, archive) + len(archive) - tail
		req := httptest.NewRequest(http.MethodPost, "/api/transfers",
			io.MultiReader(bytes.NewReader(b[:split]), bytes.NewReader(b[split:])))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Authorization", "Bearer "+signTransferTestToken(t, transferTestUUID))
		w := httptest.NewRecorder()
		h.router.ServeHTTP(w, req)

		assert.True(t, verified.Load(), "refused with the last %d bytes in a read of their own: %s", tail, w.Body)
	}
}

func pushTransfer(t *testing.T, target http.HandlerFunc, backups []string) error {
	t.Helper()
	initTestDatabase(t)
	h := newTransferHarness(t, &transferTestPanel{})
	s := h.seedServer()
	require.NoError(t, os.MkdirAll(s.Filesystem().Path(), 0o755))
	// Large enough that the target has to read for the archive to finish.
	f, err := os.Create(filepath.Join(s.Filesystem().Path(), "world.dat"))
	require.NoError(t, err)
	src, err := os.Open("/dev/urandom")
	require.NoError(t, err)
	_, err = io.CopyN(f, src, 8<<20)
	require.NoError(t, err)
	require.NoError(t, src.Close())
	require.NoError(t, f.Close())

	srv := httptest.NewServer(target)
	defer srv.Close()

	done := make(chan error, 1)
	go func() {
		_, err := transfer.New(context.Background(), s).PushArchiveToTarget(srv.URL, "Bearer x", backups)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(15 * time.Second):
		srv.CloseClientConnections()
		t.Fatal("the transfer hangs")
		return nil
	}
}

func readAllTarget(w http.ResponseWriter, r *http.Request) {
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		return
	}
	w.WriteHeader(http.StatusOK)
}

func TestPushArchiveSucceeds(t *testing.T) {
	require.NoError(t, pushTransfer(t, readAllTarget, nil))
}

// An error on the source node ends the transfer instead of leaving both nodes
// waiting for each other.
func TestPushArchiveReportsStreamError(t *testing.T) {
	require.ErrorContains(t, pushTransfer(t, readAllTarget, []string{"broken"}), "failed to stream backups")
}

func TestPushArchiveTargetRefuses(t *testing.T) {
	err := pushTransfer(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusConflict) }, nil)
	require.Error(t, err)
}
