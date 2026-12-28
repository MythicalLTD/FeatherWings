package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"time"

	"github.com/mythicalltd/featherwings/config"
)

// maxTransferResponseSize is the most that is read of the target's answer.
const maxTransferResponseSize = 1 << 20

// PushArchiveToTarget POSTs the archive to the target node and returns the
// response body.
func (t *Transfer) PushArchiveToTarget(url, token string, backups []string) ([]byte, error) {
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()

	t.SendMessage("Preparing to stream server data to destination...")
	t.SetStatus(StatusProcessing)

	// Always include the configured storage pool identifier in the outgoing request headers.
	// The destination can use this information to determine if it should skip copying files when both nodes share the same storage backend.
	sp := config.Get().System.Transfers.StoragePool

	a, err := t.Archive()
	if err != nil {
		t.Error(err, "Failed to get archive for transfer.")
		return nil, errors.New("failed to get archive for transfer")
	}

	t.SendMessage("Streaming archive to destination...")

	// Send the upload progress to the websocket every 5 seconds.
	ctx2, cancel2 := context.WithCancel(ctx)
	defer cancel2()
	go func(ctx context.Context, a *Archive, tc *time.Ticker) {
		defer tc.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-tc.C:
				progress := a.Progress()
				if progress != nil {
					message := "Uploading " + progress.Progress(25)
					// We can't easily show backup count here without tracking totalBackups
					// But we're already showing individual backup progress in StreamBackups
					t.SendMessage(message)
					t.Log().Info(message)
				}
			}
		}
	}(ctx2, a, time.NewTicker(5*time.Second))

	// Create a new request using the pipe as the body.
	body, writer := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
	if err != nil {
		_ = body.Close()
		return nil, err
	}
	req.Header.Set("Authorization", token)
	if sp.Enabled && sp.PoolName != "" {
		req.Header.Set("X-Storage-Pool", sp.PoolName)
	}

	// Create a new multipart writer that writes the archive to the pipe.
	mp := multipart.NewWriter(writer)
	req.Header.Set("Content-Type", mp.FormDataContentType())

	// Create a new goroutine to write the archive to the pipe used by the
	// multipart writer.
	//
	// The channel is buffered and an error also ends the request body, so that a
	// failure here aborts the request instead of leaving both sides waiting.
	errChan := make(chan error, 1)
	stream := func() error {
		// Stream server data with its own checksum
		src, pw := io.Pipe()
		defer pw.Close()

		mainHasher := sha256.New()
		mainTee := io.TeeReader(src, mainHasher)

		dest, err := mp.CreateFormFile("archive", "archive.tar.gz")
		if err != nil {
			return errors.New("failed to create form file")
		}

		ch := make(chan error, 1)
		go func() {
			defer close(ch)
			// Unblocks the archive when the destination stops reading.
			defer src.Close()

			if _, err := io.Copy(dest, mainTee); err != nil {
				ch <- fmt.Errorf("failed to stream archive to destination: %w", err)
				return
			}

			t.Log().Debug("finished copying main archive to destination")
		}()

		// Stream server data
		if err := a.Stream(ctx, pw); err != nil {
			// The archive also fails when the copy stopped reading from it, in
			// which case the copy has the actual reason.
			_ = pw.CloseWithError(err)
			if copyErr := <-ch; copyErr != nil && !errors.Is(copyErr, err) {
				return copyErr
			}
			return fmt.Errorf("failed to stream archive to pipe: %w", err)
		}
		t.Log().Debug("finished streaming archive to pipe")

		// Close the pipe writer to ensure data gets flushed
		_ = pw.Close()

		// Wait for the copy to finish
		t.Log().Debug("waiting on main archive copy to finish")
		if err := <-ch; err != nil {
			return err
		}

		// Write main archive checksum.
		// Calagopus wings-rs expects "checksum"; FeatherWings receivers historically used
		// "checksum_archive". Send both so FW→Calagopus and FW→FW transfers work.
		checksumHex := hex.EncodeToString(mainHasher.Sum(nil))
		if err := mp.WriteField("checksum", checksumHex); err != nil {
			return errors.New("failed to stream main archive checksum")
		}
		if err := mp.WriteField("checksum_archive", checksumHex); err != nil {
			return errors.New("failed to stream main archive checksum")
		}

		// Store the UUID of the backups we want to transfer in the transfer struct
		t.BackupUUIDs = backups
		if len(t.BackupUUIDs) > 0 {
			t.SendMessage(fmt.Sprintf("Streaming %d backup files to destination...", len(t.BackupUUIDs)))
			if err := a.StreamBackups(ctx, mp); err != nil {
				return fmt.Errorf("failed to stream backups: %w", err)
			}
		} else {
			t.Log().Debug("no backups specified for transfer")
		}

		cancel2()
		t.SendMessage("Finished streaming archive and backups to destination.")

		// Stream install logs if they exist
		if err := a.StreamInstallLogs(ctx, mp); err != nil {
			return fmt.Errorf("failed to stream install logs: %w", err)
		}
		t.SendMessage("Finished streaming the install logs to destination.")

		if err := mp.Close(); err != nil {
			return fmt.Errorf("failed to close multipart writer: %w", err)
		}
		t.Log().Debug("closed multipart writer")
		return nil
	}
	go func() {
		err := stream()
		// A nil error ends the body normally.
		_ = writer.CloseWithError(err)
		errChan <- err
	}()
	// Stop the stream and wait for it, so nothing reads the server's files after
	// this function returns.
	stopStream := func() {
		cancel()
		_ = body.Close()
		<-errChan
	}

	t.Log().Debug("sending archive to destination")
	client := http.Client{Timeout: 0}
	res, err := client.Do(req)
	if err != nil {
		t.Log().Debug("error while sending archive to destination")
		canceled := ctx.Err()
		stopStream()
		if canceled != nil {
			return nil, canceled
		}
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusAccepted {
		stopStream()
		return nil, fmt.Errorf("unexpected status code from destination: %d", res.StatusCode)
	}
	t.Log().Debug("waiting for stream to complete")
	select {
	case <-ctx.Done():
		err := ctx.Err()
		stopStream()
		return nil, err
	case err2 := <-errChan:
		t.Log().Debug("stream completed")
		if err2 != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			t.Log().WithError(err2).Debug("failed to send archive to destination")
			return nil, fmt.Errorf("failed to send archive to destination: %w", err2)
		}
		t.Log().Debug("received response from destination")

		v, err := io.ReadAll(io.LimitReader(res.Body, maxTransferResponseSize))
		if err != nil {
			return nil, fmt.Errorf("failed to read response body: %w", err)
		}

		return v, nil
	}
}
