package router

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ws "github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/router/tokens"
	"github.com/mythicalltd/featherwings/router/websocket"
)

// api sends an authenticated request for the server.
func (u *uploadTest) api(t *testing.T, method, path string, body io.Reader) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, u.url+"/api/servers/"+uploadTestServerUuid+path, body)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer test-token")
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestRequestBodiesAreLimited(t *testing.T) {
	u := newUploadTest(t, 1, 0)

	// Valid JSON, which is only refused because of its size.
	big := append(bytes.Repeat([]byte(" "), int(maxRequestBodySize)+1), `{"root":"/","files":["a"]}`...)
	status, _ := u.api(t, http.MethodPost, "/files/delete", bytes.NewReader(big))
	require.Equal(t, http.StatusRequestEntityTooLarge, status)

	// Writing a file is not limited by it.
	status, msg := u.api(t, http.MethodPost, "/files/write?file=big.txt", bytes.NewReader(big))
	require.Equal(t, http.StatusNoContent, status, msg)
	st, err := os.Stat(filepath.Join(u.root, "big.txt"))
	require.NoError(t, err)
	require.EqualValues(t, len(big), st.Size())
}

func TestFilesPerRequestAreLimited(t *testing.T) {
	u := newUploadTest(t, 1, 0)
	names := make([]string, maxFilesPerRequest+1)
	renames := make([]map[string]string, len(names))
	modes := make([]map[string]string, len(names))
	for i := range names {
		names[i] = fmt.Sprintf("f%d", i)
		renames[i] = map[string]string{"from": names[i], "to": names[i] + "x"}
		modes[i] = map[string]string{"file": names[i], "mode": "644"}
	}
	for _, tt := range []struct {
		method, path string
		files        any
	}{
		{http.MethodPost, "/files/delete", names},
		{http.MethodPost, "/files/compress", names},
		{http.MethodPut, "/files/rename", renames},
		{http.MethodPost, "/files/chmod", modes},
	} {
		b, err := json.Marshal(map[string]any{"root": "/", "files": tt.files})
		require.NoError(t, err)
		status, msg := u.api(t, tt.method, tt.path, bytes.NewReader(b))
		require.Equal(t, http.StatusUnprocessableEntity, status, tt.path)
		require.Contains(t, msg, "Too many files", tt.path)
	}

	// More files than are handled at the same time.
	for _, n := range names[:100] {
		require.NoError(t, os.WriteFile(filepath.Join(u.root, n), nil, 0o644))
	}
	b, err := json.Marshal(map[string]any{"root": "/", "files": names[:100]})
	require.NoError(t, err)
	status, msg := u.api(t, http.MethodPost, "/files/delete", bytes.NewReader(b))
	require.Equal(t, http.StatusNoContent, status, msg)
	left, err := filepath.Glob(filepath.Join(u.root, "f*"))
	require.NoError(t, err)
	require.Empty(t, left)
}

// slowUpload starts an upload that has sent part of a file, and returns a
// function that sends a bit more and one that returns the response status.
func (u *uploadTest) slowUpload(t *testing.T) (func() error, func() int) {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	mw := multipart.NewWriter(pw)
	req, err := http.NewRequest(http.MethodPost, u.url+"/upload/file?directory=/&token="+url.QueryEscape(u.token(t)), pr)
	require.NoError(t, err)
	req.Header.Set("Content-Type", mw.FormDataContentType())

	status := make(chan int, 1)
	go func() {
		res, err := http.DefaultClient.Do(req)
		_ = pr.CloseWithError(io.ErrClosedPipe)
		if err != nil {
			status <- 0
			return
		}
		_ = res.Body.Close()
		status <- res.StatusCode
	}()

	part, err := mw.CreateFormFile("files", "slow.bin")
	require.NoError(t, err)
	send := func() error {
		_, err := part.Write(make([]byte, 64<<10))
		return err
	}
	require.NoError(t, send())
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(u.root, "slow.bin"))
		return err == nil
	}, 5*time.Second, 5*time.Millisecond, "the upload did not start")

	return send, func() int {
		select {
		case s := <-status:
			return s
		case <-time.After(10 * time.Second):
			t.Fatal("the upload is still running")
			return 0
		}
	}
}

func (u *uploadTest) requireNoPartialFile(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(u.root, "slow.bin"))
		return os.IsNotExist(err)
	}, 5*time.Second, 5*time.Millisecond, "the partial file was kept")
}

func TestUploadStopsWhenAccessIsRevoked(t *testing.T) {
	for name, revoke := range map[string]func(u *uploadTest){
		"token": func(*uploadTest) {
			// Tokens in these tests are issued slightly in the future.
			time.Sleep(3 * time.Second)
			tokens.DenyForServer(uploadTestServerUuid, "cccccccc-cccc-4ccc-8ccc-cccccccccccc")
		},
		"transfer": func(u *uploadTest) { u.srv.SetTransferring(true) },
		"deleted":  func(u *uploadTest) { u.srv.CtxCancel() },
	} {
		t.Run(name, func(t *testing.T) {
			u := newUploadTest(t, 100, 0)
			send, status := u.slowUpload(t)
			revoke(u)
			for i := 0; i < 100 && send() == nil; i++ {
				time.Sleep(time.Millisecond)
			}
			// The connection may be closed before the response is read.
			require.Contains(t, []int{0, http.StatusForbidden}, status())
			u.requireNoPartialFile(t)
		})
	}
}

func TestUploadStopsWhenNoDataArrives(t *testing.T) {
	previous := uploadIdleTimeout
	uploadIdleTimeout = 300 * time.Millisecond
	t.Cleanup(func() { uploadIdleTimeout = previous })

	u := newUploadTest(t, 100, 0)
	send, status := u.slowUpload(t)
	// Slow, but never idle for too long.
	for range 10 {
		time.Sleep(60 * time.Millisecond)
		require.NoError(t, send())
	}
	require.NotEqual(t, http.StatusNoContent, status())
	u.requireNoPartialFile(t)
}

func TestUploadRefusedWhileServerIsUnavailable(t *testing.T) {
	u := newUploadTest(t, 1, 0)
	u.srv.SetRestoring(true)
	status, _ := u.upload(t, map[string][]byte{"a.txt": []byte("a")})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, http.StatusForbidden, u.putChunk(t, "unavailable-0001", "a.txt", 1, 0, []byte("a")).status)

	u.srv.SetRestoring(false)
	status, _ = u.upload(t, map[string][]byte{"a.txt": []byte("a")})
	require.Equal(t, http.StatusNoContent, status)
}

// A message over the limit is skipped, and the connection still works after it.
func TestReadWebsocketMessageLimit(t *testing.T) {
	type result struct {
		n   int
		err error
	}
	results := make(chan result, 2)
	srv := newRawWebsocketServer(t, func(conn *ws.Conn) {
		for range 2 {
			_, p, err := readWebsocketMessage(conn, 100)
			results <- result{len(p), err}
		}
	})
	conn, _, err := ws.DefaultDialer.Dial(srv, nil)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.WriteMessage(ws.TextMessage, make([]byte, 1<<20)))
	require.NoError(t, conn.WriteJSON(websocket.Message{Event: "x"}))

	first, second := <-results, <-results
	require.NoError(t, first.err)
	require.Equal(t, 101, first.n)
	require.NoError(t, second.err)
	require.Less(t, second.n, 100)
}

func newRawWebsocketServer(t *testing.T, fn func(conn *ws.Conn)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&ws.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		fn(conn)
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}
