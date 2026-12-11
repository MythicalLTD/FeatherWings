package router

import (
	"archive/tar"
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
	"github.com/klauspost/pgzip"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/router/tokens"
)

const userIgnoreTestUser = "7a1f2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"

func signUserFileToken(t *testing.T, filePath string, ignored []string, iat time.Time) string {
	t.Helper()
	payload := tokens.FilePayload{
		Payload: jwt.Payload{
			IssuedAt:       jwt.NumericDate(iat),
			ExpirationTime: jwt.NumericDate(time.Now().Add(time.Hour)),
		},
		FilePath:     filePath,
		ServerUuid:   denylistTestServerUuid,
		UserUuid:     userIgnoreTestUser,
		UniqueId:     "unique",
		IgnoredFiles: ignored,
		Scoped:       tokens.Scoped{Scope: string(tokens.FileDownload)},
	}
	b, err := jwt.Sign(payload, config.GetJwtAlgorithm())
	require.NoError(t, err)
	return string(b)
}

func TestDownloadsHonourUserIgnoredFiles(t *testing.T) {
	d := newDenylistRouterTest(t)
	iat := time.Now().Add(2 * time.Second)

	get := func(p string) *http.Response {
		r, err := http.Get(d.url + p)
		require.NoError(t, err)
		return r
	}

	r := get("/download/file?token=" + signUserFileToken(t, "/plain/a.txt", []string{"plain/*.txt"}, iat))
	r.Body.Close()
	require.Equal(t, http.StatusForbidden, r.StatusCode)

	r = get("/download/file?token=" + signUserFileToken(t, "/plain/a.txt", []string{"*.env"}, iat))
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	require.Equal(t, http.StatusOK, r.StatusCode)
	require.Equal(t, "a", string(body))

	r = get("/download/directory?token=" + signUserFileToken(t, "/plain/sub", []string{"plain/"}, iat))
	r.Body.Close()
	require.Equal(t, http.StatusForbidden, r.StatusCode)

	r = get("/download/directory?archive_format=tar&token=" + signUserFileToken(t, "/plain", []string{"b.txt"}, iat))
	require.Equal(t, http.StatusOK, r.StatusCode)
	tr := tar.NewReader(r.Body)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		names = append(names, h.Name)
	}
	r.Body.Close()
	sort.Strings(names)
	require.Equal(t, []string{"a.txt", "sub/"}, names)
}

func TestPushedIgnoredFilesReplaceOlderTokens(t *testing.T) {
	d := newDenylistRouterTest(t)
	t.Cleanup(func() { tokens.ClearPushedPermissions(denylistTestServerUuid, userIgnoreTestUser) })

	// JWT times have a resolution of one second and tokens from before Wings
	// booted are refused, so wait until a token issued now is valid.
	time.Sleep(1100 * time.Millisecond)
	old := signUserFileToken(t, "/plain/a.txt", nil, time.Now())
	status, body := d.do(t, http.MethodPost, d.api("/ws/permissions"), map[string]any{
		"user_permissions": []map[string]any{{
			"user":          userIgnoreTestUser,
			"permissions":   []string{"websocket.connect", "file.read-content"},
			"ignored_files": []string{"plain/a.txt"},
		}},
	})
	require.Equal(t, http.StatusOK, status, string(body))

	r, err := http.Get(d.url + "/download/file?token=" + old)
	require.NoError(t, err)
	r.Body.Close()
	require.Equal(t, http.StatusForbidden, r.StatusCode)

	// A token issued after the push carries its own patterns.
	fresh := signUserFileToken(t, "/plain/a.txt", nil, time.Now().Add(2*time.Second))
	r, err = http.Get(d.url + "/download/file?token=" + fresh)
	require.NoError(t, err)
	r.Body.Close()
	require.Equal(t, http.StatusOK, r.StatusCode)
}

func TestUploadHonoursUserIgnoredFiles(t *testing.T) {
	d := newDenylistRouterTest(t)
	sign := func(ignored []string) string {
		payload := tokens.UploadPayload{
			Payload: jwt.Payload{
				IssuedAt:       jwt.NumericDate(time.Now().Add(2 * time.Second)),
				ExpirationTime: jwt.NumericDate(time.Now().Add(time.Hour)),
			},
			ServerUuid:   denylistTestServerUuid,
			UserUuid:     userIgnoreTestUser,
			UniqueId:     "u-" + time.Now().Format(time.RFC3339Nano),
			IgnoredFiles: ignored,
			Scoped:       tokens.Scoped{Scope: string(tokens.FileUpload)},
		}
		b, err := jwt.Sign(payload, config.GetJwtAlgorithm())
		require.NoError(t, err)
		return string(b)
	}
	upload := func(token, dir, name string) int {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("files", name)
		require.NoError(t, err)
		_, _ = fw.Write([]byte("data"))
		require.NoError(t, mw.Close())
		req, err := http.NewRequest(http.MethodPost, d.url+"/upload/file?directory="+dir+"&token="+token, &buf)
		require.NoError(t, err)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		res.Body.Close()
		return res.StatusCode
	}

	require.Equal(t, http.StatusForbidden, upload(sign([]string{"*.env"}), "/plain", ".env"))
	require.NoFileExists(t, filepath.Join(d.root, "plain/.env"))
	require.Equal(t, http.StatusForbidden, upload(sign([]string{"plain/"}), "/plain", "x.txt"))
	require.NoFileExists(t, filepath.Join(d.root, "plain/x.txt"))
	require.Equal(t, http.StatusNoContent, upload(sign([]string{"*.env"}), "/plain", "ok.txt"))
	require.FileExists(t, filepath.Join(d.root, "plain/ok.txt"))
}

func TestCompressHonoursIgnoredFilesInBody(t *testing.T) {
	d := newDenylistRouterTest(t)
	fg := true
	status, body := d.do(t, http.MethodPost, d.api("/files/compress"), map[string]any{
		"root": "/", "files": []string{"plain"}, "name": "arch", "extension": "tar.gz",
		"foreground": fg, "ignored_files": []string{"plain/sub/"},
	})
	require.Equal(t, http.StatusOK, status, string(body))
	names := readTarGzNames(t, filepath.Join(d.root, "arch.tar.gz"))
	require.Contains(t, names, "plain/a.txt")
	for _, n := range names {
		require.NotContains(t, n, "sub")
	}

	status, _ = d.do(t, http.MethodPost, d.api("/files/compress"), map[string]any{
		"root": "/plain", "files": []string{"a.txt"}, "foreground": fg, "ignored_files": []string{"plain"},
	})
	require.Equal(t, http.StatusForbidden, status)

	status, _ = d.do(t, http.MethodPost, d.api("/files/decompress"), map[string]any{
		"root": "/", "file": "arch.tar.gz", "foreground": fg, "ignored_files": []string{"*.tar.gz"},
	})
	require.Equal(t, http.StatusForbidden, status)
}

func readTarGzNames(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	gz, err := pgzip.NewReader(bytes.NewReader(b))
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		names = append(names, h.Name)
	}
	return names
}
