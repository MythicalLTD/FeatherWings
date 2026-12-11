package filesystem

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

func tarGzNames(t *testing.T, p string) []string {
	t.Helper()
	f, err := os.Open(p)
	require.NoError(t, err)
	defer f.Close()
	gr, err := gzip.NewReader(f)
	require.NoError(t, err)
	defer gr.Close()
	tr := tar.NewReader(gr)
	var names []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		names = append(names, hdr.Name)
	}
	sort.Strings(names)
	return names
}

func userIgnoreTestFs(t *testing.T) (*Filesystem, string) {
	t.Helper()
	fs, root := newExtraFs(t)
	for name, content := range map[string]string{
		"folder/keep.txt":        "keep",
		"folder/.env":            "A=1",
		"folder/secrets/key.pem": "k",
		"folder/sub/ok.txt":      "ok",
	} {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	return fs, root
}

func TestCompressFilesSkipsUserIgnoredEntries(t *testing.T) {
	fs, root := userIgnoreTestFs(t)
	ctx := WithUserIgnore(context.Background(), CompileUserIgnore([]string{"*.env", "folder/secrets/"}))

	_, _, err := fs.CompressFiles(ctx, "/", "out", []string{"folder"}, "tar.gz")
	require.NoError(t, err)
	names := tarGzNames(t, filepath.Join(root, "out.tar.gz"))
	require.Contains(t, names, "folder/keep.txt")
	require.Contains(t, names, "folder/sub/ok.txt")
	for _, n := range names {
		require.NotContains(t, n, ".env")
		require.NotContains(t, n, "secrets")
	}

	// Without user patterns everything is archived, as before.
	_, _, err = fs.CompressFiles(context.Background(), "/", "all", []string{"folder"}, "tar.gz")
	require.NoError(t, err)
	require.Contains(t, tarGzNames(t, filepath.Join(root, "all.tar.gz")), "folder/.env")

	// Selecting only ignored paths leaves nothing to compress.
	_, _, err = fs.CompressFiles(ctx, "/folder", "none", []string{".env", "secrets"}, "tar.gz")
	require.Error(t, err)
}

func TestStreamDirectorySkipsUserIgnoredEntries(t *testing.T) {
	fs, _ := userIgnoreTestFs(t)
	ctx := WithUserIgnore(context.Background(), CompileUserIgnore([]string{"*.env", "/folder/secrets/**"}))
	var buf bytes.Buffer
	require.NoError(t, fs.StreamDirectory(ctx, "/folder", DirectoryArchiveTar, &buf))
	names := archiveNames(t, DirectoryArchiveTar, buf.Bytes())
	keys := make([]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	require.Equal(t, []string{"keep.txt", "sub/", "sub/ok.txt"}, keys)
}

func TestDecompressFileSkipsUserIgnoredEntries(t *testing.T) {
	fs, root := userIgnoreTestFs(t)
	_, _, err := fs.CompressFiles(context.Background(), "/", "src", []string{"folder"}, "tar.gz")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "dest"), 0o755))
	require.NoError(t, os.Rename(filepath.Join(root, "src.tar.gz"), filepath.Join(root, "dest", "src.tar.gz")))

	ctx := WithUserIgnore(context.Background(), CompileUserIgnore([]string{"*.env", "dest/folder/secrets/*"}))
	require.NoError(t, fs.DecompressFile(ctx, "/dest", "src.tar.gz"))
	_, err = os.Stat(filepath.Join(root, "dest/folder/keep.txt"))
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(root, "dest/folder/.env"))
	require.True(t, os.IsNotExist(err), "ignored entry must not be extracted")
	_, err = os.Stat(filepath.Join(root, "dest/folder/secrets/key.pem"))
	require.True(t, os.IsNotExist(err), "ignored entry must not be extracted")
}

// TestStreamDirectoryFromSymlinkedRoot covers a server root that is reached
// through a symlink (like /var -> /private/var on macOS) and reads entries of a
// subdirectory, which must still be found and filtered.
func TestStreamDirectoryFromSymlinkedRoot(t *testing.T) {
	NewFs()
	base := t.TempDir()
	realRoot := filepath.Join(base, "real")
	linkRoot := filepath.Join(base, "link")
	require.NoError(t, os.MkdirAll(realRoot, 0o755))
	require.NoError(t, os.Symlink(realRoot, linkRoot))
	fs, err := New(linkRoot, 0, nil)
	require.NoError(t, err)
	fs.isTest = true
	for name, content := range map[string]string{
		"folder/keep.txt":        "keep",
		"folder/.env":            "A=1",
		"folder/secrets/key.pem": "k",
		"folder/sub/ok.txt":      "ok",
	} {
		p := filepath.Join(realRoot, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}

	collect := func(ctx context.Context, dir string) []string {
		var buf bytes.Buffer
		require.NoError(t, fs.StreamDirectory(ctx, dir, DirectoryArchiveTar, &buf))
		keys := make([]string, 0)
		for k := range archiveNames(t, DirectoryArchiveTar, buf.Bytes()) {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	}

	require.Equal(t, []string{".env", "keep.txt", "secrets/", "secrets/key.pem", "sub/", "sub/ok.txt"}, func() []string {
		keys := collect(context.Background(), "/folder")
		return keys
	}())

	ctx := WithUserIgnore(context.Background(), CompileUserIgnore([]string{"*.env", "/folder/secrets/**"}))
	require.Equal(t, []string{"keep.txt", "sub/", "sub/ok.txt"}, collect(ctx, "/folder"))

	largest, err := fs.LargestDirectories(context.Background(), "folder", 1000)
	require.NoError(t, err)
	require.Len(t, largest, 2)
}
