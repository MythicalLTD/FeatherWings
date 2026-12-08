package filesystem

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCompressFilesSkipsDenylistedEntriesInFolders(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "folder"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "folder", "keep.txt"), []byte("keep"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "folder", "secret.txt"), []byte("no"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(root, "folder", "hidden"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "folder", "hidden", "a.txt"), []byte("no"), 0o644))

	fs, err := New(root, 0, []string{"secret.txt", "folder/hidden/"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = fs.UnixFS().Close() })

	info, _, err := fs.CompressFiles(context.Background(), "/", "out", []string{"folder"}, "tar.gz")
	require.NoError(t, err)
	require.NotNil(t, info)

	f, err := os.Open(filepath.Join(root, "out.tar.gz"))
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
	require.Contains(t, names, "folder/keep.txt")
	require.NotContains(t, names, "folder/secret.txt")
	for _, name := range names {
		require.NotContains(t, name, "hidden")
	}
}

func TestDecompressFileRejectsLzip(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "bad.lz"), append([]byte("LZIP"), 0, 1, 2, 3), 0o644))
	fs, err := New(root, 1024, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = fs.UnixFS().Close() })

	err = fs.DecompressFile(context.Background(), "/", "bad.lz")
	require.True(t, IsErrorCode(err, ErrCodeUnknownArchive), "got %v", err)

	err = fs.SpaceAvailableForDecompression(context.Background(), "/", "bad.lz")
	require.True(t, IsErrorCode(err, ErrCodeUnknownArchive), "got %v", err)
}

func TestIsLzipDetectsMagic(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "x")
	require.NoError(t, os.WriteFile(p, []byte("LZIPxxxx"), 0o644))
	f, err := os.Open(p)
	require.NoError(t, err)
	defer f.Close()
	require.True(t, isLzip(f))

	require.NoError(t, os.WriteFile(p, []byte("PK"), 0o644))
	f2, err := os.Open(p)
	require.NoError(t, err)
	defer f2.Close()
	require.False(t, isLzip(f2))
}

func TestCompressFilesSkipsDenylistedEntriesWhenFolderHasTrailingSlash(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "folder"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "folder", "keep.txt"), []byte("keep"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "folder", "secret.txt"), []byte("no"), 0o644))

	fs, err := New(root, 0, []string{"/folder/secret.txt"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = fs.UnixFS().Close() })

	_, _, err = fs.CompressFiles(context.Background(), "/", "out", []string{"folder/"}, "tar.gz")
	require.NoError(t, err)

	f, err := os.Open(filepath.Join(root, "out.tar.gz"))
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
	require.Contains(t, names, "folder/keep.txt")
	require.NotContains(t, names, "folder/secret.txt")
	require.NotContains(t, names, "folder/folder/secret.txt")
}
