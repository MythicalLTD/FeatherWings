package filesystem

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	iofs "io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The server can swap a file for a symlink after it was checked and before it is
// read. The file it points to must not end up in the archive.
func TestCompressDoesNotFollowSwappedSymlinks(t *testing.T) {
	fs, rfs := NewFs()
	root := filepath.Join(rfs.root, "server")
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "a.txt"), []byte("host secret"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(root, "dir"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "a.txt"), []byte("harmless..."), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "dir/a.txt"), []byte("harmless..."), 0o644))

	files, err := fs.filesForArchive(context.Background(), "/", []string{"a.txt", "dir/a.txt"}, true)
	require.NoError(t, err)
	require.Len(t, files, 2)
	for _, file := range files {
		f, err := file.Open()
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}

	// Once as the file itself and once as the directory it is in.
	require.NoError(t, os.Remove(filepath.Join(root, "a.txt")))
	require.NoError(t, os.Symlink(filepath.Join(outside, "a.txt"), filepath.Join(root, "a.txt")))
	require.NoError(t, os.RemoveAll(filepath.Join(root, "dir")))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "dir")))
	for _, file := range files {
		_, err := file.Open()
		require.Error(t, err, file.NameInArchive)
	}
}

func TestCompressSelections(t *testing.T) {
	setup := func(t *testing.T) (*Filesystem, string) {
		fs, rfs := NewFs()
		root := filepath.Join(rfs.root, "server")
		require.NoError(t, os.MkdirAll(filepath.Join(root, "base/sub/deep"), 0o755))
		// A file with the same name in dir must not be mistaken for the nested one.
		require.NoError(t, os.WriteFile(filepath.Join(root, "base/a.txt"), []byte("wrong"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(root, "base/sub/a.txt"), []byte("right"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(root, "base/sub/deep/.env"), []byte("env"), 0o644))
		require.NoError(t, os.Symlink("a.txt", filepath.Join(root, "base/sub/link")))
		return fs, root
	}
	whole := []string{"a.txt", "sub/", "sub/a.txt", "sub/deep/", "sub/deep/.env", "sub/link"}

	for name, tt := range map[string]struct {
		paths []string
		want  []string
	}{
		"nested file":    {[]string{"sub/a.txt"}, []string{"sub/a.txt"}},
		"everything":     {[]string{"."}, whole},
		"slash":          {[]string{"/"}, whole},
		"trailing slash": {[]string{"sub/deep/"}, []string{"sub/deep/", "sub/deep/.env"}},
		"overlapping":    {[]string{"sub/deep", "sub/deep/.env"}, []string{"sub/deep/", "sub/deep/.env"}},
	} {
		t.Run(name, func(t *testing.T) {
			fs, root := setup(t)
			_, _, err := fs.CompressFiles(context.Background(), "/base", "out", tt.paths, "zip")
			require.NoError(t, err)
			zr, err := zip.OpenReader(filepath.Join(root, "base/out.zip"))
			require.NoError(t, err)
			defer zr.Close()
			var names []string
			for _, f := range zr.File {
				names = append(names, f.Name)
				if f.FileInfo().IsDir() {
					continue
				}
				r, err := f.Open()
				require.NoError(t, err)
				b, err := io.ReadAll(r)
				require.NoError(t, err)
				switch f.Name {
				case "sub/a.txt":
					require.Equal(t, "right", string(b))
				case "sub/link":
					require.NotZero(t, f.Mode()&iofs.ModeSymlink)
					require.Equal(t, "a.txt", string(b))
				}
			}
			sort.Strings(names)
			require.Equal(t, tt.want, names)
		})
	}

	fs, _ := setup(t)
	_, _, err := fs.CompressFiles(context.Background(), "/base", "out", []string{"missing"}, "zip")
	require.Error(t, err)
}

func TestCompressWithNamedPipe(t *testing.T) {
	for _, ext := range []string{"zip", "tar.gz"} {
		fs, rfs := NewFs()
		root := filepath.Join(rfs.root, "server")
		require.NoError(t, os.Mkdir(filepath.Join(root, "dir"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(root, "dir/a.txt"), []byte("a"), 0o644))
		require.NoError(t, unix.Mkfifo(filepath.Join(root, "dir/pipe"), 0o644))
		_, _, err := fs.CompressFiles(context.Background(), "/", "out", []string{"dir"}, ext)
		require.NoError(t, err, ext)
	}
}

// The last bytes of an archive are only written when it is closed. It must not be
// kept when there is no room for them.
func TestCompressFailsWhenTheEndDoesNotFit(t *testing.T) {
	for _, ext := range []string{"zip", "tar.gz", "tar.bz2", "tar.xz"} {
		t.Run(ext, func(t *testing.T) {
			fs, rfs := NewFs()
			root := filepath.Join(rfs.root, "server")
			require.NoError(t, os.WriteFile(filepath.Join(root, "a.bin"), randomData(t, 50_000), 0o644))
			_, err := fs.updateCachedDiskUsage()
			require.NoError(t, err)
			before := fs.CachedUsage()

			info, _, err := fs.CompressFiles(context.Background(), "/", "full", []string{"a.bin"}, ext)
			require.NoError(t, err)
			require.NoError(t, fs.Delete("/full."+ext))
			require.Equal(t, before, fs.CachedUsage())

			for _, missing := range []int64{1, 10, 100, info.Size() - 1} {
				fs.SetDiskLimit(before + info.Size() - missing)
				_, _, err = fs.CompressFiles(context.Background(), "/", "cut", []string{"a.bin"}, ext)
				require.True(t, IsErrorCode(err, ErrCodeDiskSpace), "%d bytes missing: got %v", missing, err)
				require.NoFileExists(t, filepath.Join(root, "cut."+ext))
				require.Equal(t, before, fs.CachedUsage())
			}
		})
	}
}

var errDiskFull = errors.New("no space left on device")

type limitedDisk struct{ left int }

func (d *limitedDisk) Write(p []byte) (int, error) {
	if len(p) > d.left {
		n := d.left
		d.left = 0
		return n, errDiskFull
	}
	d.left -= len(p)
	return len(p), nil
}

// A backup is only complete when every byte of it was written.
func TestArchiveStreamReportsEveryFailedWrite(t *testing.T) {
	fs, rfs := NewFs()
	root := filepath.Join(rfs.root, "server")
	data := make([]byte, 300_000)
	_, _ = rand.New(rand.NewSource(1)).Read(data)
	require.NoError(t, os.WriteFile(filepath.Join(root, "a.bin"), data, 0o644))

	var full bytes.Buffer
	require.NoError(t, (&Archive{Filesystem: fs}).Stream(context.Background(), &full))
	size := full.Len()
	for _, room := range []int{0, 1, 9, 10, 1000, size / 2, size - 1000, size - 9, size - 8, size - 1} {
		err := (&Archive{Filesystem: fs}).Stream(context.Background(), &limitedDisk{left: room})
		require.ErrorIs(t, err, errDiskFull, "room for %d of %d bytes", room, size)
	}
	require.NoError(t, (&Archive{Filesystem: fs}).Stream(context.Background(), &limitedDisk{left: size}))
}

// Files that disappear or change size while a backup is made do not break it.
func TestArchiveWithChangedFiles(t *testing.T) {
	fs, rfs := NewFs()
	root := filepath.Join(rfs.root, "server")
	names := []string{"gone.txt", "shorter.txt", "same.txt"}
	entries := make(map[string]iofs.DirEntry)
	for _, name := range names {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte("0123456789"), 0o644))
		info, err := fs.unixFS.Lstat(name)
		require.NoError(t, err)
		entries[name] = iofs.FileInfoToDirEntry(info)
	}
	require.NoError(t, os.Remove(filepath.Join(root, "gone.txt")))
	require.NoError(t, os.Truncate(filepath.Join(root, "shorter.txt"), 4))

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	a := &Archive{Filesystem: fs, w: NewTarProgress(tw, nil)}
	for _, name := range names {
		dirfd, file, closeFd, err := fs.unixFS.SafePath(name)
		require.NoError(t, err)
		err = a.addToArchive(dirfd, file, name, entries[name])
		closeFd()
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())

	got := make(map[string]string)
	gr, err := gzip.NewReader(&buf)
	require.NoError(t, err)
	for tr := tar.NewReader(gr); ; {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		b, err := io.ReadAll(tr)
		require.NoError(t, err)
		got[hdr.Name] = string(b)
	}
	require.Equal(t, map[string]string{"shorter.txt": "0123", "same.txt": "0123456789"}, got)
}
