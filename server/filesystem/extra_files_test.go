package filesystem

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/pgzip"
	"github.com/stretchr/testify/require"
)

func newExtraFs(t *testing.T, deny ...string) (*Filesystem, string) {
	t.Helper()
	NewFs()
	root := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	fs, err := New(root, 0, deny)
	require.NoError(t, err)
	fs.isTest = true
	return fs, root
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
}

func TestContainedJoin(t *testing.T) {
	cases := []struct {
		base, rel, want string
		ok              bool
	}{
		{"/", "a", "/a", true},
		{"/a", "b/c", "/a/b/c", true},
		{"/a", "../b", "/b", true},
		{"/a", "../../b", "", false},
		{"/", "..", "", false},
		{"/a/b", "/x", "/x", true},
		{"/a", ".", "/a", true},
		{"/", ".", "/", true},
	}
	for _, c := range cases {
		got, ok := containedJoin(c.base, c.rel)
		require.Equal(t, c.ok, ok, "%s + %s", c.base, c.rel)
		if ok {
			require.Equal(t, c.want, got, "%s + %s", c.base, c.rel)
		}
	}
}

func TestCreateSymlink(t *testing.T) {
	fs, root := newExtraFs(t, "/secret.yml", "/locked/")
	writeTree(t, root, map[string]string{
		"data/a.txt":      "a",
		"secret.yml":      "s",
		"locked/x.txt":    "x",
		"mixed/ok.txt":    "ok",
		"mixed/../m2.txt": "m",
	})
	require.NoError(t, os.WriteFile(filepath.Join(root, "plain.txt"), []byte("p"), 0o644))

	// Relative and absolute targets are stored relative to the link.
	require.NoError(t, fs.CreateSymlink("/", "link-a", "data/a.txt"))
	got, err := os.Readlink(filepath.Join(root, "link-a"))
	require.NoError(t, err)
	require.Equal(t, "data/a.txt", got)

	require.NoError(t, fs.CreateSymlink("/data", "up", "/plain.txt"))
	got, err = os.Readlink(filepath.Join(root, "data", "up"))
	require.NoError(t, err)
	require.Equal(t, "../plain.txt", got)
	b, err := os.ReadFile(filepath.Join(root, "data", "up"))
	require.NoError(t, err)
	require.Equal(t, "p", string(b))

	// Escaping the root is refused.
	require.ErrorIs(t, fs.CreateSymlink("/data", "esc", "../../etc/passwd"), ErrSymlinkOutsideRoot)
	require.ErrorIs(t, fs.CreateSymlink("/", "../esc", "plain.txt"), ErrSymlinkOutsideRoot)

	// Denylisted targets, directories holding them, and link names are refused.
	require.True(t, IsErrorCode(fs.CreateSymlink("/", "s", "secret.yml"), ErrCodeDenylistFile))
	require.True(t, IsErrorCode(fs.CreateSymlink("/", "l", "locked"), ErrCodeDenylistFile))
	require.True(t, IsErrorCode(fs.CreateSymlink("/", "all", "."), ErrCodeDenylistFile))
	require.True(t, IsErrorCode(fs.CreateSymlink("/", "secret.yml2/../secret.yml", "plain.txt"), ErrCodeDenylistFile))

	// Missing target, existing link and missing parent.
	require.True(t, IsErrorCode(fs.CreateSymlink("/", "nope", "missing.txt"), ErrNotExist))
	require.ErrorIs(t, fs.CreateSymlink("/", "link-a", "plain.txt"), ErrSymlinkExists)
	require.True(t, IsErrorCode(fs.CreateSymlink("/missing", "x", "/plain.txt"), ErrNotExist))
	require.ErrorIs(t, fs.CreateSymlink("/plain.txt", "x", "/data"), ErrNotDirectory)
}

func TestReadLines(t *testing.T) {
	fs, root := newExtraFs(t, "/secret.txt")
	writeTree(t, root, map[string]string{
		"f.txt":      "one\ntwo\nthree\nfour",
		"nl.txt":     "a\nb\n",
		"secret.txt": "x\n",
		"bin.dat":    "ok\n\xff\xfe\n",
	})
	res, err := fs.ReadLines("f.txt", 2, 3, 1024, 1<<20)
	require.NoError(t, err)
	require.Equal(t, "two\nthree\n", res.Content)
	require.EqualValues(t, 2, *res.StartLine)
	require.EqualValues(t, 3, *res.EndLine)
	require.False(t, res.EOF)

	res, err = fs.ReadLines("f.txt", 3, 100, 1024, 1<<20)
	require.NoError(t, err)
	require.Equal(t, "three\nfour", res.Content)
	require.EqualValues(t, 4, *res.EndLine)
	require.True(t, res.EOF)

	res, err = fs.ReadLines("nl.txt", 2, 2, 1024, 1<<20)
	require.NoError(t, err)
	require.Equal(t, "b\n", res.Content)
	require.True(t, res.EOF)

	res, err = fs.ReadLines("nl.txt", 5, 6, 1024, 1<<20)
	require.NoError(t, err)
	require.Nil(t, res.StartLine)
	require.True(t, res.EOF)

	_, err = fs.ReadLines("f.txt", 1, 4, 5, 1<<20)
	require.ErrorIs(t, err, ErrLinesLimit)
	_, err = fs.ReadLines("f.txt", 1, 4, 1024, 4)
	require.ErrorIs(t, err, ErrLinesLimit)
	_, err = fs.ReadLines("bin.dat", 2, 2, 1024, 1<<20)
	require.ErrorIs(t, err, ErrLinesInvalidUTF8)
	_, err = fs.ReadLines("secret.txt", 1, 1, 1024, 1<<20)
	require.True(t, IsErrorCode(err, ErrCodeDenylistFile))
	_, err = fs.ReadLines("missing.txt", 1, 1, 1024, 1<<20)
	require.True(t, IsErrorCode(err, ErrNotExist))
	require.NoError(t, os.Mkdir(filepath.Join(root, "dir"), 0o755))
	_, err = fs.ReadLines("dir", 1, 1, 1024, 1<<20)
	require.True(t, IsErrorCode(err, ErrCodeIsDirectory))

	// A symlink out of the root is not followed.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	require.NoError(t, os.WriteFile(outside, []byte("outside\n"), 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "out.txt")))
	_, err = fs.ReadLines("out.txt", 1, 1, 1024, 1<<20)
	require.Error(t, err)
}

func TestReadLinesLongLine(t *testing.T) {
	long := strings.Repeat("x", 200*1024)
	res, err := readLines(strings.NewReader("a\n"+long+"\nc\n"), 2, 2, 1<<20, 1<<20)
	require.NoError(t, err)
	require.Equal(t, long+"\n", res.Content)
	res, err = readLines(strings.NewReader("a\n"+long+"\nc\n"), 3, 3, 1<<20, 1<<20)
	require.NoError(t, err)
	require.Equal(t, "c\n", res.Content)
}

func TestStatEntry(t *testing.T) {
	fs, root := newExtraFs(t, "/secret.txt", "/locked/")
	writeTree(t, root, map[string]string{"a.txt": "hello", "secret.txt": "x", "locked/b": "b"})
	require.NoError(t, os.Symlink("a.txt", filepath.Join(root, "l")))

	st, err := fs.StatEntry("a.txt")
	require.NoError(t, err)
	require.EqualValues(t, 5, st.Size())
	require.Contains(t, st.Mimetype, "text/plain")
	require.Equal(t, "renamed", st.WithName("renamed").Name())

	st, err = fs.StatEntry("l")
	require.NoError(t, err)
	require.Equal(t, "inode/symlink", st.Mimetype)

	_, err = fs.StatEntry("secret.txt")
	require.True(t, IsErrorCode(err, ErrCodeDenylistFile))
	_, err = fs.StatEntry("locked")
	require.True(t, IsErrorCode(err, ErrCodeDenylistFile))
	_, err = fs.StatEntry("nope")
	require.True(t, IsErrorCode(err, ErrNotExist))
}

func TestLargestDirectories(t *testing.T) {
	fs, root := newExtraFs(t, "/hidden/")
	writeTree(t, root, map[string]string{
		"top.bin":         strings.Repeat("t", 5000),
		"big/a.bin":       strings.Repeat("a", 4000),
		"big/sub/b.bin":   strings.Repeat("b", 3000),
		"small/c.bin":     strings.Repeat("c", 10),
		"hidden/huge.bin": strings.Repeat("h", 9000),
	})
	res, err := fs.LargestDirectories(context.Background(), "/", 1000)
	require.NoError(t, err)
	require.Equal(t, []DirectoryUsage{{"big", 4000}, {"big/sub", 3000}, {"small", 10}}, res)

	res, err = fs.LargestDirectories(context.Background(), "big", 1000)
	require.NoError(t, err)
	require.Equal(t, []DirectoryUsage{{"sub", 3000}}, res)

	_, err = fs.LargestDirectories(context.Background(), "/", 2)
	require.ErrorIs(t, err, ErrTooManyEntries)
	_, err = fs.LargestDirectories(context.Background(), "hidden", 1000)
	require.True(t, IsErrorCode(err, ErrCodeDenylistFile))
	_, err = fs.LargestDirectories(context.Background(), "top.bin", 1000)
	require.ErrorIs(t, err, ErrNotDirectory)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = fs.LargestDirectories(ctx, "/", 1000)
	require.ErrorIs(t, err, context.Canceled)
}

func archiveNames(t *testing.T, format DirectoryArchiveFormat, data []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	switch format {
	case DirectoryArchiveZip:
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		for _, f := range zr.File {
			rc, err := f.Open()
			require.NoError(t, err)
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			out[f.Name] = string(b)
		}
	default:
		var r io.Reader = bytes.NewReader(data)
		if format == DirectoryArchiveTarGz {
			gz, err := pgzip.NewReader(r)
			require.NoError(t, err)
			r = gz
		}
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
			if h.Typeflag == tar.TypeSymlink {
				out[h.Name] = "->" + h.Linkname
				continue
			}
			b, _ := io.ReadAll(tr)
			out[h.Name] = string(b)
		}
	}
	return out
}

func TestStreamDirectory(t *testing.T) {
	fs, root := newExtraFs(t, "/data/secret.yml", "/data/locked/")
	writeTree(t, root, map[string]string{
		"data/a.txt":        "a",
		"data/sub/b.txt":    "b",
		"data/secret.yml":   "s",
		"data/locked/x.txt": "x",
		"other.txt":         "o",
	})
	require.NoError(t, os.Symlink("../other.txt", filepath.Join(root, "data", "link")))

	for _, format := range []DirectoryArchiveFormat{DirectoryArchiveTarGz, DirectoryArchiveTar, DirectoryArchiveZip} {
		var buf bytes.Buffer
		require.NoError(t, fs.StreamDirectory(context.Background(), "/data", format, &buf), format)
		names := archiveNames(t, format, buf.Bytes())
		keys := make([]string, 0, len(names))
		for k := range names {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		require.Equal(t, []string{"a.txt", "link", "sub/", "sub/b.txt"}, keys, format)
		require.Equal(t, "a", names["a.txt"])
		require.Equal(t, "b", names["sub/b.txt"])
		if format == DirectoryArchiveZip {
			require.Equal(t, "../other.txt", names["link"])
		} else {
			require.Equal(t, "->../other.txt", names["link"])
		}
	}

	var buf bytes.Buffer
	require.True(t, IsErrorCode(fs.StreamDirectory(context.Background(), "/data/locked", DirectoryArchiveTar, &buf), ErrCodeDenylistFile))
	require.ErrorIs(t, fs.StreamDirectory(context.Background(), "/other.txt", DirectoryArchiveTar, &buf), ErrNotDirectory)
	require.True(t, IsErrorCode(fs.StreamDirectory(context.Background(), "/missing", DirectoryArchiveTar, &buf), ErrNotExist))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, fs.StreamDirectory(ctx, "/data", DirectoryArchiveTar, io.Discard), context.Canceled)
}

func TestStreamDirectoryConcurrent(t *testing.T) {
	fs, root := newExtraFs(t)
	files := map[string]string{}
	for i := 0; i < 50; i++ {
		files[filepath.Join("d", strings.Repeat("x", i%7+1), "f"+string(rune('a'+i%26))+".txt")] = strings.Repeat("y", i*100)
	}
	writeTree(t, root, files)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(t, fs.StreamDirectory(context.Background(), "/", DirectoryArchiveTarGz, io.Discard))
		}()
	}
	wg.Wait()
}

func TestParseDirectoryArchiveFormat(t *testing.T) {
	for in, want := range map[string]DirectoryArchiveFormat{"": DirectoryArchiveTarGz, "tar.gz": DirectoryArchiveTarGz, "TAR_GZ": DirectoryArchiveTarGz, "tar": DirectoryArchiveTar, "zip": DirectoryArchiveZip} {
		got, ok := ParseDirectoryArchiveFormat(in)
		require.True(t, ok, in)
		require.Equal(t, want, got)
	}
	_, ok := ParseDirectoryArchiveFormat("rar")
	require.False(t, ok)
	require.Equal(t, "tar.gz", DirectoryArchiveTarGz.Extension())
	require.Equal(t, "application/zip", DirectoryArchiveZip.MimeType())
}
