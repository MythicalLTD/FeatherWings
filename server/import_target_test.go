package server

import (
	"bytes"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

// fakeRemoteEntry is a file or folder served by fakeRemote.
type fakeRemoteEntry struct {
	name    string
	content string
	dir     bool
	link    bool
}

func (e fakeRemoteEntry) Name() string { return e.name }
func (e fakeRemoteEntry) Size() int64  { return int64(len(e.content)) }
func (e fakeRemoteEntry) Mode() os.FileMode {
	if e.link {
		return os.ModeSymlink | 0o777
	}
	if e.dir {
		return os.ModeDir | 0o755
	}
	return 0o644
}
func (e fakeRemoteEntry) ModTime() time.Time { return time.Time{} }
func (e fakeRemoteEntry) IsDir() bool        { return e.dir }
func (e fakeRemoteEntry) Sys() any           { return nil }

type fakeLister []os.FileInfo

func (l fakeLister) ListAt(out []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(out, l[off:])
	if int(off)+n >= len(l) {
		return n, io.EOF
	}
	return n, nil
}

// fakeRemote is an SFTP server that lists whatever names it is given, like a
// remote server that cannot be trusted would.
type fakeRemote struct {
	dirs    map[string][]fakeRemoteEntry
	files   map[string]string
	statErr map[string]error

	mu    sync.Mutex
	reads []string
}

func (f *fakeRemote) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	f.mu.Lock()
	f.reads = append(f.reads, r.Filepath)
	f.mu.Unlock()
	c, ok := f.files[r.Filepath]
	if !ok {
		return nil, os.ErrNotExist
	}
	return strings.NewReader(c), nil
}

func (f *fakeRemote) Filewrite(*sftp.Request) (io.WriterAt, error) { return nil, os.ErrPermission }
func (f *fakeRemote) Filecmd(*sftp.Request) error                  { return os.ErrPermission }

func (f *fakeRemote) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	switch r.Method {
	case "List":
		entries, ok := f.dirs[strings.TrimSuffix(r.Filepath, "/")]
		if !ok {
			return nil, os.ErrNotExist
		}
		out := make(fakeLister, 0, len(entries))
		for _, e := range entries {
			out = append(out, e)
		}
		return out, nil
	default:
		if err, ok := f.statErr[r.Filepath]; ok {
			return nil, err
		}
		if c, ok := f.files[r.Filepath]; ok {
			return fakeLister{fakeRemoteEntry{name: path.Base(r.Filepath), content: c}}, nil
		}
		if _, ok := f.dirs[r.Filepath]; ok {
			return fakeLister{fakeRemoteEntry{name: path.Base(r.Filepath), dir: true}}, nil
		}
		return nil, os.ErrNotExist
	}
}

type pipeRWC struct {
	io.Reader
	io.WriteCloser
}

func newFakeRemoteClient(t *testing.T, remote *fakeRemote) *sftp.Client {
	t.Helper()
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	srv := sftp.NewRequestServer(pipeRWC{sr, sw}, sftp.Handlers{FileGet: remote, FilePut: remote, FileCmd: remote, FileList: remote})
	go func() { _ = srv.Serve() }()
	c, err := sftp.NewClientPipe(cr, cw)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = srv.Close()
		_ = sw.Close()
		_ = cw.Close()
		_ = c.Close()
	})
	return c
}

func newImportTestServer(t *testing.T, diskLimit int64, denylist ...string) (*Server, string) {
	t.Helper()
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	require.NoError(t, err)
	cfg.AuthenticationToken = "test-token"
	cfg.System.User.Uid = os.Getuid()
	cfg.System.User.Gid = os.Getgid()
	config.Set(cfg)

	root := filepath.Join(t.TempDir(), "server")
	require.NoError(t, os.Mkdir(root, 0o755))
	fs, err := filesystem.New(root, diskLimit, denylist)
	require.NoError(t, err)

	s, err := New(nil)
	require.NoError(t, err)
	s.fs = fs
	return s, root
}

func importSftpForTest(t *testing.T, s *Server, remote *fakeRemote, dst string) error {
	t.Helper()
	cleaned, err := s.safeImportPath(dst)
	require.NoError(t, err)
	target := s.newImportTarget(cleaned)
	if err := target.mkdir(); err != nil {
		return err
	}
	return importSftpDirectory(target, newFakeRemoteClient(t, remote), "/src/")
}

func TestImportSftpCopiesFilesIntoTheDestination(t *testing.T) {
	s, root := newImportTestServer(t, 0)
	remote := &fakeRemote{
		dirs: map[string][]fakeRemoteEntry{
			"/src":     {{name: "a.txt", content: "hello"}, {name: "sub", dir: true}},
			"/src/sub": {{name: "b.txt", content: "world"}},
		},
		files: map[string]string{"/src/a.txt": "hello", "/src/sub/b.txt": "world"},
	}

	require.NoError(t, importSftpForTest(t, s, remote, "/dst"))

	b, err := os.ReadFile(filepath.Join(root, "dst", "src", "a.txt"))
	require.NoError(t, err)
	require.Equal(t, "hello", string(b))
	b, err = os.ReadFile(filepath.Join(root, "dst", "src", "sub", "b.txt"))
	require.NoError(t, err)
	require.Equal(t, "world", string(b))
}

func TestImportSftpRefusesRemoteNamesThatLeaveTheFolder(t *testing.T) {
	s, root := newImportTestServer(t, 0)
	outside := filepath.Dir(root)
	for _, name := range []string{"../../escape.txt", "a/../../escape.txt", `..\escape.txt`} {
		remote := &fakeRemote{
			dirs:  map[string][]fakeRemoteEntry{"/src": {{name: name, content: "x"}}},
			files: map[string]string{"/src/" + name: "x"},
		}
		// The SFTP library may already shorten some of these names, so only
		// check that the import fails and nothing is written outside.
		require.Error(t, importSftpForTest(t, s, remote, "/"), name)
	}
	_, err := os.Stat(filepath.Join(outside, "escape.txt"))
	require.True(t, os.IsNotExist(err))
}

func TestImportSftpDoesNotFollowSymlinksInTheServerFolder(t *testing.T) {
	s, root := newImportTestServer(t, 0)
	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "world")))
	remote := &fakeRemote{
		dirs:  map[string][]fakeRemoteEntry{"/src": {{name: "a.txt", content: "hello"}}},
		files: map[string]string{"/src/a.txt": "hello"},
	}

	require.Error(t, importSftpForTest(t, s, remote, "/world"))

	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestImportSftpRespectsTheDiskLimit(t *testing.T) {
	s, root := newImportTestServer(t, 1024)
	big := string(bytes.Repeat([]byte("x"), 4096))
	remote := &fakeRemote{
		dirs:  map[string][]fakeRemoteEntry{"/src": {{name: "big.bin", content: big}}},
		files: map[string]string{"/src/big.bin": big},
	}

	require.Error(t, importSftpForTest(t, s, remote, "/"))

	_, err := os.Stat(filepath.Join(root, "src", "big.bin"))
	require.True(t, os.IsNotExist(err))
}

func TestImportTargetWriteFuncStopsTheSourceOnError(t *testing.T) {
	s, _ := newImportTestServer(t, 16)
	target := s.newImportTarget(s.Filesystem().Path())
	stopped := make(chan struct{})
	err := target.writeFunc(func(w io.Writer) error {
		defer close(stopped)
		chunk := bytes.Repeat([]byte("x"), 1024)
		for i := 0; i < 1024; i++ {
			if _, err := w.Write(chunk); err != nil {
				return err
			}
		}
		return nil
	}, "file.bin")
	require.Error(t, err)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the source was not stopped")
	}
}

func TestValidImportName(t *testing.T) {
	for _, name := range []string{"world", "level.dat", ".hidden", "a b", "..."} {
		require.True(t, validImportName(name), name)
	}
	for _, name := range []string{"", ".", "..", "a/b", `a\b`, "a\x00b"} {
		require.False(t, validImportName(name), name)
	}
}

func TestImportSftpDoesNotReadDenylistedFiles(t *testing.T) {
	s, root := newImportTestServer(t, 0, "*.secret")
	remote := &fakeRemote{
		dirs:  map[string][]fakeRemoteEntry{"/src": {{name: "a.secret", content: "x"}, {name: "a.txt", content: "hello"}}},
		files: map[string]string{"/src/a.txt": "hello"},
	}

	require.NoError(t, importSftpForTest(t, s, remote, "/"))

	require.Equal(t, []string{"/src/a.txt"}, remote.reads)
	require.FileExists(t, filepath.Join(root, "src", "a.txt"))
	require.NoFileExists(t, filepath.Join(root, "src", "a.secret"))
}

func TestImportSftpSymlinks(t *testing.T) {
	t.Run("a link to a file is copied", func(t *testing.T) {
		s, root := newImportTestServer(t, 0)
		remote := &fakeRemote{
			dirs:  map[string][]fakeRemoteEntry{"/src": {{name: "link", link: true}}},
			files: map[string]string{"/src/link": "target"},
		}
		require.NoError(t, importSftpForTest(t, s, remote, "/"))
		b, err := os.ReadFile(filepath.Join(root, "src", "link"))
		require.NoError(t, err)
		require.Equal(t, "target", string(b))
	})

	t.Run("a link that points nowhere is skipped", func(t *testing.T) {
		s, _ := newImportTestServer(t, 0)
		remote := &fakeRemote{
			dirs:    map[string][]fakeRemoteEntry{"/src": {{name: "dangling", link: true}}},
			statErr: map[string]error{"/src/dangling": os.ErrNotExist},
		}
		require.NoError(t, importSftpForTest(t, s, remote, "/"))
	})

	t.Run("an error inspecting a link stops the import", func(t *testing.T) {
		s, _ := newImportTestServer(t, 0)
		remote := &fakeRemote{
			dirs:    map[string][]fakeRemoteEntry{"/src": {{name: "private", link: true}}},
			statErr: map[string]error{"/src/private": os.ErrPermission},
		}
		err := importSftpForTest(t, s, remote, "/")
		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to inspect remote file")
	})
}
