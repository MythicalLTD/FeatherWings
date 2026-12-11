package sftp

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	pkgsftp "github.com/pkg/sftp"

	"github.com/mythicalltd/featherwings/server/filesystem"
)

// newDenylistTestHandler returns a handler whose server filesystem has the
// given denylist, and the path of the server's root directory.
func newDenylistTestHandler(t *testing.T, denylist ...string) (*Handler, string) {
	t.Helper()
	h, _ := newWriteTestHandler(t)
	root := t.TempDir()
	fs, err := filesystem.New(root, 0, denylist)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fs.UnixFS().Close() })
	h.fs = fs
	return h, root
}

func writeTestFile(t *testing.T, root, name, content string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Renaming a directory moves everything in it, so a directory holding a
// denylisted file, or one that would put a file on a denylisted path, is refused.
func TestFilecmdRenameChecksDirectoryContents(t *testing.T) {
	h, root := newDenylistTestHandler(t, "/plugins/secret.yml")
	writeTestFile(t, root, "plugins/secret.yml", "token: abc")
	writeTestFile(t, root, "evil/secret.yml", "planted")
	writeTestFile(t, root, "fine/other.txt", "ok")

	for _, c := range [][2]string{{"/plugins", "/p2"}, {"/evil", "/plugins"}} {
		request := pkgsftp.NewRequest("Rename", c[0])
		request.Target = c[1]
		if err := h.Filecmd(request); !errors.Is(err, pkgsftp.ErrSSHFxPermissionDenied) {
			t.Errorf("rename %s -> %s: expected permission denied, got %v", c[0], c[1], err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "plugins/secret.yml")); err != nil {
		t.Errorf("expected plugins/secret.yml to stay in place, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "p2")); !os.IsNotExist(err) {
		t.Errorf("expected p2 not to exist, got %v", err)
	}

	request := pkgsftp.NewRequest("Rename", "/fine")
	request.Target = "/fine2"
	if err := h.Filecmd(request); !errors.Is(err, pkgsftp.ErrSSHFxOk) {
		t.Fatalf("expected a directory without denylisted files to be renamed, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "fine2/other.txt")); err != nil {
		t.Errorf("expected fine2/other.txt, got %v", err)
	}
}

// RMDIR, and REMOVE sent for a directory, leave denylisted files in place and
// tell the client the request was denied.
func TestFilecmdDeleteKeepsDenylistedFiles(t *testing.T) {
	for _, method := range []string{"Rmdir", "Remove"} {
		t.Run(method, func(t *testing.T) {
			h, root := newDenylistTestHandler(t, "/plugins/secret.yml")
			writeTestFile(t, root, "plugins/secret.yml", "token: abc")
			writeTestFile(t, root, "plugins/ok.txt", "ok")
			writeTestFile(t, root, "plain/ok.txt", "ok")

			if err := h.Filecmd(pkgsftp.NewRequest(method, "/plugins")); !errors.Is(err, pkgsftp.ErrSSHFxPermissionDenied) {
				t.Fatalf("expected permission denied, got %v", err)
			}
			if _, err := os.Stat(filepath.Join(root, "plugins/secret.yml")); err != nil {
				t.Errorf("expected the denylisted file to be left in place, got %v", err)
			}
			if _, err := os.Lstat(filepath.Join(root, "plugins/ok.txt")); !os.IsNotExist(err) {
				t.Errorf("expected the other file to be removed, got %v", err)
			}

			if err := h.Filecmd(pkgsftp.NewRequest(method, "/plain")); !errors.Is(err, pkgsftp.ErrSSHFxOk) {
				t.Fatalf("expected a directory without denylisted files to be removed, got %v", err)
			}
			if _, err := os.Lstat(filepath.Join(root, "plain")); !os.IsNotExist(err) {
				t.Errorf("expected plain/ to be gone, got %v", err)
			}
		})
	}
}
