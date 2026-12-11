package filesystem

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mythicalltd/featherwings/internal/ufs"
)

// newDenylistFs returns a filesystem in a temporary directory with the given
// denylist patterns, and the path of its root.
func newDenylistFs(t *testing.T, denylist ...string) (*Filesystem, string) {
	t.Helper()
	NewFs()
	root := t.TempDir()
	fs, err := New(root, 0, denylist)
	if err != nil {
		t.Fatal(err)
	}
	fs.isTest = true
	t.Cleanup(func() {
		afterRenameCheck, afterRenameMove = nil, nil
		_ = fs.UnixFS().Close()
	})
	return fs, root
}

// writeAll writes name under root, creating any parent directories first.
func writeAll(t *testing.T, root, name string, data []byte) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// Renaming a directory must not move a denylisted file out of its protected
// path, nor move a file onto a protected path.
func TestFilesystem_IsIgnoredTreeContents(t *testing.T) {
	fs, root := newDenylistFs(t, "/plugins/secret.yml", "config.yml")
	writeAll(t, root, "plugins/secret.yml", []byte("token: abc"))
	writeAll(t, root, "plugins/ok.txt", []byte("ok"))
	writeAll(t, root, "a/b/config.yml", []byte("x"))
	writeAll(t, root, "other/file.txt", []byte("x"))

	for _, c := range [][2]string{
		{"plugins", "p2"},
		{"/plugins", "/p2"},
		{"a", "a2"},
		{"a/b", "c"},
	} {
		if err := fs.IsIgnoredTree(c[0], c[1]); !IsErrorCode(err, ErrCodeDenylistFile) {
			t.Errorf("IsIgnoredTree(%q, %q) = %v, want a denylist error", c[0], c[1], err)
		}
	}
	for _, c := range [][2]string{
		{"other", "o2"},
		{"plugins/ok.txt", "ok.txt"},
		{"missing", "m2"},
	} {
		if err := fs.IsIgnoredTree(c[0], c[1]); err != nil {
			t.Errorf("IsIgnoredTree(%q, %q) = %v, want nil", c[0], c[1], err)
		}
	}
}

func TestFilesystem_IsIgnoredTreeDestination(t *testing.T) {
	fs, root := newDenylistFs(t, "/plugins/secret.yml")
	writeAll(t, root, "evil/secret.yml", []byte("planted"))
	writeAll(t, root, "fine/other.yml", []byte("x"))

	if err := fs.IsIgnoredTree("evil", "plugins"); !IsErrorCode(err, ErrCodeDenylistFile) {
		t.Errorf("expected moving evil/ onto plugins/ to be denied, got %v", err)
	}
	if err := fs.IsIgnoredTree("fine", "plugins"); err != nil {
		t.Errorf("expected moving fine/ onto plugins/ to be allowed, got %v", err)
	}
}

// A denylist entry for a directory applies to the directory itself, also when
// it is empty, both where it is and where a directory would be moved to.
func TestFilesystem_IsIgnoredTreeDirectoryEntries(t *testing.T) {
	fs, root := newDenylistFs(t, "/vault/")
	for _, d := range []string{"vault", "plain/empty", "plain/sub"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeAll(t, root, "file", []byte("x"))

	for _, c := range [][2]string{{"vault", "v2"}, {"plain/sub", "vault"}} {
		if err := fs.IsIgnoredTree(c[0], c[1]); !IsErrorCode(err, ErrCodeDenylistFile) {
			t.Errorf("IsIgnoredTree(%q, %q) = %v, want a denylist error", c[0], c[1], err)
		}
	}
	if err := fs.IsIgnoredTree("plain", "plain2"); err != nil {
		t.Errorf("IsIgnoredTree(plain, plain2) = %v, want nil", err)
	}
	if err := fs.IsIgnoredEntry("vault"); !IsErrorCode(err, ErrCodeDenylistFile) {
		t.Errorf("IsIgnoredEntry(vault) = %v, want a denylist error", err)
	}
	if err := fs.IsIgnoredEntry("file"); err != nil {
		t.Errorf("IsIgnoredEntry(file) = %v, want nil", err)
	}
	if err := fs.checkNoDenylisted("vault"); !IsErrorCode(err, ErrCodeDenylistFile) {
		t.Errorf("checkNoDenylisted(vault) = %v, want a denylist error", err)
	}
}

// The name a moved tree is parked under stays within the name length limit.
func TestRestoredNameStaysWithinNameLimit(t *testing.T) {
	long := "/dir/" + strings.Repeat("é", 200)
	got := restoredName(long, "0123456789abcdef")
	base := path.Base(got)
	if len(base) > maxNameBytes {
		t.Errorf("restored name is %d bytes long, want at most %d", len(base), maxNameBytes)
	}
	if !utf8.ValidString(base) || !strings.HasSuffix(base, ".restored-0123456789abcdef") || path.Dir(got) != "/dir" {
		t.Errorf("unexpected restored name %q", got)
	}
	if got := restoredName("/a/staging", "x"); got != "/a/staging.restored-x" {
		t.Errorf("unexpected restored name %q", got)
	}
}

// Links are moved, not followed: a directory holding a link to a denylisted
// file, or a link to a directory holding one, can be renamed.
func TestFilesystem_IsIgnoredTreeDoesNotFollowLinks(t *testing.T) {
	fs, root := newDenylistFs(t, "/plugins/secret.yml")
	writeAll(t, root, "plugins/secret.yml", []byte("token: abc"))
	if err := os.MkdirAll(filepath.Join(root, "links"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../plugins/secret.yml", filepath.Join(root, "links/s")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("plugins", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}

	if err := fs.IsIgnoredTree("links", "links2"); err != nil {
		t.Errorf("expected a directory of links to be renamable, got %v", err)
	}
	if err := fs.IsIgnoredTree("alias", "alias2"); err != nil {
		t.Errorf("expected a link to a directory to be renamable, got %v", err)
	}
}

// A file written into a directory after CheckedRename checked it, but before
// the directory was moved, must not end up at a denylisted path.
func TestFilesystem_CheckedRenameUndoesPlantedFile(t *testing.T) {
	fs, root := newDenylistFs(t, "/plugins/secret.yml")
	if err := os.Mkdir(filepath.Join(root, "staging"), 0o755); err != nil {
		t.Fatal(err)
	}
	afterRenameCheck = func() {
		afterRenameCheck = nil
		writeAll(t, root, "staging/secret.yml", []byte("planted"))
	}

	if err := fs.CheckedRename("staging", "plugins"); !IsErrorCode(err, ErrCodeDenylistFile) {
		t.Fatalf("expected a denylist error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "staging/secret.yml")); err != nil {
		t.Errorf("expected the rename to be undone, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "plugins")); !os.IsNotExist(err) {
		t.Errorf("expected plugins/ not to exist, got %v", err)
	}
}

// A rename that would fill a directory another rename has already checked
// waits until that rename is done.
func TestFilesystem_CheckedRenameIsSerialized(t *testing.T) {
	fs, root := newDenylistFs(t, "/plugins/secret.yml")
	if err := os.Mkdir(filepath.Join(root, "staging"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeAll(t, root, "evil/secret.yml", []byte("planted"))

	done := make(chan error, 1)
	afterRenameCheck = func() {
		afterRenameCheck = nil
		go func() { done <- fs.CheckedRename("evil/secret.yml", "staging/secret.yml") }()
		select {
		case err := <-done:
			t.Errorf("expected the second rename to wait, it returned %v", err)
		case <-time.After(100 * time.Millisecond):
		}
	}

	if err := fs.CheckedRename("staging", "plugins"); err != nil {
		t.Fatalf("expected renaming the empty staging/ to succeed, got %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected the second rename to succeed, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second rename never finished")
	}
	if _, err := os.Lstat(filepath.Join(root, "plugins/secret.yml")); !os.IsNotExist(err) {
		t.Errorf("expected plugins/secret.yml not to exist, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "staging/secret.yml")); err != nil {
		t.Errorf("expected the file at staging/secret.yml, got %v", err)
	}
}

func TestFilesystem_CheckedRenameMovesDirectory(t *testing.T) {
	fs, root := newDenylistFs(t, "/plugins/secret.yml")
	writeAll(t, root, "other/file.txt", []byte("x"))
	if err := fs.CheckedRename("other", "moved"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "moved/file.txt")); err != nil {
		t.Errorf("expected moved/file.txt, got %v", err)
	}
}

// If the source is recreated while a rename that has to be undone is under
// way, the moved tree is put beside it rather than left at the protected path.
func TestFilesystem_CheckedRenameUndoesWhenSourceRecreated(t *testing.T) {
	fs, root := newDenylistFs(t, "/plugins/secret.yml")
	if err := os.Mkdir(filepath.Join(root, "staging"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Names a user could take in advance must not get in the way.
	for i := 1; i <= 100; i++ {
		writeAll(t, root, fmt.Sprintf("staging.restored-%d/taken", i), []byte("x"))
	}
	afterRenameCheck = func() {
		afterRenameCheck = nil
		writeAll(t, root, "staging/secret.yml", []byte("planted"))
	}
	afterRenameMove = func() {
		afterRenameMove = nil
		writeAll(t, root, "staging/new.txt", []byte("recreated"))
	}

	if err := fs.CheckedRename("staging", "plugins"); !IsErrorCode(err, ErrCodeDenylistFile) {
		t.Fatalf("expected a denylist error, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "plugins")); !os.IsNotExist(err) {
		t.Errorf("expected plugins/ not to exist, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "staging/new.txt")); err != nil {
		t.Errorf("expected the recreated staging/ to be left alone, got %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(root, "staging.restored-*", "secret.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Errorf("expected the moved tree in one staging.restored-* folder, found %v", matches)
	}
}

// Moving a directory to the trash moves everything in it, so it is refused when
// anything inside is on the denylist.
func TestFilesystem_MoveFilesToTrashRefusesDenylistedTree(t *testing.T) {
	fs, root := newDenylistFs(t, "/plugins/secret.yml")
	writeAll(t, root, "plugins/secret.yml", []byte("token: abc"))
	writeAll(t, root, "other/file.txt", []byte("x"))

	if err := fs.MoveFilesToTrash("/", []string{"plugins"}, TrashLimits{}); !IsErrorCode(err, ErrCodeDenylistFile) {
		t.Fatalf("expected a denylist error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "plugins/secret.yml")); err != nil {
		t.Errorf("expected plugins/secret.yml to stay in place, got %v", err)
	}
	if err := fs.MoveFilesToTrash("/", []string{"other"}, TrashLimits{}); err != nil {
		t.Fatalf("expected moving other/ to the trash to work, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "other")); !os.IsNotExist(err) {
		t.Errorf("expected other/ to be gone, got %v", err)
	}
}

// The rename itself must not replace a file or an empty directory that was
// created after Rename checked that the destination was free.
func TestUnixFS_RenameDoesNotReplace(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("renameat2 is only used on Linux")
	}
	fs, root := newDenylistFs(t)
	writeAll(t, root, "src/file.txt", []byte("x"))
	writeAll(t, root, "taken.txt", []byte("keep"))
	writeAll(t, root, "a.txt", []byte("a"))
	if err := os.Mkdir(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := fs.Rename("src", "empty"); !errors.Is(err, ufs.ErrExist) {
		t.Errorf("expected renaming onto an empty directory to fail with ErrExist, got %v", err)
	}
	if err := fs.Rename("a.txt", "taken.txt"); !errors.Is(err, ufs.ErrExist) {
		t.Errorf("expected renaming onto a file to fail with ErrExist, got %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "taken.txt")); string(b) != "keep" {
		t.Errorf("expected taken.txt to be left alone, got %q", b)
	}
	if err := fs.Rename("src", "moved"); err != nil {
		t.Errorf("expected a plain rename to work, got %v", err)
	}
}
