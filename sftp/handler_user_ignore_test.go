package sftp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	pkgsftp "github.com/pkg/sftp"

	"github.com/mythicalltd/featherwings/router/tokens"
)

// newUserIgnoreTestHandler returns a handler for a user with the given
// ignored_files patterns, and the server's root directory.
func newUserIgnoreTestHandler(t *testing.T, patterns ...string) (*Handler, string) {
	t.Helper()
	h, root := newDenylistTestHandler(t)
	h.server.Config().Uuid = "00000000-0000-4000-8000-" + fmt.Sprintf("%012d", time.Now().UnixNano()%1_000_000_000_000)
	h.ignoredBase = patterns
	h.authAt = time.Now()
	h.events = &eventHandler{user: "user-" + t.Name(), server: h.server.ID()}
	return h, root
}

func TestUserIgnoreHidesEntriesFromListings(t *testing.T) {
	h, root := newUserIgnoreTestHandler(t, "*.env", "secrets/*", "plugins/Private/**")
	writeTestFile(t, root, ".env", "A=1")
	writeTestFile(t, root, "server.properties", "motd=hi")
	writeTestFile(t, root, "secrets/key.pem", "k")
	writeTestFile(t, root, "plugins/Private/cfg.yml", "x")
	writeTestFile(t, root, "plugins/Public/cfg.yml", "y")

	lister, err := h.Filelist(pkgsftp.NewRequest("List", "/"))
	if err != nil {
		t.Fatal(err)
	}
	names := listNames(t, lister)
	if names[".env"] || !names["server.properties"] || !names["secrets"] || !names["plugins"] {
		t.Fatalf("unexpected root listing: %v", names)
	}

	lister, err = h.Filelist(pkgsftp.NewRequest("List", "/secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if names := listNames(t, lister); len(names) != 0 {
		t.Fatalf("expected secrets/ to look empty, got %v", names)
	}

	lister, err = h.Filelist(pkgsftp.NewRequest("List", "/plugins"))
	if err != nil {
		t.Fatal(err)
	}
	names = listNames(t, lister)
	if names["Private"] || !names["Public"] {
		t.Fatalf("unexpected plugins listing: %v", names)
	}

	if _, err := h.Filelist(pkgsftp.NewRequest("List", "/plugins/Private")); !errors.Is(err, pkgsftp.ErrSSHFxPermissionDenied) {
		t.Fatalf("expected listing a hidden directory to be denied, got %v", err)
	}
	if _, err := h.Filelist(pkgsftp.NewRequest("Stat", "/.env")); !errors.Is(err, pkgsftp.ErrSSHFxNoSuchFile) {
		t.Fatalf("expected stat of a hidden file to report no such file, got %v", err)
	}
}

func listNames(t *testing.T, l pkgsftp.ListerAt) map[string]bool {
	t.Helper()
	buf := make([]os.FileInfo, 64)
	n, err := l.ListAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, fi := range buf[:n] {
		out[fi.Name()] = true
	}
	return out
}

func TestUserIgnoreBlocksReadWriteAndCommands(t *testing.T) {
	h, root := newUserIgnoreTestHandler(t, "*.env", "data/secrets/*")
	writeTestFile(t, root, "app/.env", "A=1")
	writeTestFile(t, root, "data/secrets/token", "t")
	writeTestFile(t, root, "data/world/level.dat", "w")
	writeTestFile(t, root, "ok.txt", "ok")

	if _, err := h.Fileread(pkgsftp.NewRequest("Get", "/app/.env")); !errors.Is(err, pkgsftp.ErrSSHFxPermissionDenied) {
		t.Fatalf("read: expected permission denied, got %v", err)
	}
	if _, err := h.Fileread(pkgsftp.NewRequest("Get", "/data/../data/secrets/token")); !errors.Is(err, pkgsftp.ErrSSHFxPermissionDenied) {
		t.Fatalf("read with parent reference: expected permission denied, got %v", err)
	}
	if h.open.Load() != 0 {
		t.Fatalf("expected no open file slots after denied reads, got %d", h.open.Load())
	}
	r, err := h.Fileread(pkgsftp.NewRequest("Get", "/ok.txt"))
	if err != nil {
		t.Fatalf("read of an allowed file failed: %v", err)
	}
	_ = r.(io.Closer).Close()

	if _, err := h.Filewrite(pkgsftp.NewRequest("Put", "/new.env")); !errors.Is(err, pkgsftp.ErrSSHFxPermissionDenied) {
		t.Fatalf("write: expected permission denied, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "new.env")); !os.IsNotExist(err) {
		t.Fatalf("expected new.env not to be created, got %v", err)
	}

	cases := []struct {
		method, from, to string
	}{
		{"Remove", "/app/.env", ""},
		{"Rename", "/app/.env", "/app/env.txt"},
		{"Rename", "/ok.txt", "/ok.env"},
		{"Rename", "/data", "/data2"},
		{"Rmdir", "/data", ""},
		{"Setstat", "/data/secrets/token", ""},
		{"Symlink", "/data/secrets/token", "/link"},
		{"Mkdir", "/data/secrets/sub", ""},
	}
	for _, c := range cases {
		req := pkgsftp.NewRequest(c.method, c.from)
		req.Target = c.to
		if err := h.Filecmd(req); !errors.Is(err, pkgsftp.ErrSSHFxPermissionDenied) {
			t.Errorf("%s %s -> %s: expected permission denied, got %v", c.method, c.from, c.to, err)
		}
	}
	for _, p := range []string{"app/.env", "data/secrets/token", "ok.txt"} {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("expected %s to stay in place, got %v", p, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "link")); !os.IsNotExist(err) {
		t.Errorf("expected no link to be created, got %v", err)
	}

	// A directory without protected contents can still be renamed and removed.
	req := pkgsftp.NewRequest("Rename", "/data/world")
	req.Target = "/data/world2"
	if err := h.Filecmd(req); !errors.Is(err, pkgsftp.ErrSSHFxOk) {
		t.Fatalf("rename of an allowed directory failed: %v", err)
	}
}

func TestUserIgnoreUsesPatternsPushedAfterLogin(t *testing.T) {
	h, root := newUserIgnoreTestHandler(t)
	writeTestFile(t, root, "notes.txt", "n")
	r, err := h.Fileread(pkgsftp.NewRequest("Get", "/notes.txt"))
	if err != nil {
		t.Fatalf("expected access without patterns, got %v", err)
	}
	_ = r.(io.Closer).Close()

	time.Sleep(time.Millisecond)
	tokens.SetPushedPermissions(h.server.ID(), h.events.user, []string{"*"}, []string{"notes.txt"})
	t.Cleanup(func() { tokens.ClearPushedPermissions(h.server.ID(), h.events.user) })
	if _, err := h.Fileread(pkgsftp.NewRequest("Get", "/notes.txt")); !errors.Is(err, pkgsftp.ErrSSHFxPermissionDenied) {
		t.Fatalf("expected pushed patterns to apply to the open session, got %v", err)
	}

	// A session that authenticated after the push uses its own patterns.
	h.authAt = time.Now().Add(time.Second)
	r, err = h.Fileread(pkgsftp.NewRequest("Get", "/notes.txt"))
	if err != nil {
		t.Fatalf("expected a newer session to use its own patterns, got %v", err)
	}
	_ = r.(io.Closer).Close()
}
