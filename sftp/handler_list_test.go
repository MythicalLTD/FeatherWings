package sftp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apex/log"
	pkgsftp "github.com/pkg/sftp"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/server"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

func TestFilelistHidesDenylistedNames(t *testing.T) {
	config.Set(&config.Configuration{AuthenticationToken: "test-token"})
	srv, err := server.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	fs, err := filesystem.New(root, 0, []string{"secret.txt", "hidden/"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fs.UnixFS().Close() })
	for name, content := range map[string]string{
		"secret.txt":   "no",
		"hidden/a.txt": "no",
		"open.txt":     "ok",
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	h := Handler{
		server:      srv,
		fs:          fs,
		permissions: []string{"*"},
		logger:      log.WithField("test", t.Name()),
	}
	entries, err := h.Filelist(&pkgsftp.Request{Method: "List", Filepath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	infos := make([]os.FileInfo, 8)
	n, _ := entries.ListAt(infos, 0)
	names := make([]string, 0, n)
	for i := 0; i < n; i++ {
		names = append(names, infos[i].Name())
	}
	if n != 1 || names[0] != "open.txt" {
		t.Fatalf("expected only open.txt, got %v", names)
	}
}
