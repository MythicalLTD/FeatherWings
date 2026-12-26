package networkmanager

import (
	"path/filepath"
	"os"
	"testing"
	"runtime"
)

func TestLoadOrCreateNodeIdentityIsStableAndPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "node-id")
	first, err := LoadOrCreateNodeIdentity(path)
	if err != nil { t.Fatal(err) }
	second, err := LoadOrCreateNodeIdentity(path)
	if err != nil { t.Fatal(err) }
	if first != second { t.Fatalf("node identity changed across reads: %q != %q", first, second) }
	info, err := os.Stat(path)
	if err != nil { t.Fatal(err) }
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 { t.Fatalf("node identity permissions are %o, want 0600", info.Mode().Perm()) }
}
