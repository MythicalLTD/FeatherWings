//go:build unix

package ufs_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/mythicalltd/featherwings/internal/ufs"
)

func TestWalkDiratStopsAtMaximumDepth(t *testing.T) {
	fs, err := newTestUnixFS()
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Cleanup()
	if err := os.MkdirAll(fs.Root+strings.Repeat("/d", 300), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(fs.Root+"/z", 0o755); err != nil {
		t.Fatal(err)
	}

	dirfd, name, closeFd, err := fs.SafePath("/")
	defer closeFd()
	if err != nil {
		t.Fatal(err)
	}
	var tooDeep, visited int
	var sibling bool
	err = fs.WalkDirat(dirfd, name, func(_ int, _, relative string, _ ufs.DirEntry, err error) error {
		if errors.Is(err, ufs.ErrWalkTooDeep) {
			tooDeep++
			return ufs.SkipDir
		}
		visited++
		sibling = sibling || relative == "z"
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// The root, 256 levels below it, and the sibling.
	if tooDeep != 1 || visited != 258 || !sibling {
		t.Fatalf("too deep: %d, visited: %d, sibling: %v", tooDeep, visited, sibling)
	}
}

func TestLongPathsAreRefused(t *testing.T) {
	fs, err := newTestUnixFS()
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Cleanup()

	long := strings.Repeat("a/", 1<<20)
	if _, err := fs.MkdirAll(long, 0o755); !errors.Is(err, unix.ENAMETOOLONG) {
		t.Fatalf("MkdirAll: %v", err)
	}
	if _, err := fs.Stat(long); !errors.Is(err, unix.ENAMETOOLONG) {
		t.Fatalf("Stat: %v", err)
	}
	if _, err := fs.MkdirAll(strings.Repeat("a/", 100), 0o755); err != nil {
		t.Fatal(err)
	}
}
