package archiverext

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zip"
)

// makeDeepZip returns an archive with n empty files, each nested depth folders
// deep below its own top-level folder.
func makeDeepZip(t *testing.T, n, depth int) *zip.Reader {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("r%d/", i) + strings.Repeat("a/", depth) + "f"
		if _, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestZipFSRefusesArchivesTooExpensiveToIndex(t *testing.T) {
	z := NewZipFS(makeDeepZip(t, 300, 2000))
	start := time.Now()
	_, err := fs.ReadDir(z, ".")
	if !errors.Is(err, ErrArchiveTooComplex) {
		t.Fatalf("expected ErrArchiveTooComplex, got %v", err)
	}
	if _, err := z.Open("r0"); !errors.Is(err, ErrArchiveTooComplex) {
		t.Fatalf("expected Open to return ErrArchiveTooComplex, got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("indexing took %s", d)
	}
}

func TestZipFSRefusesOverlongEntryNames(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	if _, err := w.Create(strings.Repeat("b", maxEntryNameLength+1)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.ReadDir(NewZipFS(r), "."); !errors.Is(err, ErrArchiveTooComplex) {
		t.Fatalf("expected ErrArchiveTooComplex, got %v", err)
	}
}

func TestZipFSIndexesSharedFoldersOnce(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	deep := strings.Repeat("d/", 1000)
	for i := 0; i < 2000; i++ {
		if _, err := w.Create(fmt.Sprintf("%sfile%d", deep, i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	z := NewZipFS(r)
	entries, err := fs.ReadDir(z, strings.TrimSuffix(deep, "/"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2000 {
		t.Fatalf("expected 2000 entries, got %d", len(entries))
	}
	top, err := fs.ReadDir(z, ".")
	if err != nil || len(top) != 1 || top[0].Name() != "d" || !top[0].IsDir() {
		t.Fatalf("unexpected top level %v, %v", top, err)
	}
}
