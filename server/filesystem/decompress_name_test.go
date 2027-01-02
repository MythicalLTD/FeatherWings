package filesystem

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A compressed file is never written over itself, whatever its name is.
func TestDecompressSingleFileKeepsSource(t *testing.T) {
	want := bytes.Repeat([]byte("level data "), 30_000)
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, err := w.Write(want)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	for source, target := range map[string]string{
		"level.dat":  "level.dat.decompressed",
		"LOG.GZ":     "LOG",
		"log.txt.gz": "log.txt",
		".gz":        ".gz.decompressed",
	} {
		t.Run(source, func(t *testing.T) {
			fs, rfs := NewFs()
			root := filepath.Join(rfs.root, "server")
			require.NoError(t, os.WriteFile(filepath.Join(root, source), gz.Bytes(), 0o644))

			require.NoError(t, fs.DecompressFile(context.Background(), "/", source))

			got, err := os.ReadFile(filepath.Join(root, source))
			require.NoError(t, err)
			require.True(t, bytes.Equal(gz.Bytes(), got), "the source file changed")
			got, err = os.ReadFile(filepath.Join(root, target))
			require.NoError(t, err)
			require.True(t, bytes.Equal(want, got))
		})
	}
}
