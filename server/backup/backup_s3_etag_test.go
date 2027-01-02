package backup

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestS3PartWithoutETagIsRefused(t *testing.T) {
	for _, etag := range []string{"", `"abc"`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if etag != "" {
				w.Header().Set("ETag", etag)
			}
		}))
		section := io.NewSectionReader(bytes.NewReader([]byte("part")), 0, 4)
		got, err := newS3FileUploader(1).uploadPart(context.Background(), srv.URL, section, 4)
		srv.Close()
		require.Equal(t, etag, got)
		require.Equal(t, etag == "", err != nil)
	}
}
