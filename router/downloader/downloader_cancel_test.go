package downloader

import (
	"context"
	"errors"
	"net/url"
	"testing"
)

// A download cancelled before it starts never runs and is no longer tracked.
func TestCancelBeforeExecute(t *testing.T) {
	s := newTestServer(t, 10)
	u, err := url.Parse("http://127.0.0.1:1/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	dl := New(s, DownloadRequest{Directory: "/", URL: u})
	if ByID(dl.Identifier) == nil {
		t.Fatal("expected the download to be tracked")
	}

	dl.Cancel()
	if ByID(dl.Identifier) != nil {
		t.Fatal("expected the cancelled download not to be tracked")
	}
	if err := dl.Execute(); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected a cancelled download not to run, got %v", err)
	}
	if got := ByServer(s.ID()); len(got) != 0 {
		t.Fatalf("expected no tracked downloads, got %d", len(got))
	}
	instance.mu.Lock()
	_, kept := instance.serverCache[s.ID()]
	instance.mu.Unlock()
	if kept {
		t.Fatal("expected a server without downloads not to stay in the cache")
	}
}
