package remote

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A request error without a response has no status code.
func TestRequestErrorStatusCodeWithoutResponse(t *testing.T) {
	if got := (&RequestError{}).StatusCode(); got != 0 {
		t.Fatalf("expected status code 0 without a response, got %d", got)
	}
}

// Custom headers from the configuration never replace the headers Wings sets
// itself, whatever their capitalisation.
func TestCustomHeadersDoNotReplaceCriticalHeaders(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		rw.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(srv.URL, WithCredentials("id", "token"), WithCustomHeaders(map[string]string{
		"authorization":   "Bearer stolen",
		"content-type":    "text/plain",
		"user-agent":      "other",
		"accept":          "text/html",
		"X-Custom-Header": "custom-value",
	})).(*client)
	if _, err := c.requestOnce(context.Background(), http.MethodGet, "/test", nil); err != nil {
		t.Fatal(err)
	}

	if v := got.Get("Authorization"); v != "Bearer id.token" {
		t.Errorf("unexpected Authorization header %q", v)
	}
	if v := got.Get("Content-Type"); v != "application/json" {
		t.Errorf("unexpected Content-Type header %q", v)
	}
	if v := got.Get("Accept"); v != "application/json" {
		t.Errorf("unexpected Accept header %q", v)
	}
	if v := got.Get("User-Agent"); v == "other" {
		t.Errorf("User-Agent was replaced by a custom header")
	}
	if v := got.Get("X-Custom-Header"); v != "custom-value" {
		t.Errorf("expected the custom header to be sent, got %q", v)
	}
}
