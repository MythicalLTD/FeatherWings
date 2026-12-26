package featherproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mythicalltd/featherwings/config"
)

func agent(t *testing.T, token string, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			calls.Add(1)
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/system":
			_ = json.NewEncoder(w).Encode(System{NodeID: "node-a", PublicKey: "key", Capabilities: map[string]bool{"private_networks": true}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/abc":
			_ = json.NewEncoder(w).Encode(ServerInfo{
				ServerUUID: "abc",
				Networks:   []ServerNetwork{{Network: "mc", IP: "10.200.1.10", Gateway: "10.200.1.1"}},
				Env:        map[string]string{"FEATHERPROXY_IP": "10.200.1.10"},
				DNS:        []string{"10.200.1.1"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/servers/abc/attach":
			_ = json.NewEncoder(w).Encode(map[string]bool{"attached": true})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/servers/abc":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestClient(t *testing.T) {
	srv := agent(t, "secret", nil)
	c, err := New(srv.URL+"/", "secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sys, err := c.System(ctx)
	if err != nil || sys.NodeID != "node-a" || !sys.Capabilities["private_networks"] {
		t.Fatalf("system: %+v %v", sys, err)
	}
	info, err := c.Server(ctx, "abc")
	if err != nil || len(info.Networks) != 1 || info.Env["FEATHERPROXY_IP"] != "10.200.1.10" {
		t.Fatalf("server: %+v %v", info, err)
	}
	if err := c.Attach(ctx, "abc"); err != nil {
		t.Fatal(err)
	}
	if err := c.Detach(ctx, "abc"); err != nil {
		t.Fatal(err)
	}
	var e *Error
	if _, err := c.Server(ctx, "missing"); !errors.As(err, &e) || e.Status != 404 || e.Message != "not found" {
		t.Fatalf("expected agent error, got %v", err)
	}

	bad, _ := New(srv.URL, "wrong", time.Second)
	if _, err := bad.System(ctx); !errors.As(err, &e) || e.Status != 401 {
		t.Fatalf("expected 401, got %v", err)
	}
}


func TestRedirectPolicyRequiresSameOrigin(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want bool
	}{
		{name: "same origin", a: "https://agent.example:8443", b: "https://agent.example:8443/api/v1/system", want: true},
		{name: "default port equivalence", a: "https://agent.example", b: "https://agent.example:443/next", want: true},
		{name: "scheme downgrade", a: "https://agent.example", b: "http://agent.example/next"},
		{name: "different host", a: "https://agent.example", b: "https://other.example/next"},
		{name: "different port", a: "https://agent.example:8443", b: "https://agent.example:9443/next"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := url.Parse(tt.a)
			if err != nil { t.Fatal(err) }
			b, err := url.Parse(tt.b)
			if err != nil { t.Fatal(err) }
			if got := sameOrigin(a, b); got != tt.want {
				t.Fatalf("sameOrigin(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestClientDoesNotForwardTokenAcrossRedirectOrigin(t *testing.T) {
	var destinationCalls atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		destinationCalls.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Errorf("authorization header crossed origin boundary: %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer destination.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/stolen", http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	c, err := New(source.URL, "sensitive-token", time.Second)
	if err != nil { t.Fatal(err) }
	if _, err := c.System(context.Background()); err == nil {
		t.Fatal("expected cross-origin redirect to be rejected")
	}
	if got := destinationCalls.Load(); got != 0 {
		t.Fatalf("redirect destination was contacted %d times; want 0", got)
	}
}

func TestClientAllowsSameOriginRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v1/system" {
			http.Redirect(w, r, "/api/v1/system-final", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path != "/api/v1/system-final" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(System{NodeID: "node-a"})
	}))
	defer srv.Close()

	c, err := New(srv.URL, "secret", time.Second)
	if err != nil { t.Fatal(err) }
	system, err := c.System(context.Background())
	if err != nil || system.NodeID != "node-a" {
		t.Fatalf("same-origin redirect failed: system=%+v err=%v", system, err)
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New("ftp://x", "t", 0); err == nil { t.Fatal("expected invalid scheme error") }
	if _, err := New("http://192.0.2.10:8443", "t", 0); err == nil { t.Fatal("non-loopback agent URLs must require HTTPS") }
	if _, err := New("https://agent.example:8443", "t", 0); err != nil { t.Fatalf("HTTPS remote agent URL should be accepted: %v", err) }
	if _, err := New("http://127.0.0.1:8443", "", 0); err == nil {
		t.Fatal("expected missing token error")
	}
}

func TestFromConfigReadsAgentToken(t *testing.T) {
	if _, err := FromConfig(config.FeatherProxyConfiguration{}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
	file := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(file, []byte("node_id: node-a\napi:\n  port: 8443\n  token: from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := agent(t, "from-file", nil)
	c, err := FromConfig(config.FeatherProxyConfiguration{Enabled: true, Url: srv.URL, ConfigFile: file, Timeout: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.System(context.Background()); err != nil {
		t.Fatal(err)
	}
	// An explicit token wins over the file.
	c, err = FromConfig(config.FeatherProxyConfiguration{Enabled: true, Url: srv.URL, Token: "other", ConfigFile: file})
	if err != nil || c.token != "other" {
		t.Fatalf("expected explicit token, got %v", err)
	}
	if _, err := FromConfig(config.FeatherProxyConfiguration{Enabled: true, Url: srv.URL, ConfigFile: filepath.Join(t.TempDir(), "missing.yml")}); err == nil {
		t.Fatal("expected error for a missing agent configuration")
	}
}

func TestMergeEnv(t *testing.T) {
	got := MergeEnv([]string{"A=1", "FEATHERPROXY_IP=old", "B=2"}, map[string]string{"FEATHERPROXY_IP": "10.0.0.2", "FEATHERPROXY_DNS": "10.0.0.1"})
	want := []string{"A=1", "B=2", "FEATHERPROXY_DNS=10.0.0.1", "FEATHERPROXY_IP=10.0.0.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := MergeEnv([]string{"A=1"}, nil); !reflect.DeepEqual(got, []string{"A=1"}) {
		t.Fatalf("got %v", got)
	}
}

func TestMergeDNS(t *testing.T) {
	if got := MergeDNS([]string{"10.0.0.1"}, []string{"1.1.1.1", "10.0.0.1"}); !reflect.DeepEqual(got, []string{"10.0.0.1", "1.1.1.1"}) {
		t.Fatalf("got %v", got)
	}
	if got := MergeDNS(nil, nil); got != nil {
		t.Fatalf("expected nil so Docker keeps its own resolver, got %v", got)
	}
}

func TestAvailableIsCached(t *testing.T) {
	var calls atomic.Int32
	srv := agent(t, "secret", &calls)
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WINGS_TOKEN_ID", "")
	t.Setenv("WINGS_TOKEN", "")
	cfg.AuthenticationTokenId = "id"
	cfg.AuthenticationToken = "token"
	if err := cfg.ResolveToken(false); err != nil {
		t.Fatal(err)
	}
	config.Set(cfg)
	resetAvailability()
	if Available() {
		t.Fatal("disabled integration must not be available")
	}
	config.Update(func(c *config.Configuration) {
		c.FeatherProxy = config.FeatherProxyConfiguration{Enabled: true, Url: srv.URL, Token: "secret", Timeout: 1}
	})
	resetAvailability()
	if !Available() || !Available() {
		t.Fatal("expected agent to be available")
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one call to the agent, got %d", calls.Load())
	}
}
