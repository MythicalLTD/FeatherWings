package router

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/mythicalltd/featherwings/config"
)

func TestFeatherProxyAllowed(t *testing.T) {
	allowed := [][2]string{
		{"GET", "/system"}, {"GET", "/topology"}, {"PUT", "/topology"}, {"GET", "/peers"},
		{"GET", "/networks"}, {"GET", "/proxies"}, {"GET", "/servers/0b3c-11"},
		{"POST", "/servers/0b3c-11/attach"}, {"DELETE", "/servers/0b3c-11"},
	}
	for _, a := range allowed {
		if !featherProxyAllowed(a[0], a[1]) {
			t.Errorf("%s %s should be allowed", a[0], a[1])
		}
	}
	denied := [][2]string{
		{"PUT", "/system"}, {"DELETE", "/topology"}, {"GET", "/servers/../system"},
		{"GET", "/servers/a/b"}, {"POST", "/servers/a"}, {"GET", "/metrics"}, {"GET", "/../healthz"},
	}
	for _, d := range denied {
		if featherProxyAllowed(d[0], d[1]) {
			t.Errorf("%s %s should be denied", d[0], d[1])
		}
	}
}

func featherProxyTestRouter(t *testing.T, fp config.FeatherProxyConfiguration) *gin.Engine {
	t.Helper()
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
	cfg.FeatherProxy = fp
	config.Set(cfg)
	r := gin.New()
	r.Any("/api/featherproxy/*path", proxyFeatherProxy)
	return r
}

func TestProxyFeatherProxyDisabled(t *testing.T) {
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/featherproxy/system", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", w.Code)
	}
}

func TestProxyFeatherProxyForwards(t *testing.T) {
	var gotBody, gotAuth, gotPath string
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.Method + " " + r.URL.Path
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"stale revision"}`))
	}))
	defer agent.Close()
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{Enabled: true, Url: agent.URL, Token: "agent-token", Timeout: 2})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/api/featherproxy/topology", strings.NewReader(`{"revision":1}`)))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "stale revision") {
		t.Fatalf("expected the agent's 409 to pass through, got %d %s", w.Code, w.Body.String())
	}
	if gotAuth != "Bearer agent-token" || gotPath != "PUT /api/v1/topology" || gotBody != `{"revision":1}` {
		t.Fatalf("unexpected forwarded request: %q %q %q", gotAuth, gotPath, gotBody)
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/featherproxy/metrics", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for a route outside the allowlist, got %d", w.Code)
	}
}

func TestProxyFeatherProxyUnreachable(t *testing.T) {
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{Enabled: true, Url: "http://127.0.0.1:1", Token: "t", Timeout: 1})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/featherproxy/system", nil))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", w.Code)
	}
}
