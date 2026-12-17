package router

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/internal/featherproxy"
	"github.com/mythicalltd/featherwings/networkmanager"
)

func TestFeatherProxyAllowed(t *testing.T) {
	allowed := [][2]string{{"GET", "/system"}, {"GET", "/topology"}, {"PUT", "/topology"}, {"GET", "/peers"}, {"GET", "/networks"}, {"GET", "/proxies"}, {"GET", "/servers/0b3c-11"}, {"POST", "/servers/0b3c-11/attach"}, {"DELETE", "/servers/0b3c-11"}}
	for _, a := range allowed { if !featherProxyAllowed(a[0], a[1]) { t.Errorf("%s %s should be allowed", a[0], a[1]) } }
	denied := [][2]string{{"PUT", "/system"}, {"DELETE", "/topology"}, {"GET", "/servers/../system"}, {"GET", "/servers/a/b"}, {"POST", "/servers/a"}, {"GET", "/metrics"}, {"GET", "/../healthz"}}
	for _, d := range denied { if featherProxyAllowed(d[0], d[1]) { t.Errorf("%s %s should be denied", d[0], d[1]) } }
}

func featherProxyTestRouter(t *testing.T, fp config.FeatherProxyConfiguration) *gin.Engine {
	t.Helper()
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml")); if err != nil { t.Fatal(err) }
	t.Setenv("WINGS_TOKEN_ID", ""); t.Setenv("WINGS_TOKEN", "")
	cfg.AuthenticationTokenId = "id"; cfg.AuthenticationToken = "token"
	if err := cfg.ResolveToken(false); err != nil { t.Fatal(err) }
	cfg.FeatherProxy = fp; config.Set(cfg)
	r := gin.New(); r.Any("/api/featherproxy/*path", proxyFeatherProxy)
	return r
}

func TestProxyFeatherProxyDisabled(t *testing.T) {
	previous := networkmanager.Default(); networkmanager.SetDefault(nil); defer networkmanager.SetDefault(previous)
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{})
	w := httptest.NewRecorder(); r.ServeHTTP(w, httptest.NewRequest("GET", "/api/featherproxy/system", nil))
	if w.Code != http.StatusServiceUnavailable { t.Fatalf("expected 503, got %d", w.Code) }
}

type fakeFeatherProxyClient struct {
	mu sync.Mutex
	topology []byte
	puts int
	putStatus int
}

func (f *fakeFeatherProxyClient) System(context.Context) (*featherproxy.System, error) {
	f.mu.Lock(); defer f.mu.Unlock()
	var topology struct { Revision uint64 `json:"revision"` }
	if err := json.Unmarshal(f.topology, &topology); err != nil { return nil, err }
	return &featherproxy.System{Revision: topology.Revision, Capabilities: map[string]bool{"private_networks": true}}, nil
}

func (f *fakeFeatherProxyClient) Do(_ context.Context, method, path string, _ url.Values, body io.Reader) (*http.Response, error) {
	f.mu.Lock(); defer f.mu.Unlock()
	status := http.StatusOK
	var responseBody string
	switch {
	case method == http.MethodGet && path == "/api/v1/topology": responseBody = string(f.topology)
	case method == http.MethodPut && path == "/api/v1/topology":
		data, err := io.ReadAll(body); if err != nil { return nil, err }
		if f.putStatus != 0 && f.putStatus != http.StatusOK { status = f.putStatus; responseBody = `{"error":"rejected"}` } else { f.topology = append([]byte(nil), data...); f.puts++; responseBody = `{"success":true}` }
	default: status = http.StatusNotFound; responseBody = `{"error":"not found"}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(responseBody))}, nil
}

func featherProxyTopology(revision uint64, publicKey string) []byte {
	key := make([]byte, 32)
	for i := range key { key[i] = byte(len(publicKey)) }
	publicKey = base64.StdEncoding.EncodeToString(key)
	return []byte(`{"revision":` + strconv.FormatUint(revision, 10) + `,"mesh":{"subnet":"100.96.0.0/16"},"peers":[{"id":"node-a","public_key":"` + publicKey + `","mesh_ip":"100.96.0.1"}],"networks":[],"proxies":[]}`)
}

type featherProxyRouterTestInspector struct{}

func (featherProxyRouterTestInspector) Inspect(context.Context) (networkmanager.HostSnapshot, error) {
	return networkmanager.HostSnapshot{}, nil
}

func installFeatherProxyTestManager(t *testing.T, client *fakeFeatherProxyClient) {
	t.Helper()
	previous := networkmanager.Default()
	manager, err := networkmanager.New(networkmanager.Options{Inspector: featherProxyRouterTestInspector{}, Drivers: []networkmanager.Driver{networkmanager.NewFeatherProxyTopologyDriver(client)}})
	if err != nil { t.Fatal(err) }
	networkmanager.SetDefault(manager)
	t.Cleanup(func() { networkmanager.SetDefault(previous) })
}

func TestProxyFeatherProxyTopologyUsesTransactionalManager(t *testing.T) {
	agent := &fakeFeatherProxyClient{topology: featherProxyTopology(1, "node-key")}
	installFeatherProxyTestManager(t, agent)
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{Enabled: true, Url: "http://127.0.0.1:1", Token: "agent-token", Timeout: 2})
	requested := featherProxyTopology(2, "node-key")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/featherproxy/topology", strings.NewReader(string(requested))))
	if w.Code != http.StatusOK { t.Fatalf("expected transactional topology success, got %d: %s", w.Code, w.Body.String()) }
	if agent.puts != 1 { t.Fatalf("expected exactly one agent topology update, got %d", agent.puts) }
	var applied struct { Revision uint64 `json:"revision"` }
	if err := json.Unmarshal(agent.topology, &applied); err != nil { t.Fatal(err) }
	if applied.Revision != 2 { t.Fatalf("expected topology revision 2, got %d", applied.Revision) }
}

func TestProxyFeatherProxyTopologyRejectsPublicPeerIdentityChange(t *testing.T) {
	agent := &fakeFeatherProxyClient{topology: featherProxyTopology(1, "node-key")}
	installFeatherProxyTestManager(t, agent)
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{Enabled: true, Url: "http://127.0.0.1:1", Token: "agent-token", Timeout: 2})
	requested := featherProxyTopology(2, "different-public-key")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/featherproxy/topology", strings.NewReader(string(requested))))
	if w.Code != http.StatusUnprocessableEntity { t.Fatalf("expected immutable public identity conflict (422), got %d: %s", w.Code, w.Body.String()) }
	if agent.puts != 0 { t.Fatalf("unsafe topology must not reach agent, got %d writes", agent.puts) }
}

func TestProxyFeatherProxyForwardsReadOnlyRequests(t *testing.T) {
	var gotAuth, gotPath string
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization"); gotPath = r.Method + " " + r.URL.Path
		w.Header().Set("Content-Type", "application/json"); w.WriteHeader(http.StatusConflict); _, _ = w.Write([]byte(`{"error":"stale revision"}`))
	}))
	defer agent.Close()
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{Enabled: true, Url: agent.URL, Token: "agent-token", Timeout: 2})
	w := httptest.NewRecorder(); r.ServeHTTP(w, httptest.NewRequest("GET", "/api/featherproxy/system", nil))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "stale revision") { t.Fatalf("expected agent response passthrough, got %d %s", w.Code, w.Body.String()) }
	if gotAuth != "Bearer agent-token" || gotPath != "GET /api/v1/system" { t.Fatalf("unexpected forwarded request: %q %q", gotAuth, gotPath) }
	w = httptest.NewRecorder(); r.ServeHTTP(w, httptest.NewRequest("GET", "/api/featherproxy/metrics", nil))
	if w.Code != http.StatusNotFound { t.Fatalf("expected 404 for disallowed route, got %d", w.Code) }
}

func TestProxyFeatherProxyUnreachable(t *testing.T) {
	previous := networkmanager.Default(); networkmanager.SetDefault(nil); defer networkmanager.SetDefault(previous)
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{Enabled: true, Url: "http://127.0.0.1:1", Token: "t", Timeout: 1})
	w := httptest.NewRecorder(); r.ServeHTTP(w, httptest.NewRequest("GET", "/api/featherproxy/system", nil))
	if w.Code != http.StatusBadGateway { t.Fatalf("expected 502, got %d", w.Code) }
}

func TestProxyFeatherProxyTopologyReturns409OnlyForOlderRevision(t *testing.T) {
	previous := networkmanager.Default(); defer networkmanager.SetDefault(previous)
	initial := featherProxyTopology(2, "public-key-a")
	agent := &fakeFeatherProxyClient{topology: initial}
	manager, err := networkmanager.New(networkmanager.Options{Inspector: featherProxyRouterTestInspector{}, Drivers: []networkmanager.Driver{networkmanager.NewFeatherProxyTopologyDriver(agent)}}); if err != nil { t.Fatal(err) }
	networkmanager.SetDefault(manager)
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{Enabled:true, Url:"http://127.0.0.1:1", Token:"token"})
	w := httptest.NewRecorder(); r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/featherproxy/topology", strings.NewReader(string(featherProxyTopology(1, "public-key-a")))))
	if w.Code != http.StatusConflict { t.Fatalf("expected 409 for stale revision only, got %d: %s", w.Code, w.Body.String()) }
}

func TestProxyFeatherProxyTopologyRequiresRebaseForStaleDifferentContents(t *testing.T) {
	previous := networkmanager.Default()
	defer networkmanager.SetDefault(previous)
	agent := &fakeFeatherProxyClient{topology: featherProxyTopology(2, "public-key-a")}
	manager, err := networkmanager.New(networkmanager.Options{Inspector: featherProxyRouterTestInspector{}, Drivers: []networkmanager.Driver{networkmanager.NewFeatherProxyTopologyDriver(agent)}})
	if err != nil { t.Fatal(err) }
	networkmanager.SetDefault(manager)
	r := featherProxyTestRouter(t, config.FeatherProxyConfiguration{Enabled: true, Url: "http://127.0.0.1:1", Token: "token"})
	requested := featherProxyTopology(1, "different-public-key")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/featherproxy/topology", strings.NewReader(string(requested))))
	if w.Code != http.StatusPreconditionFailed { t.Fatalf("expected 412 when stale contents differ from live topology, got %d: %s", w.Code, w.Body.String()) }
	if agent.puts != 0 { t.Fatalf("stale request requiring rebase must not reach agent, got %d writes", agent.puts) }
}
