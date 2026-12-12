package docker

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/docker/docker/client"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/events"
	"github.com/mythicalltd/featherwings/system"
)

// createDaemon is a fake Docker daemon that records container creation.
type createDaemon struct {
	mu      sync.Mutex
	body    map[string]any
	created bool
	order   *[]string
}

func (d *createDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/containers/srv-1/json"):
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"No such container: srv-1"}`))
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/containers/create"):
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &d.body)
		d.created = true
		*d.order = append(*d.order, "create")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"srv-1","Warnings":[]}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"not found"}`))
	}
}

// fakeAgent is a FeatherProxy agent that knows one server.
type fakeAgent struct {
	mu       sync.Mutex
	networks bool
	order    *[]string
}

func (a *fakeAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer agent-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/srv-1":
		*a.order = append(*a.order, "info")
		if !a.networks {
			_, _ = w.Write([]byte(`{"server_uuid":"srv-1","networks":[],"env":{},"dns":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"server_uuid":"srv-1","networks":[{"network":"mc","ip":"10.200.1.10","gateway":"10.200.1.1"}],
			"env":{"FEATHERPROXY_IP":"10.200.1.10","FEATHERPROXY_HOSTNAME":"proxy.mc.internal"},"dns":["10.200.1.1"]}`))
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/servers/srv-1/attach":
		*a.order = append(*a.order, "attach")
		_, _ = w.Write([]byte(`{}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newCreateEnvironment(t *testing.T, fp config.FeatherProxyConfiguration) (*Environment, *createDaemon) {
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
	cfg.Docker.Network.Dns = []string{"1.1.1.1"}
	// The fast inspect path keeps the first Docker client it sees; use the
	// client of this test instead.
	cfg.Docker.UsePerformantInspect = false
	cfg.FeatherProxy = fp
	config.Set(cfg)

	order := &[]string{}
	d := &createDaemon{order: order}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	cli, err := client.NewClientWithOpts(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()), client.WithVersion("1.47"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	e := &Environment{
		Id:            "srv-1",
		Configuration: environment.NewConfiguration(environment.Settings{Allocations: environment.Allocations{DefaultMapping: &environment.DefaultAllocationMapping{Ip: "127.0.0.1", Port: 25565}}}, []string{"SERVER_MEMORY=1024", "FEATHERPROXY_IP=user-value"}),
		meta:          &Metadata{Image: "~local/image:latest"},
		client:        cli,
		st:            system.NewAtomicString(environment.ProcessOfflineState),
		emitter:       events.NewBus(),
	}
	return e, d
}

func createdEnv(d *createDaemon) []string {
	var out []string
	for _, v := range d.body["Env"].([]any) {
		out = append(out, v.(string))
	}
	return out
}

func createdDNS(d *createDaemon) []string {
	var out []string
	hc := d.body["HostConfig"].(map[string]any)
	if list, ok := hc["Dns"].([]any); ok {
		for _, v := range list {
			out = append(out, v.(string))
		}
	}
	return out
}

func TestCreateWithPrivateNetworks(t *testing.T) {
	a := &fakeAgent{networks: true}
	agent := httptest.NewServer(a)
	defer agent.Close()
	e, d := newCreateEnvironment(t, config.FeatherProxyConfiguration{Enabled: true, Url: agent.URL, Token: "agent-token", Timeout: 2})
	a.order = d.order

	if err := e.Create(); err != nil {
		t.Fatal(err)
	}
	env := strings.Join(createdEnv(d), ",")
	if !strings.Contains(env, "FEATHERPROXY_IP=10.200.1.10") || strings.Contains(env, "user-value") || !strings.Contains(env, "FEATHERPROXY_HOSTNAME=proxy.mc.internal") || !strings.Contains(env, "SERVER_MEMORY=1024") {
		t.Fatalf("unexpected env: %s", env)
	}
	if got := strings.Join(createdDNS(d), ","); got != "10.200.1.1,1.1.1.1" {
		t.Fatalf("expected the internal resolver first, got %q", got)
	}
	if got := strings.Join(*d.order, ","); got != "info,create,attach" {
		t.Fatalf("expected info, create, attach; got %q", got)
	}
}

func TestCreateWithoutPrivateNetworks(t *testing.T) {
	a := &fakeAgent{}
	agent := httptest.NewServer(a)
	defer agent.Close()
	e, d := newCreateEnvironment(t, config.FeatherProxyConfiguration{Enabled: true, Url: agent.URL, Token: "agent-token", Timeout: 2})
	a.order = d.order
	if err := e.Create(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(createdDNS(d), ","); got != "1.1.1.1" {
		t.Fatalf("DNS changed for a server without networks: %q", got)
	}
	if got := strings.Join(*d.order, ","); got != "info,create" {
		t.Fatalf("expected no attach, got %q", got)
	}
}

func TestCreateDisabledDoesNotCallAgent(t *testing.T) {
	e, d := newCreateEnvironment(t, config.FeatherProxyConfiguration{Url: "http://127.0.0.1:1", Token: "t"})
	if err := e.Create(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*d.order, ","); got != "create" {
		t.Fatalf("got %q", got)
	}
}

func TestCreateAgentDown(t *testing.T) {
	e, d := newCreateEnvironment(t, config.FeatherProxyConfiguration{Enabled: true, Url: "http://127.0.0.1:1", Token: "t", Timeout: 1})
	if err := e.Create(); err != nil {
		t.Fatalf("an unreachable optional agent must not stop the server: %v", err)
	}
	if !d.created {
		t.Fatal("container was not created")
	}

	e, d = newCreateEnvironment(t, config.FeatherProxyConfiguration{Enabled: true, Url: "http://127.0.0.1:1", Token: "t", Timeout: 1, Required: true})
	if err := e.Create(); err == nil {
		t.Fatal("expected an error when the agent is required")
	}
	if d.created {
		t.Fatal("container must not be created when the required agent is down")
	}
}
