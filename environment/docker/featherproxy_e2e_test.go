//go:build featherproxy_e2e

package docker

// End-to-end check of the FeatherProxy integration against a real Docker
// daemon and a real FeatherProxy agent. Run by scripts/featherproxy-e2e.sh
// inside a node; FP_E2E_UUID names the server to create and start.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/internal/featherproxy"
)

func TestFeatherProxyE2ECreate(t *testing.T) {
	uuid := os.Getenv("FP_E2E_UUID")
	wantIP := os.Getenv("FP_E2E_IP")
	wantDNS := os.Getenv("FP_E2E_GATEWAY")
	if uuid == "" {
		t.Skip("FP_E2E_UUID is not set")
	}
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.AuthenticationTokenId = "id"
	cfg.AuthenticationToken = "token"
	if err := cfg.ResolveToken(false); err != nil {
		t.Fatal(err)
	}
	// The test nodes run without IPv6.
	cfg.Docker.Network.IPv6 = false
	cfg.FeatherProxy = config.FeatherProxyConfiguration{Enabled: true, Url: "http://127.0.0.1:8443", ConfigFile: "/etc/featherproxy/config.yml", Timeout: 10}
	config.Set(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := environment.ConfigureDocker(ctx); err != nil {
		t.Fatal(err)
	}
	if !featherproxy.Available() {
		t.Fatal("private_networks feature is not reported")
	}

	e, err := New(uuid, &Metadata{Image: "~" + os.Getenv("FP_E2E_IMAGE")}, environment.NewConfiguration(environment.Settings{
		Allocations: environment.Allocations{DefaultMapping: &environment.DefaultAllocationMapping{Ip: "0.0.0.0", Port: 0}},
	}, []string{"STARTUP=sh"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Create(); err != nil {
		t.Fatal(err)
	}

	st, err := e.client.ContainerInspect(ctx, uuid)
	if err != nil {
		t.Fatal(err)
	}
	if wantIP == "" {
		// Not a member of any network: nothing of FeatherProxy is applied.
		if _, ok := st.NetworkSettings.Networks["featherproxy_mc"]; ok {
			t.Fatal("non-member attached to featherproxy_mc")
		}
		for _, v := range st.Config.Env {
			if len(v) > 13 && v[:13] == "FEATHERPROXY_" {
				t.Fatalf("non-member got %s", v)
			}
		}
		if err := e.client.ContainerStart(ctx, uuid, container.StartOptions{}); err != nil {
			t.Fatal(err)
		}
		return
	}

	// Attached with its fixed address before it starts.
	ep, ok := st.NetworkSettings.Networks["featherproxy_mc"]
	if !ok || ep.IPAMConfig == nil || ep.IPAMConfig.IPv4Address != wantIP {
		t.Fatalf("container not attached to featherproxy_mc with %s: %+v", wantIP, st.NetworkSettings.Networks)
	}
	if !slices.Contains(st.Config.Env, "FEATHERPROXY_IP="+wantIP) {
		t.Fatalf("FEATHERPROXY_IP missing from %v", st.Config.Env)
	}
	if len(st.HostConfig.DNS) == 0 || st.HostConfig.DNS[0] != wantDNS {
		t.Fatalf("internal resolver %s is not first: %v", wantDNS, st.HostConfig.DNS)
	}
	if err := e.client.ContainerStart(ctx, uuid, container.StartOptions{}); err != nil {
		t.Fatal(err)
	}
}
