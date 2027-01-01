package networkmanager

import (
	"crypto/sha256"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mythicalltd/featherwings/internal/featherproxy"
)


func completeProxyInspector() fakeInspector {
	return fakeInspector{snapshot: HostSnapshot{
		ListenerInventoryComplete: true,
		FeatherProxy: &FeatherProxySnapshot{Enabled: true, Available: true},
	}}
}

type fakeTopologyAgent struct {
	mu sync.Mutex
	raw []byte
	puts int
	putStatus int
	systemCalls int
	failSystemCall int
}

func (f *fakeTopologyAgent) System(context.Context) (*featherproxy.System, error) {
	f.mu.Lock(); defer f.mu.Unlock()
	f.systemCalls++
	var topology struct { Revision uint64 `json:"revision"` }
	if err := json.Unmarshal(f.raw, &topology); err != nil { return nil, err }
	revision := topology.Revision
	if f.systemCalls == f.failSystemCall { revision++ }
	return &featherproxy.System{Revision: revision, Capabilities: map[string]bool{"private_networks": true}}, nil
}

func (f *fakeTopologyAgent) Do(_ context.Context, method, path string, _ url.Values, body io.Reader) (*http.Response, error) {
	f.mu.Lock(); defer f.mu.Unlock()
	status := http.StatusOK
	responseBody := `{"success":true}`
	switch {
	case method == http.MethodGet && path == "/api/v1/topology": responseBody = string(f.raw)
	case method == http.MethodPut && path == "/api/v1/topology":
		data, err := io.ReadAll(body); if err != nil { return nil, err }
		if f.putStatus != 0 && f.putStatus != http.StatusOK { status = f.putStatus; responseBody = `{"error":"rejected"}` } else { f.raw = append([]byte(nil), data...); f.puts++ }
	default: status = http.StatusNotFound; responseBody = `{"error":"not found"}`
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(responseBody)), Header: http.Header{"Content-Type": []string{"application/json"}}}, nil
}

func topologyFixture(revision uint64, meshIP, publicKey, listen, target string) []byte {
	key := make([]byte, 32)
	for i := range key { key[i] = byte(len(publicKey)) }
	publicKey = base64.StdEncoding.EncodeToString(key)
	return []byte(`{"revision":` + strconv.FormatUint(revision, 10) + `,"mesh":{"subnet":"100.96.0.0/16"},"peers":[{"id":"node-a","public_key":"` + publicKey + `","mesh_ip":"` + meshIP + `","endpoint":"198.51.100.10:51820"}],"networks":[{"id":"private-a","name":"Private A","subnet":"10.20.0.0/24","slices":{"node-a":"10.20.0.0/24"},"policy":"allow","members":[{"server_uuid":"server-a","node_id":"node-a","ip":"10.20.0.10"},{"server_uuid":"server-b","node_id":"node-a","ip":"10.20.0.11"}],"rules":[{"from":"*","to":"server-a","protocol":"any","ports":"25565-25570"}]}],"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"` + listen + `","target":"` + target + `"}]}`)
}

func TestFeatherProxyTopologyValidationAllowsInternalRouteChanges(t *testing.T) {
	previous, err := decodeFeatherProxyTopology(topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")); if err != nil { t.Fatal(err) }
	desired, err := decodeFeatherProxyTopology(topologyFixture(2, "100.96.0.2", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")); if err != nil { t.Fatal(err) }
	if err := validateFeatherProxyTopologyTransition(previous, desired); err != nil { t.Fatalf("internal peer and proxy target changes should be allowed: %v", err) }
}

func TestFeatherProxyTopologyValidationRejectsPublicPeerAndListenerChanges(t *testing.T) {
	previous, err := decodeFeatherProxyTopology(topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")); if err != nil { t.Fatal(err) }
	desired, err := decodeFeatherProxyTopology(topologyFixture(2, "100.96.0.2", "different-key", "203.0.113.10:25565", "10.20.0.11:25565")); if err != nil { t.Fatal(err) }
	if err := validateFeatherProxyTopologyTransition(previous, desired); err == nil { t.Fatal("expected peer public-key change to be rejected") }
	desired, err = decodeFeatherProxyTopology(topologyFixture(2, "100.96.0.2", "node-key", "203.0.113.11:25565", "10.20.0.11:25565")); if err != nil { t.Fatal(err) }
	if err := validateFeatherProxyTopologyTransition(previous, desired); err == nil { t.Fatal("expected public proxy listener change to be rejected") }
}

func TestFeatherProxyDriverAcceptsRecoveredBaselineAtNewerRevision(t *testing.T) {
	baseline := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	liveRecovered := topologyFixture(3, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desired := topologyFixture(4, "100.96.0.2", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")
	agent := &fakeTopologyAgent{raw: liveRecovered}
	driver := NewFeatherProxyTopologyDriver(agent)
	previous := Contract{FeatherProxyTopology: baseline}
	if _, err := driver.Plan(context.Background(), previous, Contract{FeatherProxyTopology: desired}); err != nil {
		t.Fatalf("matching recovered content at a newer rollback revision should be accepted: %v", err)
	}

	changed := topologyFixture(3, "100.96.0.3", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	agent.raw = changed
	if _, err := driver.Plan(context.Background(), previous, Contract{FeatherProxyTopology: desired}); err == nil {
		t.Fatal("out-of-band topology content changes must still be rejected")
	}
}

func TestManagerRetainsInferredNodeIdentityOnlyAfterSuccessfulCommit(t *testing.T) {
	initial := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	agent := &fakeTopologyAgent{raw: initial}
	manager, err := New(Options{Inspector: completeProxyInspector(), Drivers: []Driver{NewFeatherProxyTopologyDriver(agent)}})
	if err != nil { t.Fatal(err) }
	if manager.provisionalNodeID != "" { t.Fatalf("identity should not be inferred before a topology transaction: %q", manager.provisionalNodeID) }
	desired := topologyFixture(2, "100.96.0.2", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")
	if _, err := manager.ApplyFeatherProxyTopology(context.Background(), desired); err != nil { t.Fatal(err) }
	if manager.localNodeID != "" || manager.provisionalNodeID != "node-a" {
		t.Fatalf("successful singleton commit should retain only provisional identity, local=%q provisional=%q", manager.localNodeID, manager.provisionalNodeID)
	}
}

func TestFeatherProxyTopologyDriverAppliesAndVerifiesRevision(t *testing.T) {
	initial := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desiredRaw := topologyFixture(2, "100.96.0.2", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")
	agent := &fakeTopologyAgent{raw: initial}
	driver := NewFeatherProxyTopologyDriver(agent)
	previous := Contract{}
	desired := Contract{FeatherProxyTopology: desiredRaw}
	coordinator, err := NewCoordinator(driver); if err != nil { t.Fatal(err) }
	prepared, err := coordinator.Prepare(context.Background(), previous, desired, nil); if err != nil { t.Fatal(err) }
	result, err := coordinator.Execute(context.Background(), prepared); if err != nil { t.Fatal(err) }
	if !result.Committed || agent.puts != 1 { t.Fatalf("expected one committed topology update, result=%+v puts=%d", result, agent.puts) }
	if !equalJSON(agent.raw, desiredRaw) { t.Fatalf("agent topology does not match desired document: %s", agent.raw) }
}

func TestFeatherProxyTopologyDriverRejectsOutOfBandRevision(t *testing.T) {
	agent := &fakeTopologyAgent{raw: topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")}
	driver := NewFeatherProxyTopologyDriver(agent)
	desired := Contract{FeatherProxyTopology: topologyFixture(2, "100.96.0.2", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")}
	plan, err := driver.Plan(context.Background(), Contract{}, desired); if err != nil { t.Fatal(err) }
	agent.raw = topologyFixture(2, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	if err := driver.Preflight(context.Background(), plan); err == nil { t.Fatal("expected stale preflight to be rejected") }
}

func TestFeatherProxyTopologyDriverRollbackUsesNewRevisionAndRecoversContract(t *testing.T) {
	initial := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desiredRaw := topologyFixture(2, "100.96.0.2", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")
	agent := &fakeTopologyAgent{raw: initial, failSystemCall: 3}
	driver := NewFeatherProxyTopologyDriver(agent)
	store, err := NewFileContractStore(filepath.Join(t.TempDir(), "contract.json")); if err != nil { t.Fatal(err) }
	manager, err := New(Options{Inspector: completeProxyInspector(), Store: store, Drivers: []Driver{driver}}); if err != nil { t.Fatal(err) }
	_, err = manager.ApplyFeatherProxyTopology(context.Background(), desiredRaw)
	if err == nil { t.Fatal("expected injected post-apply health check failure") }
	current, err := decodeFeatherProxyTopology(agent.raw); if err != nil { t.Fatal(err) }
	if current.Revision != 3 { t.Fatalf("rollback must use a monotonic revision 3, got %d", current.Revision) }
	previous, err := decodeFeatherProxyTopology(initial); if err != nil { t.Fatal(err) }
	if !sameFeatherProxyTopologyContent(previous, current) { t.Fatal("rollback did not restore previous topology content") }
	recovered := manager.CurrentContract()
	stored, err := store.Load(context.Background()); if err != nil { t.Fatal(err) }
	recoveredTopology, err := decodeFeatherProxyTopology(recovered.FeatherProxyTopology); if err != nil { t.Fatal(err) }
	storedTopology, err := decodeFeatherProxyTopology(stored.FeatherProxyTopology); if err != nil { t.Fatal(err) }
	if recoveredTopology.Revision != 3 || storedTopology.Revision != 3 { t.Fatalf("manager and store must track rollback revision 3: manager=%d store=%d", recoveredTopology.Revision, storedTopology.Revision) }
}


func TestFeatherProxyTopologyRevisionOnlyRollbackAdvancesRecoveryRevision(t *testing.T) {
	initial := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desired := topologyFixture(2, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	agent := &fakeTopologyAgent{raw: initial, failSystemCall: 3}
	driver := NewFeatherProxyTopologyDriver(agent)
	manager, err := New(Options{Inspector: completeProxyInspector(), Drivers: []Driver{driver}})
	if err != nil { t.Fatal(err) }
	if _, err := manager.ApplyFeatherProxyTopology(context.Background(), desired); err == nil {
		t.Fatal("expected injected post-apply health check failure")
	}
	current, err := decodeFeatherProxyTopology(agent.raw)
	if err != nil { t.Fatal(err) }
	if current.Revision != 3 {
		t.Fatalf("revision-only rollback must advance the live revision to 3, got %d", current.Revision)
	}
	previous, err := decodeFeatherProxyTopology(initial)
	if err != nil { t.Fatal(err) }
	if !sameFeatherProxyTopologyContent(previous, current) {
		t.Fatal("revision-only rollback did not preserve the previous topology content")
	}
	recovered, err := decodeFeatherProxyTopology(manager.CurrentContract().FeatherProxyTopology)
	if err != nil { t.Fatal(err) }
	if recovered.Revision != 3 {
		t.Fatalf("manager recovery baseline must track revision 3, got %d", recovered.Revision)
	}
}

func TestFeatherProxyListenersBecomeProtectedAllocationPorts(t *testing.T) {
	raw := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	reservations, err := FeatherProxyReservations(raw); if err != nil { t.Fatal(err) }
	if len(reservations) != 1 || reservations[0].Name != "featherproxy:proxy-a" || reservations[0].Port != 25565 { t.Fatalf("unexpected proxy reservations: %+v", reservations) }
	conflicts := FindAllocationConflicts(reservations, []AllocationBinding{{ServerID:"server-a", Address:"0.0.0.0", Port:25565, Protocol:ProtocolTCP}})
	if len(conflicts) != 1 { t.Fatalf("expected allocation conflict with FeatherProxy listener, got %+v", conflicts) }
}

func TestManagerRejectsNewProxyListenerThatConflictsWithServerAllocation(t *testing.T) {
	initial := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desired := []byte(strings.Replace(string(topologyFixture(2, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")), `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.11:25565"}]`, `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.11:25565"},{"id":"proxy-b","node_id":"node-a","protocol":"tcp","listen":"203.0.113.11:25566","target":"10.20.0.10:25565"}]`, 1))

	for _, test := range []struct {
		name string
		allocationPort int
		wantConflict bool
	}{
		{name: "conflicting allocation is rejected", allocationPort: 25566, wantConflict: true},
		{name: "nonconflicting allocation reaches agent", allocationPort: 25567, wantConflict: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			agent := &fakeTopologyAgent{raw: initial}
			manager, err := New(Options{
				Inspector: completeProxyInspector(),
				Drivers: []Driver{NewFeatherProxyTopologyDriver(agent)},
				Allocations: func() []AllocationBinding {
					return []AllocationBinding{{ServerID: "server-a", Address: "0.0.0.0", Port: test.allocationPort, Protocol: ProtocolTCP}}
				},
			})
			if err != nil { t.Fatal(err) }

			_, err = manager.ApplyFeatherProxyTopology(context.Background(), desired)
			if test.wantConflict {
				if err == nil || !strings.Contains(err.Error(), "new public listeners conflict with existing server allocations") {
					t.Fatalf("expected allocation-conflict error, got %v", err)
				}
				if agent.puts != 0 { t.Fatalf("conflicting topology must not reach agent, got %d writes", agent.puts) }
				return
			}
			if err != nil { t.Fatalf("nonconflicting topology should reach and update agent: %v", err) }
			if agent.puts != 1 { t.Fatalf("nonconflicting topology should reach agent exactly once, got %d writes", agent.puts) }
		})
	}
}
func TestManagerAppliesNewProxyListenerWithoutAllocationConflict(t *testing.T) {
	initial := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desired := []byte(strings.Replace(string(topologyFixture(2, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")), `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.11:25565"}]`, `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.11:25565"},{"id":"proxy-b","node_id":"node-a","protocol":"tcp","listen":"203.0.113.11:25566","target":"10.20.0.10:25565"}]`, 1))
	agent := &fakeTopologyAgent{raw: initial}
	manager, err := New(Options{Inspector: completeProxyInspector(), Drivers: []Driver{NewFeatherProxyTopologyDriver(agent)}, Allocations: func() []AllocationBinding { return []AllocationBinding{{ServerID:"server-a", Address:"0.0.0.0", Port:25567, Protocol:ProtocolTCP}} }})
	if err != nil { t.Fatal(err) }
	if _, err := manager.ApplyFeatherProxyTopology(context.Background(), desired); err != nil {
		t.Fatalf("nonconflicting proxy listener should reach and update the agent: %v", err)
	}
	if agent.puts != 1 || !equalJSON(agent.raw, desired) {
		t.Fatalf("expected one successful agent update with desired topology, puts=%d raw=%s", agent.puts, agent.raw)
	}
}

func TestFeatherProxyTopologyRulesMatchPanelRuleSubjects(t *testing.T) {
	valid := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	if _, err := decodeFeatherProxyTopology(valid); err != nil { t.Fatalf("Panel-compatible alias and wildcard rule should be valid: %v", err) }
	invalid := strings.Replace(string(valid), `"from":"*"`, `"from":"10.0.0.0/8"`, 1)
	if _, err := decodeFeatherProxyTopology([]byte(invalid)); err == nil { t.Fatal("IP CIDRs must not be accepted as rule subjects; Panel accepts aliases and server UUIDs") }
}

func TestFeatherProxyFailedPutWithoutMutationRecoversLiveBaseline(t *testing.T) {
	initial := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desired := topologyFixture(2, "100.96.0.2", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")
	agent := &fakeTopologyAgent{raw: initial, putStatus: http.StatusConflict}
	store, err := NewFileContractStore(filepath.Join(t.TempDir(), "contract.json")); if err != nil { t.Fatal(err) }
	manager, err := New(Options{Inspector: completeProxyInspector(), Store: store, Drivers: []Driver{NewFeatherProxyTopologyDriver(agent)}}); if err != nil { t.Fatal(err) }
	if _, err := manager.ApplyFeatherProxyTopology(context.Background(), desired); err == nil { t.Fatal("expected agent PUT rejection") }
	current, err := decodeFeatherProxyTopology(manager.CurrentContract().FeatherProxyTopology); if err != nil { t.Fatal(err) }
	if current.Revision != 1 { t.Fatalf("failed no-op apply should persist live baseline revision 1, got %d", current.Revision) }
	if agent.puts != 0 { t.Fatalf("rejected PUT must not be counted as applied, got %d", agent.puts) }
}

func TestContractRejectsFeatherProxyListenerCollisionWithWingsPort(t *testing.T) {
	contract := Contract{
		Reservations: []Reservation{{Name:"wings-api", Address:"0.0.0.0", Port:25565, Protocol:ProtocolTCP, Owner:"wings"}},
		FeatherProxyTopology: topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565"),
	}
	if err := ValidateContract(Contract{FeatherProxyTopology: contract.FeatherProxyTopology}); err != nil {
		t.Fatalf("topology should pass structural validation: %v", err)
	}
	reservations, err := EffectiveReservations(contract, "node-a")
	if err == nil || len(reservations) != 0 {
		t.Fatal("expected local FeatherProxy listener to conflict with wildcard Wings reservation")
	}
}

func TestFeatherProxyRejectsTargetsOutsideAssignedMembers(t *testing.T) {
	raw := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.99:25565")
	if _, err := decodeFeatherProxyTopology(raw); err == nil { t.Fatal("proxy target must reference a currently assigned private-network member IP") }
}

func TestManagerRejectsNewProxyListenerAlreadyBoundByUnmanagedHostService(t *testing.T) {
	initial := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25566", "10.20.0.10:25565")
	desired := topologyFixture(2, "100.96.0.1", "node-key", "203.0.113.10:25566", "10.20.0.10:25565")
	desiredText := strings.Replace(string(desired), `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25566","target":"10.20.0.10:25565"}]`, `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25566","target":"10.20.0.10:25565"},{"id":"proxy-b","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.10:25565"}]`, 1)
	desired = []byte(desiredText)
	agent := &fakeTopologyAgent{raw: initial}
	inspector := fakeInspector{snapshot: HostSnapshot{OS:"linux", Arch:"amd64", Tools:[]Tool{{Name:"ss",Path:"/usr/bin/ss"}}, ListenerInventoryComplete:true, Listeners:[]Listener{{Address:"0.0.0.0",Port:25565,Protocol:ProtocolTCP,State:"listen"}}, FeatherProxy:&FeatherProxySnapshot{Enabled:true,Available:true,Topology:initial}}}
	manager, err := New(Options{Inspector:inspector, Drivers:[]Driver{NewFeatherProxyTopologyDriver(agent)}}); if err != nil { t.Fatal(err) }
	if _, err := manager.ApplyFeatherProxyTopology(context.Background(), desired); err == nil { t.Fatal("expected new proxy listener to conflict with an unmanaged host socket") }
	if agent.puts != 0 { t.Fatalf("unmanaged host socket conflict must prevent agent update, got %d writes", agent.puts) }
}

func TestFeatherProxyTopologyTransitionRequiresExplicitProxyRemoval(t *testing.T) {
	previousRaw := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	previous, err := decodeFeatherProxyTopology(previousRaw)
	if err != nil { t.Fatal(err) }
	desiredRaw := []byte(strings.Replace(string(previousRaw), `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.10:25565"}]`, `"proxies":[]`, 1))
	desired, err := decodeFeatherProxyTopology(desiredRaw)
	if err != nil { t.Fatal(err) }
	if err := validateFeatherProxyTopologyTransition(previous, desired); err == nil {
		t.Fatal("expected implicit proxy removal to be rejected")
	}
	if err := validateFeatherProxyTopologyTransition(previous, desired, []string{"featherproxy:proxy:proxy-a"}); err != nil {
		t.Fatalf("explicitly approved proxy removal should be allowed: %v", err)
	}
}

func TestFeatherProxyReservationsAreScopedToLocalNode(t *testing.T) {
	raw := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	if _, err := FeatherProxyReservations(raw, "node-b"); err == nil {
		t.Fatal("unknown local node identity must be rejected")
	}
	reservations, err := FeatherProxyReservations(raw, "node-a")
	if err != nil { t.Fatal(err) }
	if len(reservations) != 1 || reservations[0].Name != "featherproxy:proxy-a" {
		t.Fatalf("local proxy listener was not reserved: %+v", reservations)
	}
}

func TestFeatherProxyTopologyAllowsSameListenerOnDifferentNodes(t *testing.T) {
	raw := []byte(`{
		"revision":1,
		"mesh":{"subnet":"100.96.0.0/16"},
		"peers":[
			{"id":"node-a","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","mesh_ip":"100.96.0.1","endpoint":"198.51.100.10:51820"},
			{"id":"node-b","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mesh_ip":"100.96.0.2","endpoint":"198.51.100.11:51820"}
		],
		"networks":[{
			"id":"private-a","name":"Private A","subnet":"10.20.0.0/24",
			"slices":{"node-a":"10.20.0.0/25","node-b":"10.20.0.128/25"},
			"policy":"allow",
			"members":[
				{"server_uuid":"server-a","node_id":"node-a","ip":"10.20.0.10"},
				{"server_uuid":"server-b","node_id":"node-b","ip":"10.20.0.130"}
			]
		}],
		"proxies":[
			{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"0.0.0.0:25565","target":"10.20.0.10:25565"},
			{"id":"proxy-b","node_id":"node-b","protocol":"tcp","listen":"0.0.0.0:25565","target":"10.20.0.130:25565"}
		]
	}`)
	topology, err := decodeFeatherProxyTopology(raw)
	if err != nil { t.Fatalf("same listener on different nodes should be valid: %v", err) }
	local, err := FeatherProxyReservations(raw, "node-a")
	if err != nil { t.Fatal(err) }
	if len(local) != 1 || local[0].Name != "featherproxy:proxy-a" {
		t.Fatalf("node-a should reserve only its own listener: %+v", local)
	}
	remote, err := FeatherProxyReservations(raw, "node-b")
	if err != nil { t.Fatal(err) }
	if len(remote) != 1 || remote[0].Name != "featherproxy:proxy-b" {
		t.Fatalf("node-b should reserve only its own listener: %+v", remote)
	}
	all, err := EffectiveReservations(Contract{FeatherProxyTopology: raw})
	if err != nil { t.Fatalf("distinct nodes may reuse the same listener: %v", err) }
	if len(all) != 2 { t.Fatalf("expected both node-scoped listeners without a local identity, got %+v", all) }
	_ = topology
}

func TestManagerRequiresApprovalWhenFirstBaselineOmitsLiveProxy(t *testing.T) {
	initial := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desiredRaw := []byte(strings.Replace(string(topologyFixture(2, "100.96.0.2", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")), `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.11:25565"}]`, `"proxies":[]`, 1))
	agent := &fakeTopologyAgent{raw: initial}
	manager, err := New(Options{Inspector: completeProxyInspector(), Drivers: []Driver{NewFeatherProxyTopologyDriver(agent)}})
	if err != nil { t.Fatal(err) }
	if _, err := manager.ApplyFeatherProxyTopology(context.Background(), desiredRaw); err == nil {
		t.Fatal("expected removal from an untracked live baseline to require approval")
	}
	if agent.puts != 0 { t.Fatalf("unapproved removal reached the agent: %d writes", agent.puts) }
	if _, err := manager.ApplyFeatherProxyTopology(context.Background(), desiredRaw, []string{"featherproxy:proxy:proxy-a"}); err != nil {
		t.Fatalf("approved removal should apply: %v", err)
	}
	if agent.puts != 1 { t.Fatalf("expected one approved topology update, got %d", agent.puts) }
}


func TestFeatherProxyTopologyRejectsUnapprovedNodeReassignment(t *testing.T) {
	raw := []byte(`{
		"revision":1,
		"mesh":{"subnet":"100.96.0.0/16"},
		"peers":[
			{"id":"node-a","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","mesh_ip":"100.96.0.1","endpoint":"198.51.100.10:51820"},
			{"id":"node-b","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mesh_ip":"100.96.0.2","endpoint":"198.51.100.11:51820"}
		],
		"networks":[{
			"id":"private-a","name":"Private A","subnet":"10.20.0.0/24",
			"slices":{"node-a":"10.20.0.0/25","node-b":"10.20.0.128/25"},
			"policy":"allow",
			"members":[
				{"server_uuid":"server-a","node_id":"node-a","ip":"10.20.0.10"},
				{"server_uuid":"server-b","node_id":"node-b","ip":"10.20.0.130"}
			]
		}],
		"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.10:25565"}]
	}`)
	previous, err := decodeFeatherProxyTopology(raw)
	if err != nil { t.Fatal(err) }
	desiredRaw := []byte(strings.Replace(string(raw), `"node_id":"node-a","protocol":"tcp"`, `"node_id":"node-b","protocol":"tcp"`, 1))
	desired, err := decodeFeatherProxyTopology(desiredRaw)
	if err != nil { t.Fatal(err) }
	if err := validateFeatherProxyTopologyTransition(previous, desired); err == nil {
		t.Fatal("proxy ownership migration must require explicit approval")
	}
	if err := validateFeatherProxyTopologyTransition(previous, desired, []string{"featherproxy:proxy:proxy-a"}); err != nil {
		t.Fatalf("approved proxy ownership migration should be allowed: %v", err)
	}
}

func TestFeatherProxyDriverReturnsRebaseErrorBeforeRemovalValidation(t *testing.T) {
	current := topologyFixture(2, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desired := []byte(strings.Replace(string(topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")), `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.10:25565"}]`, `"proxies":[]`, 1))
	agent := &fakeTopologyAgent{raw: current}
	driver := NewFeatherProxyTopologyDriver(agent)
	_, err := driver.Plan(context.Background(), Contract{}, Contract{FeatherProxyTopology: desired})
	var rebase *FeatherProxyTopologyRebaseError
	if !errors.As(err, &rebase) {
		t.Fatalf("expected rebase topology error before removal validation, got %v", err)
	}
}

func TestFeatherProxyDriverReturnsStaleErrorForSameContentAtOlderRevision(t *testing.T) {
	current := topologyFixture(2, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desired := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	driver := NewFeatherProxyTopologyDriver(&fakeTopologyAgent{raw: current})
	_, err := driver.Plan(context.Background(), Contract{}, Contract{FeatherProxyTopology: desired})
	var stale *FeatherProxyTopologyStaleError
	if !errors.As(err, &stale) {
		t.Fatalf("expected stale topology error for identical content, got %v", err)
	}
}

func TestContractTopologyCacheIsDigestBoundAndReusesIndexes(t *testing.T) {
	raw := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	contract := Contract{FeatherProxyTopology: append([]byte(nil), raw...)}
	if err := cacheContractTopology(&contract); err != nil { t.Fatalf("cache validated topology: %v", err) }
	cached := contract.validatedTopology
	if cached == nil || cached.listenersByProxyID["proxy-a"].port != 25565 {
		t.Fatalf("expected parsed listener index to be retained: %+v", cached)
	}
	reused, err := topologyForContract(contract)
	if err != nil { t.Fatalf("reuse cached topology: %v", err) }
	if reused.peersByID == nil || cached.peersByID == nil { t.Fatal("cached peer indexes should be present") }
	reused.peersByID["cache-probe"] = featherProxyPeer{ID:"cache-probe"}
	if _, ok := cached.peersByID["cache-probe"]; !ok { t.Fatal("returned topology should share the cached immutable peer index") }
	delete(reused.peersByID,"cache-probe")
	reused.listenersByProxyID["cache-probe"] = parsedFeatherProxyListener{port:1}
	if _, ok := cached.listenersByProxyID["cache-probe"]; !ok { t.Fatal("returned topology should share the cached listener index") }
	delete(reused.listenersByProxyID,"cache-probe")

	contract.FeatherProxyTopology = []byte(strings.Replace(string(raw), "10.20.0.10", "10.20.0.99", 1))
	if _, err := topologyForContract(contract); err == nil {
		t.Fatal("mutated topology bytes must invalidate the cache and be fully revalidated")
	}
}

func TestEqualJSONPreservesUint64Precision(t *testing.T) {
	left:=[]byte(`{"revision":9007199254740992}`);right:=[]byte(`{"revision":9007199254740993}`)
	if equalJSON(left,right){t.Fatal("distinct uint64 revisions must not collapse through float64")}
	if !equalJSON(left,[]byte("{ \"revision\" : 9007199254740992 }")){t.Fatal("JSON formatting differences should not affect equality")}
}
func TestValidatedTopologyIndexesAreNodeProtocolPortScoped(t *testing.T) {
	raw := []byte(`{
		"revision":1,
		"mesh":{"subnet":"100.96.0.0/16"},
		"peers":[
			{"id":"node-a","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","mesh_ip":"100.96.0.1"},
			{"id":"node-b","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mesh_ip":"100.96.0.2"}
		],
		"networks":[{"id":"private-a","name":"Private A","subnet":"10.20.0.0/24","slices":{"node-a":"10.20.0.0/25","node-b":"10.20.0.128/25"},"policy":"allow","members":[{"server_uuid":"server-a","node_id":"node-a","ip":"10.20.0.10"},{"server_uuid":"server-b","node_id":"node-b","ip":"10.20.0.130"}]}],
		"proxies":[
			{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"0.0.0.0:25565","target":"10.20.0.10:25565"},
			{"id":"proxy-b","node_id":"node-b","protocol":"tcp","listen":"0.0.0.0:25565","target":"10.20.0.130:25565"}
		]
	}`)
	topology, err := decodeFeatherProxyTopology(raw)
	if err != nil { t.Fatal(err) }
	if len(topology.listenersByNodeProtocolPort[featherProxyListenerKey{nodeID:"node-a",protocol:"tcp",port:25565}]) != 1 ||
		len(topology.listenersByNodeProtocolPort[featherProxyListenerKey{nodeID:"node-b",protocol:"tcp",port:25565}]) != 1 {
		t.Fatalf("expected separate node-scoped listener index entries: %+v", topology.listenersByNodeProtocolPort)
	}
}

type topologySnapshotDriver struct {
	seenPrevious *featherProxyTopology
	seenDesired *featherProxyTopology
}

func (d *topologySnapshotDriver) Name() string { return "topology-snapshot-test" }
func (d *topologySnapshotDriver) Plan(_ context.Context, previous, desired Contract) (DriverPlan, error) {
	d.seenPrevious = previous.validatedTopology
	d.seenDesired = desired.validatedTopology
	return DriverPlan{Driver:d.Name()}, nil
}
func (d *topologySnapshotDriver) Preflight(context.Context, DriverPlan) error { return nil }
func (d *topologySnapshotDriver) Apply(context.Context, DriverPlan) (RollbackToken, error) { return nil, nil }
func (d *topologySnapshotDriver) HealthCheck(context.Context, Contract) error { return nil }
func (d *topologySnapshotDriver) Rollback(context.Context, DriverPlan, RollbackToken) error { return nil }

func TestCoordinatorSharesValidatedTopologySnapshotsWithDriverPlans(t *testing.T) {
	previousRaw := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	desiredRaw := topologyFixture(2, "100.96.0.2", "node-key", "203.0.113.10:25565", "10.20.0.11:25565")
	previous := Contract{FeatherProxyTopology: previousRaw}
	desired := Contract{FeatherProxyTopology: desiredRaw}
	driver := &topologySnapshotDriver{}
	coordinator, err := NewCoordinator(driver)
	if err != nil { t.Fatal(err) }
	if _, err := coordinator.Prepare(context.Background(), previous, desired, nil); err != nil { t.Fatal(err) }
	if driver.seenPrevious == nil || driver.seenDesired == nil {
		t.Fatal("driver Plan must receive validated topology snapshots")
	}
	if driver.seenPrevious.rawDigest != sha256.Sum256(previousRaw) || driver.seenDesired.rawDigest != sha256.Sum256(desiredRaw) {
		t.Fatal("driver Plan received validation snapshots for different topology documents")
	}
}

func TestFeatherProxyReservationsIgnoreHistoricalRemoteOnlyTopology(t *testing.T) {
	raw := []byte(`{
		"revision":1,
		"mesh":{"subnet":"100.96.0.0/16"},
		"peers":[{"id":"node-b","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","mesh_ip":"100.96.0.2"}],
		"networks":[{"id":"private-b","name":"Private B","subnet":"10.20.0.0/24","slices":{"node-b":"10.20.0.0/24"},"policy":"allow","members":[{"server_uuid":"server-b","node_id":"node-b","ip":"10.20.0.10"}]}],
		"proxies":[{"id":"proxy-b","node_id":"node-b","protocol":"tcp","listen":"0.0.0.0:25565","target":"10.20.0.10:25565"}]
	}`)
	reservations, err := featherProxyReservationsForKnownNode(raw, "node-a")
	if err != nil { t.Fatal(err) }
	if len(reservations) != 0 { t.Fatalf("historical topology without this node must not reserve remote listeners: %+v", reservations) }
}

func TestFeatherProxyListenerIndexHandlesDistinctHostsOnSamePort(t *testing.T) {
	raw := []byte(`{
		"revision":1,
		"mesh":{"subnet":"100.96.0.0/16"},
		"peers":[{"id":"node-a","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","mesh_ip":"100.96.0.1"}],
		"networks":[{"id":"private-a","name":"Private A","subnet":"10.20.0.0/24","slices":{"node-a":"10.20.0.0/24"},"policy":"allow","members":[{"server_uuid":"server-a","node_id":"node-a","ip":"10.20.0.10"},{"server_uuid":"server-b","node_id":"node-a","ip":"10.20.0.11"}]}],
		"proxies":[
			{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"192.0.2.1:25565","target":"10.20.0.10:25565"},
			{"id":"proxy-b","node_id":"node-a","protocol":"tcp","listen":"192.0.2.2:25565","target":"10.20.0.11:25565"}
		]
	}`)
	topology, err := decodeFeatherProxyTopology(raw)
	if err != nil { t.Fatal(err) }
	key := featherProxyListenerKey{nodeID:"node-a", protocol:"tcp", port:25565}
	if len(topology.listenersByNodeProtocolPort[key]) != 2 { t.Fatalf("expected two distinct listener hosts in index, got %+v", topology.listenersByNodeProtocolPort[key]) }
}
