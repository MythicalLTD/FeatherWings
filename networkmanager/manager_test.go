package networkmanager

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeInspector struct {
	snapshot HostSnapshot
	err error
}

func (f fakeInspector) Inspect(context.Context) (HostSnapshot, error) {
	return f.snapshot, f.err
}

func TestValidateContractRejectsProtectedPortCollision(t *testing.T) {
	contract := Contract{
		Reservations: []Reservation{{Name: "wings-sftp", Address: "0.0.0.0", Port: 2022, Protocol: ProtocolTCP}},
		Endpoints: []Endpoint{{ID: "game-1", Public: EndpointIdentity{Address: "203.0.113.10", Port: 2022, Protocol: ProtocolTCP}, TargetAddress: "172.18.0.2", TargetPort: 25565}},
	}
	if err := ValidateContract(contract); err == nil {
		t.Fatal("expected a protected-port collision")
	}
}

func TestValidateContractAllowsDifferentProtocols(t *testing.T) {
	contract := Contract{
		Reservations: []Reservation{{Name: "wings-api", Address: "0.0.0.0", Port: 8080, Protocol: ProtocolTCP}},
		Endpoints: []Endpoint{{ID: "game-udp", Public: EndpointIdentity{Address: "203.0.113.10", Port: 8080, Protocol: ProtocolUDP}, TargetAddress: "172.18.0.2", TargetPort: 19132}},
	}
	if err := ValidateContract(contract); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func TestValidateTransitionAllowsInternalTargetChange(t *testing.T) {
	previous := Contract{Endpoints: []Endpoint{{ID: "public-game", Public: EndpointIdentity{Address: "play.example.net", Port: 25565, Protocol: ProtocolTCP}, TargetAddress: "172.18.0.2", TargetPort: 25565}}}
	desired := Contract{Endpoints: []Endpoint{{ID: "public-game", Public: EndpointIdentity{Address: "PLAY.EXAMPLE.NET.", Port: 25565, Protocol: ProtocolTCP}, TargetAddress: "10.0.0.12", TargetPort: 25566}}}
	if err := ValidateTransition(previous, desired, nil); err != nil {
		t.Fatalf("internal route change should be allowed: %v", err)
	}
}

func TestValidateTransitionRejectsPublicIdentityChange(t *testing.T) {
	previous := Contract{Endpoints: []Endpoint{{ID: "public-game", Public: EndpointIdentity{Address: "play.example.net", Port: 25565, Protocol: ProtocolTCP}, TargetAddress: "172.18.0.2", TargetPort: 25565}}}
	desired := Contract{Endpoints: []Endpoint{{ID: "public-game", Public: EndpointIdentity{Address: "new.example.net", Port: 25565, Protocol: ProtocolTCP}, TargetAddress: "10.0.0.12", TargetPort: 25565}}}
	if err := ValidateTransition(previous, desired, nil); err == nil {
		t.Fatal("expected an immutable public identity error")
	}
}

func TestValidateTransitionRequiresExplicitEndpointRemoval(t *testing.T) {
	previous := Contract{Endpoints: []Endpoint{{ID: "public-game", Public: EndpointIdentity{Address: "play.example.net", Port: 25565, Protocol: ProtocolTCP}, TargetAddress: "172.18.0.2", TargetPort: 25565}}}
	if err := ValidateTransition(previous, Contract{}, nil); err == nil {
		t.Fatal("expected an explicit-removal error")
	}
	if err := ValidateTransition(previous, Contract{}, []string{"public-game"}); err != nil {
		t.Fatalf("approved removal should be allowed: %v", err)
	}
}

func TestValidateTransitionCannotReassignProtectedPort(t *testing.T) {
	previous := Contract{Reservations: []Reservation{{Name: "wings-api", Address: "0.0.0.0", Port: 8080, Protocol: ProtocolTCP}}}
	desired := Contract{Reservations: []Reservation{{Name: "wings-api", Address: "0.0.0.0", Port: 8081, Protocol: ProtocolTCP}}}
	if err := ValidateTransition(previous, desired, nil); err == nil {
		t.Fatal("expected protected port reassignment to be rejected")
	}
}

func TestManagerStatusIsReadOnly(t *testing.T) {
	captured := time.Now().UTC()
	manager, err := New(Options{
		Inspector: fakeInspector{snapshot: HostSnapshot{OS: "linux", Arch: "amd64", CapturedAt: captured}},
		ProtectedPorts: []Reservation{{Name: "wings-api", Address: "0.0.0.0", Port: 8080, Protocol: ProtocolTCP}},
	})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	status, err := manager.Status(context.Background())
	if err != nil {
		t.Fatalf("get status: %v", err)
	}
	if !status.Ready || !status.DiscoveryReadOnly {
		t.Fatalf("expected ready read-only discovery, got %+v", status)
	}
	if len(status.ProtectedPorts) != 1 || status.ProtectedPorts[0].Name != "wings-api" {
		t.Fatalf("protected ports not returned: %+v", status.ProtectedPorts)
	}
}

func TestManagerStatusPropagatesInspectorError(t *testing.T) {
	expected := errors.New("inspection unavailable")
	manager, err := New(Options{Inspector: fakeInspector{err: expected}})
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	if _, err := manager.Status(context.Background()); !errors.Is(err, expected) {
		t.Fatalf("expected inspector error %v, got %v", expected, err)
	}
}

func TestManagerProtectsLiveFeatherProxyListenersWithoutStoredBaseline(t *testing.T) {
	live := topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565")
	manager, err := New(Options{Inspector: fakeInspector{snapshot: HostSnapshot{
		OS: "linux",
		FeatherProxy: &FeatherProxySnapshot{Enabled: true, Available: true, NodeID: "node-a", Topology: live},
	}}})
	if err != nil { t.Fatalf("manager startup should succeed: %v", err) }
	if len(manager.protected) != 1 || manager.protected[0].Name != "featherproxy:proxy-a" {
		t.Fatalf("live FeatherProxy listener was not protected: %+v", manager.protected)
	}
	conflicts := manager.CheckAllocationBindings([]AllocationBinding{{ServerID: "server-new", Address: "0.0.0.0", Port: 25565, Protocol: ProtocolTCP}})
	if len(conflicts) != 1 { t.Fatalf("expected live proxy listener to block a conflicting allocation, got %+v", conflicts) }
}

func TestManagerStartsWithMultiNodeTopologyWhenAgentIdentityIsUnavailable(t *testing.T) {
	raw := string(topologyFixture(1, "100.96.0.1", "node-key", "203.0.113.10:25565", "10.20.0.10:25565"))
	raw = strings.Replace(raw, `],"networks":[`, `,{"id":"node-b","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mesh_ip":"100.96.0.2","endpoint":"198.51.100.11:51820"}],"networks":[`, 1)
	raw = strings.Replace(raw, `"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.10:25565"}]`,
		`"proxies":[{"id":"proxy-a","node_id":"node-a","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.10:25565"},{"id":"proxy-b","node_id":"node-b","protocol":"tcp","listen":"203.0.113.10:25565","target":"10.20.0.10:25565"}]`, 1)
	store, err := NewFileContractStore(filepath.Join(t.TempDir(), "contract.json"))
	if err != nil { t.Fatal(err) }
	if err := store.Save(context.Background(), Contract{FeatherProxyTopology: []byte(raw)}); err != nil { t.Fatal(err) }

	manager, err := New(Options{Inspector: fakeInspector{}, Store: store})
	if err != nil { t.Fatalf("Wings startup must not depend on FeatherProxy identity discovery: %v", err) }
	if len(manager.protected) != 2 {
		t.Fatalf("without a confirmed local identity, startup should conservatively protect every proxy listener: %+v", manager.protected)
	}
}

type healthReportDriver struct { name string; err error; calls int }
func (d *healthReportDriver) Name()string{return d.name}
func (d *healthReportDriver) Plan(context.Context,Contract,Contract)(DriverPlan,error){return DriverPlan{Driver:d.name},nil}
func (d *healthReportDriver) Preflight(context.Context,DriverPlan)error{return nil}
func (d *healthReportDriver) Apply(context.Context,DriverPlan)(RollbackToken,error){return nil,nil}
func (d *healthReportDriver) HealthCheck(context.Context,Contract)error{d.calls++;return d.err}
func (d *healthReportDriver) Rollback(context.Context,DriverPlan,RollbackToken)error{return nil}

func TestManagerStatusReportsReadOnlyDriverHealth(t *testing.T){
	driver:=&healthReportDriver{name:"health-test",err:errors.New("route drift")}
	coordinator,err:=NewCoordinator(driver);if err!=nil{t.Fatal(err)}
	inspector:=&fakeInspector{snapshot:HostSnapshot{Interfaces:[]Interface{{Name:"lo"}}}}
	manager:=&Manager{inspector:inspector,coordinator:coordinator}
	status,err:=manager.Status(context.Background())
	if err!=nil{t.Fatal(err)}
	if len(status.DriverHealth)!=1||status.DriverHealth[0].Healthy||status.DriverHealth[0].Error!="route drift"{
		t.Fatalf("unexpected driver health report: %#v",status.DriverHealth)
	}
	if driver.calls!=1{t.Fatalf("expected one read-only health check, got %d",driver.calls)}
	if len(status.Warnings)==0{t.Fatal("driver health drift should be visible in status warnings")}
}
