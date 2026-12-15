package networkmanager

import "testing"

func TestFindAllocationConflictsRespectsAddressAndProtocol(t *testing.T) {
	reservations := []Reservation{{Name:"api", Address:"0.0.0.0", Port:8080, Protocol:ProtocolTCP}, {Name:"dns", Address:"10.0.0.53", Port:53, Protocol:ProtocolUDP}}
	allocations := []AllocationBinding{{ServerID:"one", Address:"192.0.2.10", Port:8080, Protocol:ProtocolTCP}, {ServerID:"two", Address:"10.0.0.53", Port:53, Protocol:ProtocolTCP}, {ServerID:"three", Address:"10.0.0.53", Port:53, Protocol:ProtocolUDP}}
	conflicts := FindAllocationConflicts(reservations, allocations)
	if len(conflicts) != 2 { t.Fatalf("expected two conflicts, got %+v", conflicts) }
	if conflicts[0].ProtectedPort != "api" || conflicts[1].ProtectedPort != "dns" { t.Fatalf("unexpected conflict order: %+v", conflicts) }
}

func TestFindAllocationConflictsTreatsWildcardAsGlobal(t *testing.T) {
	conflicts := FindAllocationConflicts([]Reservation{{Name:"sftp", Address:"::", Port:2022, Protocol:ProtocolTCP}}, []AllocationBinding{{ServerID:"one", Address:"203.0.113.2", Port:2022, Protocol:ProtocolTCP}})
	if len(conflicts) != 1 { t.Fatalf("expected wildcard conflict, got %+v", conflicts) }
}

func TestStablePublicEndpointsAreProtectedFromServerAllocations(t *testing.T) {
	contract := Contract{Endpoints: []Endpoint{{ID:"game.example", Public:EndpointIdentity{Address:"play.example.net", Port:25565, Protocol:ProtocolTCP}, TargetAddress:"10.64.0.10", TargetPort:25565}}}
	reservations, err := EffectiveReservations(contract); if err != nil { t.Fatal(err) }
	if len(reservations) != 1 || reservations[0].Name != "endpoint:game.example" { t.Fatalf("unexpected endpoint reservation: %+v", reservations) }
	conflicts := FindAllocationConflicts(reservations, []AllocationBinding{{ServerID:"server-a", Address:"0.0.0.0", Port:25565, Protocol:ProtocolTCP}})
	if len(conflicts) != 1 { t.Fatalf("expected allocation conflict with stable public endpoint, got %+v", conflicts) }
}

func TestFindListenerConflictsIgnoresManagedExistingProxySockets(t *testing.T) {
	requested := []Reservation{{Name:"featherproxy:proxy-b", Address:"0.0.0.0", Port:25565, Protocol:ProtocolTCP, Owner:"featherproxy"}}
	listeners := []Listener{{Address:"0.0.0.0", Port:25565, Protocol:ProtocolTCP, State:"listen"}}
	if conflicts := FindListenerConflicts(requested, listeners, nil); len(conflicts) != 1 { t.Fatalf("expected unmanaged listener conflict, got %+v", conflicts) }
	managed := []Reservation{{Name:"featherproxy:proxy-a", Address:"0.0.0.0", Port:25565, Protocol:ProtocolTCP, Owner:"featherproxy"}}
	if conflicts := FindListenerConflicts(requested, listeners, managed); len(conflicts) != 0 { t.Fatalf("existing managed proxy listener should be reusable, got %+v", conflicts) }
}
