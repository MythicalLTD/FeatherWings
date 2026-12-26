package networkmanager

import (
	"context"
	"net/netip"
	"testing"
)

func TestPortsOverlapKeepsIPFamiliesDistinct(t *testing.T) {
	if portsOverlap("0.0.0.0",8080,ProtocolTCP,"2001:db8::1",8080,ProtocolTCP){t.Fatal("IPv4 wildcard must not collide with an IPv6-specific bind")}
	if !portsOverlap("0.0.0.0",8080,ProtocolTCP,"192.0.2.1",8080,ProtocolTCP){t.Fatal("IPv4 wildcard should collide with an IPv4 bind")}
	if !portsOverlap("::",8080,ProtocolTCP,"192.0.2.1",8080,ProtocolTCP){t.Fatal("IPv6 wildcard must conservatively account for dual-stack binds")}
	if !portsOverlap("0.0.0.0",8080,ProtocolTCP,"::",8080,ProtocolTCP){t.Fatal("wildcard collision detection must be symmetric for dual-stack binds")}
}

func TestNormalizeAddressUnmapsIPv4MappedAddresses(t *testing.T) {
	if got := normalizeAddress("::ffff:127.0.0.1"); got != "127.0.0.1" {
		t.Fatalf("expected mapped IPv4 address to normalize to 127.0.0.1, got %q", got)
	}
	if !portsOverlap("::ffff:127.0.0.1", 8080, ProtocolTCP, "0.0.0.0", 8080, ProtocolTCP) {
		t.Fatal("mapped IPv4 loopback must overlap an IPv4 wildcard reservation")
	}
}

func TestPortsOverlapTreatsLocalhostAsLoopback(t*testing.T) {
	if !portsOverlap("localhost",8080,ProtocolTCP,"127.0.0.1",8080,ProtocolTCP) { t.Fatal("localhost must collide with IPv4 loopback") }
	if !portsOverlap("localhost",8080,ProtocolTCP,"::1",8080,ProtocolTCP) { t.Fatal("localhost must collide with IPv6 loopback") }
}

func TestEffectiveReservationOverlapsScopesUnknownMeshListenersByNode(t *testing.T) {
	reservations:=[]Reservation{
		{Name:"wings-api",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP,Owner:"featherwings"},
		{Name:"featherproxy:proxy-a",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP,Owner:"featherproxy",NodeID:"node-a"},
		{Name:"featherproxy:proxy-b",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP,Owner:"featherproxy",NodeID:"node-b"},
	}
	if err:=validateEffectiveReservationOverlaps(reservations);err!=nil{t.Fatalf("unknown local identity should keep remote node reservations without cross-host collision: %v",err)}
	if err:=validateEffectiveReservationOverlaps(reservations,"node-a");err==nil{t.Fatal("confirmed local proxy listener must still conflict with Wings API")}
}
func TestFindAllocationConflictsResolvesHostnameReservations(t *testing.T) {
	reservations := []Reservation{{Name:"wings-api",Address:"node.example.test",Port:8080,Protocol:ProtocolTCP,Owner:"featherwings",ResolvedAddresses:[]string{"192.0.2.10"}}}
	allocations := []AllocationBinding{{ServerID:"server-a",Address:"192.0.2.10",Port:8080,Protocol:ProtocolTCP}}
	conflicts := FindAllocationConflicts(reservations, allocations)
	if len(conflicts) != 1 { t.Fatalf("expected hostname-resolved allocation conflict, got %#v", conflicts) }
}

func TestMergeProtectedReservationsAllowsBuiltInListenerRebind(t *testing.T) {
	previous := []Reservation{{Name: "wings-api", Address: "0.0.0.0", Port: 8080, Protocol: ProtocolTCP, Owner: "featherwings"}}
	configured := []Reservation{{Name: "wings-api", Address: "127.0.0.1", Port: 8080, Protocol: ProtocolTCP, Owner: "featherwings"}}
	merged, err := mergeProtectedReservations(previous, configured)
	if err != nil { t.Fatalf("expected built-in listener rebind to be retained, got %v", err) }
	if len(merged) != 2 { t.Fatalf("expected old and new listener identities to remain protected, got %d", len(merged)) }
	if merged[0].Name != "wings-api" || merged[1].Name == "wings-api" { t.Fatalf("expected original name and stable alias, got %#v", merged) }
	if err := ValidateContract(Contract{Reservations: merged}); err != nil { t.Fatalf("historical and active identities for one built-in listener should validate: %v", err) }
}


func TestResolveReservationAddressesResolvesHostnamesForAllocationAdmission(t *testing.T) {
	reservations, err := resolveReservationAddresses(context.Background(), []Reservation{{Name: "custom-agent", Address: "localhost", Port: 8080, Protocol: ProtocolTCP}})
	if err != nil { t.Fatalf("resolve localhost reservation: %v", err) }
	if len(reservations) != 1 || len(reservations[0].ResolvedAddresses) == 0 { t.Fatalf("expected concrete addresses while retaining the configured hostname: %+v", reservations) }
	if reservations[0].Address != "localhost" { t.Fatalf("configured hostname was not retained: %+v", reservations[0]) }
	for _, address := range reservations[0].ResolvedAddresses {
		if _, err := netip.ParseAddr(address); err != nil { t.Fatalf("resolved address %q is not an IP literal: %v", address, err) }
		conflicts := FindAllocationConflicts(reservations, []AllocationBinding{{ServerID: "server-a", Address: address, Port: 8080, Protocol: ProtocolTCP}})
		if len(conflicts) != 1 { t.Fatalf("hostname reservation did not protect resolved address %q: %+v", address, conflicts) }
	}
}
