package networkmanager

import "testing"

func TestPortsOverlapKeepsIPFamiliesDistinct(t *testing.T) {
	if portsOverlap("0.0.0.0",8080,ProtocolTCP,"2001:db8::1",8080,ProtocolTCP){t.Fatal("IPv4 wildcard must not collide with an IPv6-specific bind")}
	if !portsOverlap("0.0.0.0",8080,ProtocolTCP,"192.0.2.1",8080,ProtocolTCP){t.Fatal("IPv4 wildcard should collide with an IPv4 bind")}
	if !portsOverlap("::",8080,ProtocolTCP,"192.0.2.1",8080,ProtocolTCP){t.Fatal("IPv6 wildcard must conservatively account for dual-stack binds")}
	if !portsOverlap("0.0.0.0",8080,ProtocolTCP,"::",8080,ProtocolTCP){t.Fatal("wildcard collision detection must be symmetric for dual-stack binds")}
}

func TestPortsOverlapTreatsLocalhostAsLoopback(t *testing.T) {
	if !portsOverlap("localhost",8080,ProtocolTCP,"127.0.0.1",8080,ProtocolTCP) { t.Fatal("localhost must collide with IPv4 loopback") }
	if !portsOverlap("localhost",8080,ProtocolTCP,"::1",8080,ProtocolTCP) { t.Fatal("localhost must collide with IPv6 loopback") }
}
