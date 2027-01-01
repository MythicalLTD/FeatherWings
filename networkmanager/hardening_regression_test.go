package networkmanager
import ("strings"; "testing")
func TestEqualStringMapRequiresMatchingKeys(t *testing.T) { if equalStringMap(map[string]string{"old":""},map[string]string{"new":""}) { t.Fatal("different keys compared equal") } }
func TestSameDockerIPAMConfigAcceptsDockerAssignedGateway(t *testing.T) {
	actual:=[]ManagedDockerIPAMConfig{{Subnet:"10.80.0.0/16",Gateway:"10.80.0.1"}}
	requested:=[]ManagedDockerIPAMConfig{{Subnet:"10.80.0.0/16"}}
	if !sameDockerIPAMConfig(actual,requested){t.Fatal("unspecified gateway should accept Docker's assigned gateway")}
	requested[0].Gateway="10.80.0.254";if sameDockerIPAMConfig(actual,requested){t.Fatal("explicit gateway mismatch was accepted")}
}
func TestFirewallReservationMatchIgnoresIPv6Zone(t *testing.T) {
	r:=Reservation{Address:"fe80::1%eth0",Port:8080,Protocol:ProtocolTCP}
	if !firewallDestinationMayMatchReservation("fe80::/64",r){t.Fatal("zoned IPv6 listener was not matched")}
}
func TestNFTFirewallRendererQualifiesProtocolSelectors(t *testing.T) {
	r:=ManagedFirewallRule{ID:"api",Direction:"input",Action:"drop",Protocol:ProtocolTCP,DestinationPort:8080}
	got,err:=renderNFTFirewallRule(r);if err!=nil{t.Fatal(err)}
	if !strings.Contains(got,"tcp dport 8080"){t.Fatalf("missing protocol-qualified port: %q",got)}
	r.SourcePort=1234;got,err=renderNFTFirewallRule(r);if err!=nil{t.Fatal(err)}
	if !strings.Contains(got,"tcp sport 1234 tcp dport 8080"){t.Fatalf("both selectors must be protocol-qualified: %q",got)}
	r.SourcePort,r.DestinationPort=0,0;got,err=renderNFTFirewallRule(r);if err!=nil{t.Fatal(err)}
	if !strings.Contains(got,"meta l4proto tcp"){t.Fatalf("protocol-only rule must use meta l4proto: %q",got)}
}
func TestValidateContractRejectsDuplicateDockerNetworkContainerPair(t *testing.T) {
	id:=strings.Repeat("a",64)
	c:=Contract{ManagedDockerNetworks:[]ManagedDockerNetwork{{ID:"net1",Name:"fw-test",Driver:"bridge",IPAM:[]ManagedDockerIPAMConfig{{Subnet:"10.80.0.0/16"}}}},ManagedDockerAttachments:[]ManagedDockerAttachment{{ID:"attach1",NetworkID:"net1",ContainerID:id,IPv4:"10.80.0.2"},{ID:"attach2",NetworkID:"net1",ContainerID:id,IPv4:"10.80.0.3"}}}
	if err:=ValidateContract(c);err==nil||!strings.Contains(err.Error(),"same container to the same network"){t.Fatalf("expected duplicate pair rejection, got %v",err)}
}

func TestCanonicalDNSAAAAComparison(t *testing.T) {
	a:=ManagedDNSRecord{ID:"v6",Name:"node.example.test",Type:"AAAA",Content:"2001:0db8:0000:0000:0000:0000:0000:0001"}
	b:=a;b.Content="2001:db8::1"
	if !sameManagedDNSRecord(a,b){t.Fatal("equivalent IPv6 AAAA contents must compare equal")}
}
func TestRuleMarkMaskDefaultsToFullWidth(t *testing.T) {
	a:=ManagedRule{Mark:7}
	b:=ManagedRule{Mark:7,MarkMask:^uint32(0)}
	if !sameManagedRuleConfig(a,b){t.Fatal("implicit full-width mark mask must equal the explicit kernel mask")}
}
