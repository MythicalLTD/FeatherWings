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

func TestValidateContractDoesNotTreatRemoteProxyListenersAsLocal(t *testing.T) {
	raw:=string(topologyFixture(1,"100.96.0.1","node-key","203.0.113.10:25565","10.20.0.10:25565"))
	raw=strings.Replace(raw,`],"networks":`,`,{"id":"node-b","public_key":"CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo=","mesh_ip":"100.96.0.2"}],"networks":`,1)
	contract:=Contract{FeatherProxyTopology:[]byte(raw),ManagedFirewallRules:[]ManagedFirewallRule{{ID:"remote-drop",Direction:"input",Action:"drop",Protocol:ProtocolTCP,DestinationPort:25565}}}
	if err:=ValidateContractStructure(contract);err!=nil{t.Fatalf("structural persistence validation should not use remote listeners as local: %v",err)}
	if err:=ValidateContract(contract);err==nil{t.Fatal("full unscoped validation must continue protecting all proxy listeners")}
	if err:=ValidateContract(contract,"node-b");err!=nil{t.Fatalf("local node without this proxy listener should accept the unrelated rule: %v",err)}
	if err:=ValidateContract(contract,"node-a");err==nil{t.Fatal("local node owning the protected proxy listener must reject the drop rule")}
}
func TestValidateContractProtectedListenersChecksResolvedDNATAddresses(t *testing.T) {
	reservation:=Reservation{Name:"wings-api",Address:"node.example.test",ResolvedAddresses:[]string{"192.0.2.10"},Port:8080,Protocol:ProtocolTCP}
	contract:=Contract{ManagedNATRules:[]ManagedNATRule{{ID:"redirect",PublicAddress:"192.0.2.10",PublicPort:8080,TargetAddress:"10.0.0.2",TargetPort:8080,Protocol:ProtocolTCP}}}
	if err:=validateContractProtectedListeners(contract,[]Reservation{reservation});err==nil{t.Fatal("DNAT public address matching a resolved protected hostname was accepted")}
	contract.ManagedNATRules[0].PublicAddress="198.51.100.10";contract.ManagedNATRules[0].TargetAddress="192.0.2.10"
	if err:=validateContractProtectedListeners(contract,[]Reservation{reservation});err==nil{t.Fatal("DNAT target address matching a resolved protected hostname was accepted")}
}
func TestContractsEqualExceptFeatherProxyRevisionAcceptsMonotonicRevision(t *testing.T) {
	previous:=Contract{FeatherProxyTopology:topologyFixture(4,"100.96.0.1","node-key","203.0.113.10:25565","10.20.0.10:25565")}
	current:=Contract{FeatherProxyTopology:topologyFixture(5,"100.96.0.1","node-key","203.0.113.10:25565","10.20.0.10:25565")}
	matches,currentRevision,previousRevision,err:=contractsEqualExceptFeatherProxyRevision(current,previous)
	if err!=nil{t.Fatal(err)}
	if !matches||currentRevision!=5||previousRevision!=4{t.Fatalf("expected same topology content under newer revision, got matches=%v current=%d previous=%d",matches,currentRevision,previousRevision)}
	current.ManagedRoutes=[]ManagedRoute{{ID:"unrelated",Destination:"10.0.0.0/8",Device:"eth0",Table:10080}}
	matches,_,_,err=contractsEqualExceptFeatherProxyRevision(current,previous)
	if err!=nil{t.Fatal(err)}
	if matches{t.Fatal("monotonic revision must not hide unrelated contract changes")}
}

func TestFailoverRuntimeConfigKeyIncludesRouteGateways(t *testing.T) {
	primary:=ManagedRoute{Device:"eth0",Gateway:"192.0.2.1",Destination:"0.0.0.0/0",Table:10080,Metric:10}
	backup:=ManagedRoute{Device:"eth1",Gateway:"198.51.100.1",Destination:"0.0.0.0/0",Table:10081,Metric:20}
	before:=failoverRuntimeConfigKey("1.1.1.1",primary,backup)
	primary.Gateway="192.0.2.254"
	after:=failoverRuntimeConfigKey("1.1.1.1",primary,backup)
	if before==after{t.Fatal("changing the primary gateway must reset failover counters")}
}

func TestEffectiveReservationsForRecoveryAllowsEmptyFeatherProxyTeardown(t *testing.T) {
	contract:=Contract{FeatherProxyTopology:[]byte(\`{"revision":2,"mesh":{"subnet":"100.96.0.0/16"},"peers":[],"networks":[],"proxies":[]}\`)}
	reservations,err:=effectiveReservationsForRecovery(contract,"node-a")
	if err!=nil{t.Fatalf("empty approved topology should not require the removed local peer: %v",err)}
	if len(reservations)!=0{t.Fatalf("empty topology should produce no proxy reservations, got %d",len(reservations))}
}
