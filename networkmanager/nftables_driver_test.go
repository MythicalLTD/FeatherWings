package networkmanager

import (
	"strings"
	"testing"
)

func TestManagedFirewallRuleValidation(t *testing.T) {
	rule := ManagedFirewallRule{ID:"ssh-admin",Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:22,Source:"192.0.2.0/24"}
	if err:=validateManagedFirewallRule(rule);err!=nil{t.Fatalf("valid firewall rule rejected: %v",err)}
	rule.Action="flush"
	if err:=validateManagedFirewallRule(rule);err==nil{t.Fatal("expected invalid action rejection")}
	rule.Action="accept";rule.Source="192.0.2.1/24"
	if err:=validateManagedFirewallRule(rule);err==nil{t.Fatal("expected non-canonical CIDR rejection")}
}

func TestManagedNATRuleValidation(t *testing.T) {
	rule:=ManagedNATRule{ID:"game-forward",Protocol:ProtocolUDP,PublicAddress:"203.0.113.10",PublicPort:27015,TargetAddress:"10.80.0.10",TargetPort:27015}
	if err:=validateManagedNATRule(rule);err!=nil{t.Fatalf("valid NAT rule rejected: %v",err)}
	rule.TargetAddress="2001:db8::10"
	if err:=validateManagedNATRule(rule);err==nil{t.Fatal("expected mixed address family rejection")}
}

func TestFirewallAndNATRemovalRequireApproval(t *testing.T) {
	previous:=Contract{
		ManagedFirewallRules:[]ManagedFirewallRule{{ID:"ssh",Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:22}},
		ManagedNATRules:[]ManagedNATRule{{ID:"game",Protocol:ProtocolUDP,PublicAddress:"203.0.113.10",PublicPort:27015,TargetAddress:"10.80.0.10",TargetPort:27015}},
	}
	if err:=ValidateTransition(previous,Contract{},nil);err==nil||!strings.Contains(err.Error(),"firewall:ssh"){t.Fatalf("expected firewall approval, got %v",err)}
	if err:=ValidateTransition(previous,Contract{},[]string{"firewall:ssh","nat:game"});err!=nil{t.Fatalf("approved firewall/NAT removal rejected: %v",err)}
}

func TestNFTablesRenderingUsesDedicatedTableAndOwnedRuleIDs(t *testing.T) {
	rule:=ManagedFirewallRule{ID:"ssh-admin",Family:4,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:22,Source:"192.0.2.0/24"}
	line,err:=renderNFTFirewallRule(rule);if err!=nil{t.Fatal(err)}
	if !strings.Contains(line,"input ip saddr 192.0.2.0/24 tcp dport 22 accept")||!strings.Contains(line,"fw-nm:firewall:ssh-admin"){t.Fatalf("unexpected rendered rule: %s",line)}
	nat:=ManagedNATRule{ID:"game",Protocol:ProtocolUDP,PublicAddress:"203.0.113.10",PublicPort:27015,TargetAddress:"10.80.0.10",TargetPort:27015}
	pre,forward,err:=renderNFTNATRule(nat);if err!=nil{t.Fatal(err)}
	if !strings.Contains(pre,"prerouting ip daddr 203.0.113.10 udp dport 27015 dnat to 10.80.0.10:27015"){t.Fatalf("unexpected NAT rule: %s",pre)}
	if !strings.Contains(forward,"forward ct status dnat ip daddr 10.80.0.10 udp dport 27015 accept"){t.Fatalf("unexpected forward rule: %s",forward)}
}

func TestManagedFirewallRuleRejectsMixedAddressFamilies(t *testing.T) {
	rule := ManagedFirewallRule{
		ID:"mixed-family", Direction:"input", Action:"accept",
		Source:"192.0.2.0/24", Destination:"2001:db8::/32",
	}
	if err:=validateManagedFirewallRule(rule);err==nil||!strings.Contains(err.Error(),"families differ") {
		t.Fatalf("expected mixed address family rejection, got %v",err)
	}
}
