package networkmanager

import (
	"strings"
	"testing"
)

func TestManagedDockerNetworkValidation(t *testing.T) {
	contract:=Contract{ManagedDockerNetworks:[]ManagedDockerNetwork{{
		ID:"private-game",Name:"featherpanel-private-game",Driver:"bridge",
		IPAM:[]ManagedDockerIPAMConfig{{Subnet:"10.80.0.0/16",Gateway:"10.80.0.1"}},
	}}}
	if err:=ValidateContract(contract);err!=nil{t.Fatalf("valid Docker network rejected: %v",err)}
	contract.ManagedDockerNetworks[0].Name="bad/name"
	if err:=ValidateContract(contract);err==nil{t.Fatal("expected invalid Docker network name rejection")}
}

func TestManagedDockerAttachmentRequiresKnownNetworkAndValidStaticIP(t *testing.T) {
	networkID:="private-game"
	containerID:="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	contract:=Contract{
		ManagedDockerNetworks:[]ManagedDockerNetwork{{ID:networkID,Name:"private-game",Driver:"bridge",IPAM:[]ManagedDockerIPAMConfig{{Subnet:"10.80.0.0/16"}}}},
		ManagedDockerAttachments:[]ManagedDockerAttachment{{ID:"server-a",NetworkID:networkID,ContainerID:containerID,IPv4:"10.80.0.10"}},
	}
	if err:=ValidateContract(contract);err!=nil{t.Fatalf("valid Docker attachment rejected: %v",err)}
	contract.ManagedDockerAttachments[0].IPv4="10.81.0.10"
	if err:=ValidateContract(contract);err==nil||!strings.Contains(err.Error(),"outside"){t.Fatalf("expected subnet validation, got %v",err)}
}

func TestManagedDockerNetworkRemovalRequiresApproval(t *testing.T) {
	previous:=Contract{ManagedDockerNetworks:[]ManagedDockerNetwork{{ID:"private-game",Name:"private-game",Driver:"bridge"}}}
	if err:=ValidateTransition(previous,Contract{},nil);err==nil||!strings.Contains(err.Error(),"docker-network:private-game"){t.Fatalf("expected explicit removal approval, got %v",err)}
	if err:=ValidateTransition(previous,Contract{},[]string{"docker-network:private-game"});err!=nil{t.Fatalf("approved removal rejected: %v",err)}
}

func TestManagedDockerAttachmentRemovalRequiresApproval(t *testing.T) {
	previous:=Contract{
		ManagedDockerNetworks:[]ManagedDockerNetwork{{ID:"private-game",Name:"private-game",Driver:"bridge"}},
		ManagedDockerAttachments:[]ManagedDockerAttachment{{ID:"server-a",NetworkID:"private-game",ContainerID:"0123456789abcdef"}},
	}
	if err:=ValidateTransition(previous,Contract{ManagedDockerNetworks:previous.ManagedDockerNetworks},nil);err==nil||!strings.Contains(err.Error(),"docker-attachment:server-a"){t.Fatalf("expected attachment removal approval, got %v",err)}
	if err:=ValidateTransition(previous,Contract{ManagedDockerNetworks:previous.ManagedDockerNetworks},[]string{"docker-attachment:server-a"});err!=nil{t.Fatalf("approved attachment removal rejected: %v",err)}
}

func TestDockerAutoAssignedIPAMIsAccepted(t *testing.T) {
	actual:=[]ManagedDockerIPAMConfig{{Subnet:"172.28.0.0/16",Gateway:"172.28.0.1"}}
	if !sameDockerIPAMConfig(actual,nil){t.Fatal("expected Docker auto-assigned subnet to be accepted when no subnet is declared")}
}

func TestDockerNetworkCreateOptionsUsesPinnedIPv6AndIPAM(t *testing.T) {
	spec:=ManagedDockerNetwork{
		ID:"test-net",Name:"featherpanel-test-net",Driver:"bridge",EnableIPv6:true,
		Internal:true,Attachable:true,
		IPAMDriver:"default",
		IPAM:[]ManagedDockerIPAMConfig{{Subnet:"10.80.0.0/16",Gateway:"10.80.0.1"}},
		Options:map[string]string{"com.docker.network.bridge.name":"fwbr-test"},
	}
	options:=dockerNetworkCreateOptions(spec)
	if options.EnableIPv6==nil||!*options.EnableIPv6{t.Fatal("Docker CreateOptions must receive an explicit IPv6 boolean pointer")}
	if options.IPAM==nil||len(options.IPAM.Config)!=1||options.IPAM.Config[0].Subnet!="10.80.0.0/16"{
		t.Fatalf("Docker IPAM options were not mapped: %#v",options.IPAM)
	}
	if options.Labels[dockerNetworkManagerLabel]!="true"||options.Labels[dockerNetworkIDLabel]!=spec.ID{
		t.Fatalf("Docker ownership labels were not set: %#v",options.Labels)
	}
}
