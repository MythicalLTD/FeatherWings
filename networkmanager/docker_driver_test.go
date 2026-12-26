package networkmanager

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/network"
)



func TestManagedDockerAttachmentRequiresCanonicalContainerID(t *testing.T) {
	base := ManagedDockerAttachment{ID:"server-a",NetworkID:"private-game",ContainerID:"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",IPv4:"10.80.0.10"}
	if err := validateManagedDockerAttachment(base); err != nil { t.Fatalf("full lowercase container ID rejected: %v",err) }
	base.ContainerID = "0123456789ab"
	if err := validateManagedDockerAttachment(base); err == nil { t.Fatal("abbreviated container ID must be rejected") }
	base.ContainerID = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	if err := validateManagedDockerAttachment(base); err == nil { t.Fatal("uppercase container ID must be rejected") }
}

func TestManagedDockerAttachmentRequiresCanonicalContainerID(t *testing.T) {
	base := ManagedDockerAttachment{ID:"server-a",NetworkID:"private-game",ContainerID:"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",IPv4:"10.80.0.10"}
	if err := validateManagedDockerAttachment(base); err != nil { t.Fatalf("full lowercase container ID rejected: %v",err) }
	base.ContainerID = "0123456789ab"
	if err := validateManagedDockerAttachment(base); err == nil { t.Fatal("abbreviated container ID must be rejected") }
	base.ContainerID = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	if err := validateManagedDockerAttachment(base); err == nil { t.Fatal("uppercase container ID must be rejected") }
}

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
		ManagedDockerAttachments:[]ManagedDockerAttachment{{ID:"server-a",NetworkID:"private-game",ContainerID:"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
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

type fakeDockerNotFound struct{}
func (fakeDockerNotFound) Error()string{return "network not found"}
func (fakeDockerNotFound) NotFound(){}

type fakeDockerNetworkAPI struct {
	networks map[string]network.Inspect
	nextID int
	created int
	removed int
	connected int
	disconnected int
}
func newFakeDockerNetworkAPI()*fakeDockerNetworkAPI{
	return &fakeDockerNetworkAPI{networks:make(map[string]network.Inspect)}
}
func (f *fakeDockerNetworkAPI) NetworkList(context.Context,network.ListOptions)([]network.Summary,error){
	out:=make([]network.Summary,0,len(f.networks))
	for _,item:=range f.networks{
		out=append(out,network.Summary{
			ID:item.ID,Name:item.Name,Driver:item.Driver,Labels:cloneStringMap(item.Labels),
			Scope:item.Scope,EnableIPv6:item.EnableIPv6,Internal:item.Internal,Attachable:item.Attachable,
		})
	}
	return out,nil
}
func (f *fakeDockerNetworkAPI) NetworkInspect(_ context.Context,id string,_ network.InspectOptions)(network.Inspect,error){
	for _,item:=range f.networks{if item.ID==id||item.Name==id{return item,nil}}
	return network.Inspect{},fakeDockerNotFound{}
}
func (f *fakeDockerNetworkAPI) NetworkCreate(_ context.Context,name string,options network.CreateOptions)(network.CreateResponse,error){
	if options.EnableIPv6==nil{return network.CreateResponse{},errors.New("IPv6 configuration pointer was not supplied")}
	f.nextID++
	id:=fmt.Sprintf("fake-network-%d",f.nextID)
	item:=network.Inspect{
		ID:id,Name:name,Driver:options.Driver,EnableIPv6:*options.EnableIPv6,
		Internal:options.Internal,Attachable:options.Attachable,
		IPAM:network.IPAM{Driver:options.IPAM.Driver,Options:options.IPAM.Options,Config:options.IPAM.Config},
		Options:cloneStringMap(options.Options),Labels:cloneStringMap(options.Labels),
		Containers:make(map[string]network.EndpointResource),
	}
	f.networks[name]=item
	f.created++
	return network.CreateResponse{ID:id},nil
}
func (f *fakeDockerNetworkAPI) NetworkRemove(_ context.Context,id string)error{
	for name,item:=range f.networks{
		if item.ID==id{delete(f.networks,name);f.removed++;return nil}
	}
	return fakeDockerNotFound{}
}
func (f *fakeDockerNetworkAPI) NetworkConnect(_ context.Context,networkID,containerID string,settings *network.EndpointSettings)error{
	for name,item:=range f.networks{
		if item.ID!=networkID{continue}
		if item.Containers==nil{item.Containers=make(map[string]network.EndpointResource)}
		endpoint:=network.EndpointResource{}
		if settings!=nil&&settings.IPAMConfig!=nil{
			if settings.IPAMConfig.IPv4Address!=""{endpoint.IPv4Address=settings.IPAMConfig.IPv4Address}
			if settings.IPAMConfig.IPv6Address!=""{endpoint.IPv6Address=settings.IPAMConfig.IPv6Address}
		}
		item.Containers[containerID]=endpoint
		f.networks[name]=item
		f.connected++
		return nil
	}
	return fakeDockerNotFound{}
}
func (f *fakeDockerNetworkAPI) NetworkDisconnect(_ context.Context,networkID,containerID string,_ bool)error{
	for name,item:=range f.networks{
		if item.ID!=networkID{continue}
		if _,ok:=item.Containers[containerID];!ok{return fakeDockerNotFound{}}
		delete(item.Containers,containerID)
		f.networks[name]=item
		f.disconnected++
		return nil
	}
	return fakeDockerNotFound{}
}

func TestDockerNetworkDriverCreateHealthAndRollback(t *testing.T){
	api:=newFakeDockerNetworkAPI()
	driver:=NewDockerNetworkDriver(api)
	previous:=Contract{}
	desired:=Contract{
		ManagedDockerNetworks:[]ManagedDockerNetwork{{
			ID:"private-game",Name:"featherpanel-private-game",Driver:"bridge",
			IPAM:[]ManagedDockerIPAMConfig{{Subnet:"10.80.0.0/16",Gateway:"10.80.0.1"}},
		}},
		ManagedDockerAttachments:[]ManagedDockerAttachment{{
			ID:"game-server",NetworkID:"private-game",
			ContainerID:"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			IPv4:"10.80.0.10",
		}},
	}
	plan,err:=driver.Plan(context.Background(),previous,desired)
	if err!=nil{t.Fatal(err)}
	if err:=driver.Preflight(context.Background(),plan);err!=nil{t.Fatal(err)}
	token,err:=driver.Apply(context.Background(),plan)
	if err!=nil{t.Fatal(err)}
	if api.created!=1{t.Fatalf("expected one Docker network create, got %d",api.created)}
	if api.connected!=1{t.Fatalf("expected one container attachment, got %d",api.connected)}
	if err:=driver.HealthCheck(context.Background(),desired);err!=nil{t.Fatal(err)}
	created,ok:=api.networks["featherpanel-private-game"]
	if !ok||!dockerNetworkOwnedBy(created,"private-game"){t.Fatalf("created network does not have manager ownership labels: %#v",created)}
	if err:=driver.Rollback(context.Background(),plan,token);err!=nil{t.Fatal(err)}
	if len(api.networks)!=0||api.removed!=1{t.Fatalf("Docker rollback did not remove the created network: %#v",api)}
	if api.disconnected!=1{t.Fatalf("Docker rollback did not disconnect the managed container: %#v",api)}
}

func TestDockerNetworkDriverRefusesUnmanagedNameCollision(t *testing.T){
	api:=newFakeDockerNetworkAPI()
	api.networks["featherpanel-private-game"]=network.Inspect{
		ID:"unmanaged",Name:"featherpanel-private-game",Driver:"bridge",
		Containers:map[string]network.EndpointResource{},
	}
	driver:=NewDockerNetworkDriver(api)
	desired:=Contract{ManagedDockerNetworks:[]ManagedDockerNetwork{{
		ID:"private-game",Name:"featherpanel-private-game",Driver:"bridge",
	}}}
	plan,err:=driver.Plan(context.Background(),Contract{},desired)
	if err!=nil{t.Fatal(err)}
	if err:=driver.Preflight(context.Background(),plan);err==nil||!strings.Contains(err.Error(),"already exists"){
		t.Fatalf("expected unmanaged Docker name collision rejection, got %v",err)
	}
	if api.created!=0||api.removed!=0{t.Fatal("preflight must not mutate Docker networks")}
}

func TestDockerHealthCheckReportsUnavailableClientEvenWithEmptyContract(t *testing.T) {
	driver:=NewDockerNetworkDriver(nil)
	if err:=driver.HealthCheck(context.Background(),Contract{});err==nil||!strings.Contains(err.Error(),"health cannot be verified"){
		t.Fatalf("expected unavailable Docker client to be reported, got %v",err)
	}
}
