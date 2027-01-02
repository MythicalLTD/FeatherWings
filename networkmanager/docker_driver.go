package networkmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/mythicalltd/featherwings/environment"
)

const (
	dockerNetworkManagerLabel = "io.featherpanel.network-manager.managed"
	dockerNetworkIDLabel = "io.featherpanel.network-manager.id"
)

var (
	dockerNetworkNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	dockerNetworkDriverPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

type DockerNetworkAPI interface {
	NetworkList(context.Context, network.ListOptions) ([]network.Summary, error)
	NetworkInspect(context.Context, string, network.InspectOptions) (network.Inspect, error)
	NetworkCreate(context.Context, string, network.CreateOptions) (network.CreateResponse, error)
	NetworkRemove(context.Context, string) error
	NetworkConnect(context.Context, string, string, *network.EndpointSettings) error
	NetworkDisconnect(context.Context, string, string, bool) error
}

type dockerNetworkDriverPlan struct {
	Previous Contract `json:"previous"`
	Desired Contract `json:"desired"`
}
type dockerNetworkRollbackToken struct {
	Previous Contract `json:"previous"`
	Desired Contract `json:"desired"`
}

type DockerNetworkDriver struct { api DockerNetworkAPI }

func NewDockerNetworkDriver(api DockerNetworkAPI) *DockerNetworkDriver { return &DockerNetworkDriver{api:api} }

func NewDockerNetworkDriverFromEnvironment() (*DockerNetworkDriver,error) {
	api,err:=environment.Docker()
	if err!=nil{return NewDockerNetworkDriver(nil),err}
	return NewDockerNetworkDriver(api),nil
}

func (d *DockerNetworkDriver) Name()string{return "docker-networks"}

func (d *DockerNetworkDriver) Plan(_ context.Context,previous,desired Contract)(DriverPlan,error){
	changes:=dockerNetworkChanges(previous,desired)
	opaque,err:=json.Marshal(dockerNetworkDriverPlan{Previous:cloneContract(previous),Desired:cloneContract(desired)})
	if err!=nil{return DriverPlan{},fmt.Errorf("encode Docker network plan: %w",err)}
	return DriverPlan{Driver:d.Name(),Changes:changes,Opaque:opaque},nil
}

func (d *DockerNetworkDriver) Preflight(ctx context.Context,plan DriverPlan)error{
	payload,err:=decodeDockerNetworkPlan(plan);if err!=nil{return err}
	if len(plan.Changes)==0{return nil}
	if d==nil||d.api==nil{return fmt.Errorf("Docker Engine API client is unavailable; managed Docker network changes cannot be applied")}
	if err:=d.verifyManagedState(ctx,payload.Previous);err!=nil{return fmt.Errorf("Docker network preflight: %w",err)}
	previous:=managedDockerNetworkMap(payload.Previous.ManagedDockerNetworks)
	for _,old:=range payload.Previous.ManagedDockerNetworks{
		next,remains:=managedDockerNetworkMap(payload.Desired.ManagedDockerNetworks)[old.ID]
		if remains&&sameManagedDockerNetworkSpec(old,next){continue}
		live,found,inspectErr:=d.inspectByName(ctx,old.Name);if inspectErr!=nil{return inspectErr}
		bridgeName:=strings.TrimSpace(old.Options["com.docker.network.bridge.name"])
		if bridgeName==""&&found&&strings.EqualFold(old.Driver,"bridge")&&len(live.ID)>=12{bridgeName="br-"+live.ID[:12]}
		if bridgeName!=""{for _,route:=range payload.Previous.ManagedRoutes{if route.Device==bridgeName{return fmt.Errorf("managed route %q still uses Docker bridge %q; drain the route in a separate transaction before removing or replacing the network",route.ID,bridgeName)}}}
	}
	for _,next:=range payload.Desired.ManagedDockerNetworks{
		old,exists:=previous[next.ID]
		if exists&&sameManagedDockerNetworkSpec(old,next){continue}
		live,found,err:=d.inspectByName(ctx,next.Name);if err!=nil{return err}
		if !found{continue}
		if exists&&live.Name==old.Name&&dockerNetworkOwnedBy(live,old.ID)&&sameDockerNetworkConfig(live,old){continue}
		return fmt.Errorf("Docker network name %q already exists and is not the expected managed baseline",next.Name)
	}
	return nil
}

func (d *DockerNetworkDriver) Apply(ctx context.Context,plan DriverPlan)(RollbackToken,error){
	payload,err:=decodeDockerNetworkPlan(plan);if err!=nil{return nil,err}
	if len(plan.Changes)==0{return nil,nil}
	if d==nil||d.api==nil{return nil,fmt.Errorf("Docker Engine API client is unavailable")}
	if err:=d.verifyManagedState(ctx,payload.Previous);err!=nil{
		return nil,fmt.Errorf("Docker network state changed after preflight: %w",err)
	}
	token,err:=json.Marshal(dockerNetworkRollbackToken{Previous:cloneContract(payload.Previous),Desired:cloneContract(payload.Desired)})
	if err!=nil{return nil,fmt.Errorf("encode Docker network rollback token: %w",err)}
	if err:=d.reconcile(ctx,payload.Previous,payload.Desired);err!=nil{return RollbackToken(token),err}
	return RollbackToken(token),nil
}

func (d *DockerNetworkDriver) HealthCheck(ctx context.Context,desired Contract)error{
	if d==nil||d.api==nil{
		return fmt.Errorf("Docker Engine API client is unavailable; managed Docker resource health cannot be verified")
	}
	if err:=d.verifyManagedState(ctx,desired);err!=nil{return fmt.Errorf("Docker network health check: %w",err)}
	listed,err:=d.api.NetworkList(ctx,network.ListOptions{});if err!=nil{return fmt.Errorf("list Docker networks during health check: %w",err)}
	expected:=make(map[string]struct{},len(desired.ManagedDockerNetworks));for _,item:=range desired.ManagedDockerNetworks{expected[item.ID]=struct{}{}}
	for _,item:=range listed{if item.Labels[dockerNetworkManagerLabel]!="true"{continue};if _,ok:=expected[item.Labels[dockerNetworkIDLabel]];!ok{return fmt.Errorf("orphaned FeatherWings-managed Docker network %q is not in the contract",item.Name)}}
	return nil
}
func (d *DockerNetworkDriver) HealthCheckPlan(ctx context.Context,desired Contract,plan DriverPlan)error{
	if len(plan.Changes)==0{return nil}
	if d==nil||d.api==nil{return fmt.Errorf("Docker Engine API client is unavailable; cannot verify a transaction that changed Docker networks")}
	return d.HealthCheck(ctx,desired)
}
func (d *DockerNetworkDriver) Rollback(ctx context.Context,_ DriverPlan,token RollbackToken)error{
	if len(token)==0{return nil}
	if d==nil||d.api==nil{return fmt.Errorf("Docker Engine API client is unavailable during rollback")}
	var payload dockerNetworkRollbackToken
	if err:=json.Unmarshal(token,&payload);err!=nil{return fmt.Errorf("decode Docker network rollback token: %w",err)}
	if err:=d.verifyTransitionLiveState(ctx,payload.Previous,payload.Desired);err!=nil{
		return fmt.Errorf("refusing Docker rollback because live state is not attributable to this transaction: %w",err)
	}
	return d.reconcile(ctx,payload.Desired,payload.Previous)
}

func (d *DockerNetworkDriver) verifyManagedState(ctx context.Context,expected Contract)error{
	networks:=managedDockerNetworkMap(expected.ManagedDockerNetworks)
	attachments:=managedDockerAttachmentMap(expected.ManagedDockerAttachments)
	for _,spec:=range expected.ManagedDockerNetworks{
		live,found,err:=d.inspectByName(ctx,spec.Name);if err!=nil{return err}
		if !found{return fmt.Errorf("managed Docker network %q is missing",spec.Name)}
		if !dockerNetworkOwnedBy(live,spec.ID){return fmt.Errorf("Docker network %q is not owned by this Network Manager contract",spec.Name)}
		if !sameDockerNetworkConfig(live,spec){return fmt.Errorf("Docker network %q configuration drifted from the persisted contract",spec.Name)}
		if err:=verifyDockerEndpoints(live,spec.ID,attachments);err!=nil{return err}
	}
	listed,err:=d.api.NetworkList(ctx,network.ListOptions{});if err!=nil{return fmt.Errorf("list Docker networks: %w",err)}
	for _,item:=range listed{
		if item.Labels[dockerNetworkManagerLabel]!="true"{continue}
		if _,ok:=networks[item.Labels[dockerNetworkIDLabel]];!ok{return fmt.Errorf("untracked FeatherWings-managed Docker network %q is present",item.Name)}
	}
	return nil
}

// verifyTransitionLiveState accepts only Docker objects that match either side
// of the in-flight transaction. Missing networks/attachments are valid during
// partial apply; unowned, drifted, or unknown endpoints are not.
func (d *DockerNetworkDriver) verifyTransitionLiveState(ctx context.Context,previous,desired Contract)error{
	previousNetworks:=managedDockerNetworkMap(previous.ManagedDockerNetworks)
	desiredNetworks:=managedDockerNetworkMap(desired.ManagedDockerNetworks)
	knownAttachments:=append(append([]ManagedDockerAttachment(nil),previous.ManagedDockerAttachments...),desired.ManagedDockerAttachments...)
	allowedIDs:=make(map[string]struct{},len(previousNetworks)+len(desiredNetworks))
	for id:=range previousNetworks{allowedIDs[id]=struct{}{}}
	for id:=range desiredNetworks{allowedIDs[id]=struct{}{}}

	verifyLive:=func(live network.Inspect)error{
		id:=live.Labels[dockerNetworkIDLabel]
		if !dockerNetworkOwnedBy(live,id){return fmt.Errorf("Docker network %q is missing a valid Network Manager ownership label",live.Name)}
		if _,ok:=allowedIDs[id];!ok{return fmt.Errorf("Docker network %q has an ID outside both sides of the transaction",live.Name)}
		old,oldOK:=previousNetworks[id]
		next,nextOK:=desiredNetworks[id]
		matches:=(oldOK&&live.Name==old.Name&&sameDockerNetworkConfig(live,old))||
			(nextOK&&live.Name==next.Name&&sameDockerNetworkConfig(live,next))
		if !matches{return fmt.Errorf("Docker network %q matches neither side of the transaction",live.Name)}
		return verifyDockerEndpointsAgainstTransition(live,id,knownAttachments)
	}

	// Check both names from either side. The live resource may legitimately
	// carry the previous or desired logical ID when replacing a network name.
	checkedNames:=make(map[string]struct{})
	for _,spec:=range append(append([]ManagedDockerNetwork(nil),previous.ManagedDockerNetworks...),desired.ManagedDockerNetworks...){
		if _,done:=checkedNames[spec.Name];done{continue}
		checkedNames[spec.Name]=struct{}{}
		live,found,err:=d.inspectByName(ctx,spec.Name)
		if err!=nil{return err}
		if found{
			if err:=verifyLive(live);err!=nil{return err}
		}
	}

	listed,err:=d.api.NetworkList(ctx,network.ListOptions{})
	if err!=nil{return fmt.Errorf("list Docker networks during rollback verification: %w",err)}
	for _,summary:=range listed{
		if summary.Labels[dockerNetworkManagerLabel]!="true"{continue}
		id:=summary.Labels[dockerNetworkIDLabel]
		if _,ok:=allowedIDs[id];!ok{return fmt.Errorf("untracked FeatherWings Docker network %q is present during rollback",summary.Name)}
		live,err:=d.api.NetworkInspect(ctx,summary.ID,network.InspectOptions{})
		if err!=nil{return fmt.Errorf("inspect Docker network %q during rollback verification: %w",summary.Name,err)}
		if err:=verifyLive(live);err!=nil{return err}
	}
	return nil
}

func verifyDockerEndpointsAgainstTransition(live network.Inspect,networkID string,known []ManagedDockerAttachment)error{
	for containerID,endpoint:=range live.Containers{
		matched:=false
		for _,spec:=range known{
			if spec.NetworkID==networkID&&spec.ContainerID==containerID&&dockerEndpointMatches(endpoint,spec){
				matched=true
				break
			}
		}
		if !matched{return fmt.Errorf("Docker network %q has container %q or endpoint data outside both sides of the transaction",live.Name,containerID)}
	}
	return nil
}

func (d *DockerNetworkDriver) reconcile(ctx context.Context,from,to Contract)error{
	fromNetworks:=managedDockerNetworkMap(from.ManagedDockerNetworks)
	toNetworks:=managedDockerNetworkMap(to.ManagedDockerNetworks)
	fromAttachments:=managedDockerAttachmentMap(from.ManagedDockerAttachments)
	toAttachments:=managedDockerAttachmentMap(to.ManagedDockerAttachments)
	allowed:=make(map[string]map[string]struct{})
	addAllowed:=func(items map[string]ManagedDockerAttachment){for _,a:=range items{if allowed[a.NetworkID]==nil{allowed[a.NetworkID]=make(map[string]struct{})};allowed[a.NetworkID][a.ContainerID]=struct{}{}}}
	addAllowed(fromAttachments);addAllowed(toAttachments)
	replaced:=make(map[string]bool)

	for _,old:=range from.ManagedDockerNetworks{
		next,remains:=toNetworks[old.ID]
		if remains&&sameManagedDockerNetworkSpec(old,next){continue}
		live,found,err:=d.inspectByName(ctx,old.Name);if err!=nil{return err}
		if !found{replaced[old.ID]=true;continue}
		if !dockerNetworkOwnedBy(live,old.ID){return fmt.Errorf("refusing to remove unmanaged Docker network %q",old.Name)}
		for containerID:=range live.Containers{
			if _,known:=allowed[old.ID][containerID];!known{return fmt.Errorf("refusing to detach untracked container %q from Docker network %q",containerID,old.Name)}
			if err:=d.api.NetworkDisconnect(ctx,live.ID,containerID,false);err!=nil{return fmt.Errorf("disconnect container %q from Docker network %q: %w",containerID,old.Name,err)}
		}
		if err:=d.api.NetworkRemove(ctx,live.ID);err!=nil{return fmt.Errorf("remove managed Docker network %q: %w",old.Name,err)}
		replaced[old.ID]=true
	}

	for _,spec:=range to.ManagedDockerNetworks{
		old,existed:=fromNetworks[spec.ID]
		needsCreate:=!existed||replaced[spec.ID]||!sameManagedDockerNetworkSpec(old,spec)
		live,found,err:=d.inspectByName(ctx,spec.Name);if err!=nil{return err}
		if needsCreate{
			if found{
				if !dockerNetworkOwnedBy(live,spec.ID)||!sameDockerNetworkConfig(live,spec){return fmt.Errorf("Docker network name %q is occupied by a different resource",spec.Name)}
				continue
			}
			created,err:=d.api.NetworkCreate(ctx,spec.Name,dockerNetworkCreateOptions(spec))
			if err!=nil{return fmt.Errorf("create Docker network %q: %w",spec.Name,err)}
			if strings.TrimSpace(created.ID)==""{return fmt.Errorf("Docker Engine returned an empty ID for network %q",spec.Name)}
			continue
		}
		if !found||!dockerNetworkOwnedBy(live,spec.ID)||!sameDockerNetworkConfig(live,spec){return fmt.Errorf("managed Docker network %q changed during transaction",spec.Name)}
	}

	for _,spec:=range to.ManagedDockerNetworks{
		live,found,err:=d.inspectByName(ctx,spec.Name);if err!=nil{return err}
		if !found||!dockerNetworkOwnedBy(live,spec.ID){return fmt.Errorf("Docker network %q disappeared during attachment reconciliation",spec.Name)}
		expected:=make(map[string]ManagedDockerAttachment)
		for _,a:=range to.ManagedDockerAttachments{if a.NetworkID==spec.ID{expected[a.ContainerID]=a}}
		known:=allowed[spec.ID]
		for containerID,endpoint:=range live.Containers{
			if _,ok:=known[containerID];!ok{return fmt.Errorf("refusing to change untracked endpoint %q on network %q",containerID,spec.Name)}
			next,remains:=expected[containerID]
			if !remains||!dockerEndpointMatches(endpoint,next){
				if err:=d.api.NetworkDisconnect(ctx,live.ID,containerID,false);err!=nil{return fmt.Errorf("disconnect container %q from network %q: %w",containerID,spec.Name,err)}
			}
		}
		for _,a:=range to.ManagedDockerAttachments{
			if a.NetworkID!=spec.ID{continue}
			live,found,err=d.inspectByName(ctx,spec.Name);if err!=nil{return err};if !found{return fmt.Errorf("Docker network %q disappeared while attaching containers",spec.Name)}
			if endpoint,ok:=live.Containers[a.ContainerID];ok&&dockerEndpointMatches(endpoint,a){continue}
			if _,ok:=live.Containers[a.ContainerID];ok{
				if err:=d.api.NetworkDisconnect(ctx,live.ID,a.ContainerID,false);err!=nil{return fmt.Errorf("disconnect changed attachment %q: %w",a.ID,err)}
			}
			var settings *network.EndpointSettings
			if a.IPv4!=""||a.IPv6!=""{settings=&network.EndpointSettings{IPAMConfig:&network.EndpointIPAMConfig{IPv4Address:a.IPv4,IPv6Address:a.IPv6}}}
			if err:=d.api.NetworkConnect(ctx,live.ID,a.ContainerID,settings);err!=nil{return fmt.Errorf("connect container %q to network %q: %w",a.ContainerID,spec.Name,err)}
		}
	}
	return nil
}

func (d *DockerNetworkDriver) inspectByName(ctx context.Context,name string)(network.Inspect,bool,error){
	live,err:=d.api.NetworkInspect(ctx,name,network.InspectOptions{})
	if err!=nil{if client.IsErrNotFound(err){return network.Inspect{},false,nil};return network.Inspect{},false,fmt.Errorf("inspect Docker network %q: %w",name,err)}
	return live,true,nil
}

func decodeDockerNetworkPlan(plan DriverPlan)(dockerNetworkDriverPlan,error){
	var payload dockerNetworkDriverPlan
	if len(plan.Opaque)==0{return payload,fmt.Errorf("Docker network plan payload is missing")}
	if err:=json.Unmarshal(plan.Opaque,&payload);err!=nil{return payload,fmt.Errorf("decode Docker network plan: %w",err)}
	if err:=ValidateContract(Contract{ManagedDockerNetworks:payload.Previous.ManagedDockerNetworks,ManagedDockerAttachments:payload.Previous.ManagedDockerAttachments});err!=nil{return payload,fmt.Errorf("invalid previous Docker network state: %w",err)}
	if err:=ValidateContract(Contract{ManagedDockerNetworks:payload.Desired.ManagedDockerNetworks,ManagedDockerAttachments:payload.Desired.ManagedDockerAttachments});err!=nil{return payload,fmt.Errorf("invalid desired Docker network state: %w",err)}
	return payload,nil
}

func dockerNetworkChanges(previous,desired Contract)[]Change{
	oldNetworks,newNetworks:=managedDockerNetworkMap(previous.ManagedDockerNetworks),managedDockerNetworkMap(desired.ManagedDockerNetworks)
	networkIDs:=map[string]struct{}{};for id:=range oldNetworks{networkIDs[id]=struct{}{}};for id:=range newNetworks{networkIDs[id]=struct{}{}}
	changes:=make([]Change,0)
	for _,id:=range sortedDockerIDs(networkIDs){
		old,had:=oldNetworks[id];next,has:=newNetworks[id]
		switch{
		case !had&&has:changes=append(changes,Change{Resource:"docker-network:"+id,Action:"create",After:dockerNetworkSummary(next),Risk:"medium"})
		case had&&!has:changes=append(changes,Change{Resource:"docker-network:"+id,Action:"remove",Before:dockerNetworkSummary(old),Risk:"high"})
		case had&&has&&!sameManagedDockerNetworkSpec(old,next):changes=append(changes,Change{Resource:"docker-network:"+id,Action:"replace",Before:dockerNetworkSummary(old),After:dockerNetworkSummary(next),Risk:"high"})
		}
	}
	oldAttachments,newAttachments:=managedDockerAttachmentMap(previous.ManagedDockerAttachments),managedDockerAttachmentMap(desired.ManagedDockerAttachments)
	attachmentIDs:=map[string]struct{}{};for id:=range oldAttachments{attachmentIDs[id]=struct{}{}};for id:=range newAttachments{attachmentIDs[id]=struct{}{}}
	for _,id:=range sortedDockerIDs(attachmentIDs){
		old,had:=oldAttachments[id];next,has:=newAttachments[id]
		switch{
		case !had&&has:changes=append(changes,Change{Resource:"docker-attachment:"+id,Action:"connect",After:dockerAttachmentSummary(next),Risk:"medium"})
		case had&&!has:changes=append(changes,Change{Resource:"docker-attachment:"+id,Action:"disconnect",Before:dockerAttachmentSummary(old),Risk:"high"})
		case had&&has&&!sameManagedDockerAttachment(old,next):changes=append(changes,Change{Resource:"docker-attachment:"+id,Action:"reconnect",Before:dockerAttachmentSummary(old),After:dockerAttachmentSummary(next),Risk:"high"})
		}
	}
	return changes
}

func managedDockerNetworkMap(items []ManagedDockerNetwork)map[string]ManagedDockerNetwork{out:=make(map[string]ManagedDockerNetwork,len(items));for _,v:=range items{out[v.ID]=v};return out}
func managedDockerAttachmentMap(items []ManagedDockerAttachment)map[string]ManagedDockerAttachment{out:=make(map[string]ManagedDockerAttachment,len(items));for _,v:=range items{out[v.ID]=v};return out}
func sortedDockerIDs(items map[string]struct{})[]string{out:=make([]string,0,len(items));for id:=range items{out=append(out,id)};sort.Strings(out);return out}
func dockerNetworkSummary(v ManagedDockerNetwork)string{b,_:=json.Marshal(v);return string(b)}
func dockerAttachmentSummary(v ManagedDockerAttachment)string{b,_:=json.Marshal(v);return string(b)}

func sameManagedDockerNetworkSpec(a,b ManagedDockerNetwork)bool{
	return a.ID==b.ID&&a.Name==b.Name&&a.Driver==b.Driver&&a.EnableIPv6==b.EnableIPv6&&a.Internal==b.Internal&&a.Attachable==b.Attachable&&
		normalizedIPAMDriver(a.IPAMDriver)==normalizedIPAMDriver(b.IPAMDriver)&&equalStringMap(a.IPAMOptions,b.IPAMOptions)&&
		equalStringMap(a.Options,b.Options)&&equalStringMap(a.Labels,b.Labels)&&sameDockerIPAMConfig(a.IPAM,b.IPAM)
}
func sameManagedDockerAttachment(a,b ManagedDockerAttachment)bool{return a.ID==b.ID&&a.NetworkID==b.NetworkID&&a.ContainerID==b.ContainerID&&normalizeIPString(a.IPv4)==normalizeIPString(b.IPv4)&&normalizeIPString(a.IPv6)==normalizeIPString(b.IPv6)}
func sameDockerIPAMConfig(actual,requested []ManagedDockerIPAMConfig)bool{
	if len(requested)==0{return true}
	if len(actual)!=len(requested){return false}
	used:=make([]bool,len(actual))
	for _,want:=range requested{
		matched:=-1
		for i,got:=range actual{
			if used[i]{continue}
			if canonicalPrefix(got.Subnet)!=canonicalPrefix(want.Subnet)||canonicalOptionalPrefix(got.IPRange)!=canonicalOptionalPrefix(want.IPRange){continue}
			if want.Gateway!=""&&normalizeIPString(got.Gateway)!=normalizeIPString(want.Gateway){continue}
			matched=i;break
		}
		if matched<0{return false};used[matched]=true
	}
	return true
}
func equalStringMap(a,b map[string]string)bool{
	if len(a)!=len(b){return false}
	for k,v:=range a{other,ok:=b[k];if !ok||other!=v{return false}}
	return true
}
func normalizedIPAMDriver(v string)string{if strings.TrimSpace(v)==""{return "default"};return strings.TrimSpace(v)}

func dockerOwnedLabels(spec ManagedDockerNetwork)map[string]string{labels:=cloneStringMap(spec.Labels);if labels==nil{labels=map[string]string{}};labels[dockerNetworkManagerLabel]="true";labels[dockerNetworkIDLabel]=spec.ID;return labels}
func dockerNetworkOwnedBy(live network.Inspect,id string)bool{return live.Labels[dockerNetworkManagerLabel]=="true"&&live.Labels[dockerNetworkIDLabel]==id}
func dockerNetworkCreateOptions(spec ManagedDockerNetwork)network.CreateOptions{
	ipv6:=spec.EnableIPv6
	ipam:=&network.IPAM{Driver:normalizedIPAMDriver(spec.IPAMDriver),Options:cloneStringMap(spec.IPAMOptions),Config:make([]network.IPAMConfig,0,len(spec.IPAM))}
	for _,v:=range spec.IPAM{ipam.Config=append(ipam.Config,network.IPAMConfig{Subnet:v.Subnet,IPRange:v.IPRange,Gateway:v.Gateway})}
	return network.CreateOptions{Driver:spec.Driver,EnableIPv6:&ipv6,Internal:spec.Internal,Attachable:spec.Attachable,IPAM:ipam,Options:cloneStringMap(spec.Options),Labels:dockerOwnedLabels(spec)}
}
func sameDockerNetworkConfig(live network.Inspect,spec ManagedDockerNetwork)bool{
	labels:=dockerOwnedLabels(spec)
	config:=make([]ManagedDockerIPAMConfig,0,len(live.IPAM.Config))
	for _,v:=range live.IPAM.Config{config=append(config,ManagedDockerIPAMConfig{Subnet:v.Subnet,IPRange:v.IPRange,Gateway:v.Gateway})}
	return live.Name==spec.Name&&live.Driver==spec.Driver&&live.EnableIPv6==spec.EnableIPv6&&live.Internal==spec.Internal&&live.Attachable==spec.Attachable&&
		normalizedIPAMDriver(live.IPAM.Driver)==normalizedIPAMDriver(spec.IPAMDriver)&&equalStringMap(live.IPAM.Options,spec.IPAMOptions)&&
		equalStringMap(live.Options,spec.Options)&&equalStringMap(live.Labels,labels)&&sameDockerIPAMConfig(config,spec.IPAM)
}
func verifyDockerEndpoints(live network.Inspect,networkID string,expected map[string]ManagedDockerAttachment)error{
	want:=map[string]ManagedDockerAttachment{};for _,v:=range expected{if v.NetworkID==networkID{want[v.ContainerID]=v}}
	for containerID,endpoint:=range live.Containers{attachment,ok:=want[containerID];if !ok{return fmt.Errorf("Docker network %q has untracked attached container %q",live.Name,containerID)};if !dockerEndpointMatches(endpoint,attachment){return fmt.Errorf("Docker attachment for container %q on network %q drifted",containerID,live.Name)};delete(want,containerID)}
	for containerID:=range want{return fmt.Errorf("Docker container %q is missing from managed network %q",containerID,live.Name)}
	return nil
}
func dockerEndpointMatches(endpoint network.EndpointResource,a ManagedDockerAttachment)bool{
	if a.IPv4!=""&&!sameIPWithPrefix(endpoint.IPv4Address,a.IPv4){return false}
	if a.IPv6!=""&&!sameIPWithPrefix(endpoint.IPv6Address,a.IPv6){return false}
	return true
}
func sameIPWithPrefix(actual,expected string)bool{
	if prefix,err:=netip.ParsePrefix(actual);err==nil{return normalizeIPString(prefix.Addr().String())==normalizeIPString(expected)}
	return normalizeIPString(actual)==normalizeIPString(expected)
}

func validateManagedDockerNetwork(v ManagedDockerNetwork)error{
	if !validManagedID(v.ID){return fmt.Errorf("managed Docker network ID %q is invalid",v.ID)}
	if !dockerNetworkNamePattern.MatchString(v.Name){return fmt.Errorf("managed Docker network %q has an invalid name",v.ID)}
	if !dockerNetworkDriverPattern.MatchString(v.Driver){return fmt.Errorf("managed Docker network %q has an invalid driver",v.ID)}
	for key:=range v.Labels{if key==dockerNetworkManagerLabel||key==dockerNetworkIDLabel{return fmt.Errorf("managed Docker network %q uses a reserved ownership label",v.ID)}}
	if err:=validateDockerStringMap("network options",v.Options);err!=nil{return fmt.Errorf("managed Docker network %q: %w",v.ID,err)}
	if strings.EqualFold(v.Driver,"bridge"){
		if bridgeName:=strings.TrimSpace(v.Options["com.docker.network.bridge.name"]);bridgeName!=""&&!validInterfaceName(bridgeName){
			return fmt.Errorf("managed Docker network %q has an invalid Linux bridge name",v.ID)
		}
	}
	if err:=validateDockerStringMap("network labels",v.Labels);err!=nil{return fmt.Errorf("managed Docker network %q: %w",v.ID,err)}
	if err:=validateDockerStringMap("IPAM options",v.IPAMOptions);err!=nil{return fmt.Errorf("managed Docker network %q: %w",v.ID,err)}
	for i,item:=range v.IPAM{
		subnet,err:=netip.ParsePrefix(item.Subnet);if err!=nil||subnet!=subnet.Masked(){return fmt.Errorf("managed Docker network %q IPAM subnet %d must be a canonical CIDR",v.ID,i)}
		if item.IPRange!=""{pool,e:=netip.ParsePrefix(item.IPRange);if e!=nil||pool!=pool.Masked()||!subnet.Contains(pool.Addr())||pool.Bits()<subnet.Bits(){return fmt.Errorf("managed Docker network %q IPAM range %d is invalid",v.ID,i)}}
		if item.Gateway!=""{gateway,e:=netip.ParseAddr(item.Gateway);if e!=nil||gateway.Is4()!=subnet.Addr().Is4()||!subnet.Contains(gateway){return fmt.Errorf("managed Docker network %q IPAM gateway %d is invalid",v.ID,i)}}
	}
	if !v.EnableIPv6{for _,item:=range v.IPAM{p,_:=netip.ParsePrefix(item.Subnet);if p.Addr().Is6(){return fmt.Errorf("managed Docker network %q has IPv6 IPAM but IPv6 is disabled",v.ID)}}}
	return nil
}
func validateManagedDockerAttachment(v ManagedDockerAttachment)error{
	if !validManagedID(v.ID)||!validManagedID(v.NetworkID){return fmt.Errorf("managed Docker attachment or network ID is invalid")}
	if len(v.ContainerID)!=64{return fmt.Errorf("managed Docker attachment %q requires the full 64-character lowercase hexadecimal container ID",v.ID)}
	for _,r:=range v.ContainerID{if !(r>='0'&&r<='9'||r>='a'&&r<='f'){return fmt.Errorf("managed Docker attachment %q container ID is not hexadecimal",v.ID)}}
	for family,address:=range map[string]string{"IPv4":v.IPv4,"IPv6":v.IPv6}{if address==""{continue};parsed,err:=netip.ParseAddr(address);if err!=nil{return fmt.Errorf("managed Docker attachment %q %s address is invalid",v.ID,family)};if family=="IPv4"&&!parsed.Is4()||family=="IPv6"&&!parsed.Is6(){return fmt.Errorf("managed Docker attachment %q address family does not match %s",v.ID,family)}}
	return nil
}
func validateDockerStringMap(label string,values map[string]string)error{if len(values)>128{return fmt.Errorf("%s contains too many entries",label)};for k,v:=range values{if strings.TrimSpace(k)==""||len(k)>256||len(v)>4096{return fmt.Errorf("%s contains an invalid key or value",label)}};return nil}
