package networkmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const managedLinkAliasPrefix = "featherwings-nm:"

type ipLinkInfoData struct { ID *int `json:"id"` }
type ipLinkInfo struct {
	Kind string `json:"info_kind"`
	Data ipLinkInfoData `json:"info_data"`
}
type managedIPLinkRecord struct {
	Index int `json:"ifindex"`
	Name string `json:"ifname"`
	MTU int `json:"mtu"`
	Flags []string `json:"flags"`
	Alias string `json:"ifalias"`
	Parent string `json:"link"`
	Master string `json:"master"`
	Info ipLinkInfo `json:"linkinfo"`
}
type ipAddressInfoRecord struct {
	Family string `json:"family"`
	Local string `json:"local"`
	PrefixLen int `json:"prefixlen"`
	Scope string `json:"scope"`
}
type ipAddressLinkRecord struct {
	Name string `json:"ifname"`
	Addresses []ipAddressInfoRecord `json:"addr_info"`
}

type ipLinkDriverState struct {
	Links []ManagedLink `json:"links,omitempty"`
	Addresses []ManagedAddress `json:"addresses,omitempty"`
}
type ipLinkDriverPlan struct {
	Previous ipLinkDriverState `json:"previous"`
	Desired ipLinkDriverState `json:"desired"`
}
type ipLinkRollbackToken struct {
	Previous ipLinkDriverState `json:"previous"`
	Desired ipLinkDriverState `json:"desired"`
}

// IPLinkDriver creates and configures only manager-owned virtual interfaces.
type IPLinkDriver struct { runner CommandRunner }

func NewIPLinkDriver(runner CommandRunner) *IPLinkDriver {
	if runner==nil { runner=ExecCommandRunner() }
	return &IPLinkDriver{runner:runner}
}
func (d *IPLinkDriver) Name()string{return "linux-interfaces"}

func (d *IPLinkDriver) Plan(_ context.Context,previous,desired Contract)(DriverPlan,error){
	before,after:=linkStateFromContract(previous),linkStateFromContract(desired)
	opaque,err:=json.Marshal(ipLinkDriverPlan{Previous:before,Desired:after})
	if err!=nil{return DriverPlan{},fmt.Errorf("encode interface plan: %w",err)}
	changes:=append(linkChanges(before.Links,after.Links),addressChanges(before.Addresses,after.Addresses)...)
	sort.Slice(changes,func(i,j int)bool{return changes[i].Resource<changes[j].Resource})
	return DriverPlan{Driver:d.Name(),Changes:changes,Opaque:opaque},nil
}

func (d *IPLinkDriver) Preflight(ctx context.Context,plan DriverPlan)error{
	payload,err:=decodeIPLinkPlan(plan);if err!=nil{return err}
	if len(payload.Previous.Links)==0&&len(payload.Previous.Addresses)==0&&len(payload.Desired.Links)==0&&len(payload.Desired.Addresses)==0{return nil}
	if runtime.GOOS!="linux"{return fmt.Errorf("managed Linux virtual links are supported only on Linux")}
	path,err:=d.runner.LookPath("ip");if err!=nil{return fmt.Errorf("iproute2 is required for managed virtual links: %w",err)}
	live,err:=d.inspectState(ctx,path);if err!=nil{return err}
	if !sameIPLinkState(live,payload.Previous){return fmt.Errorf("managed virtual links or addresses drifted from the persisted contract")}
	oldByID:=managedLinkMap(payload.Previous.Links)
	for _,next:=range payload.Desired.Links{
		old,exists:=oldByID[next.ID]
		if exists&&sameManagedLinkConfig(old,next){continue}
		if record,found,err:=d.inspectLinkByName(ctx,path,next.Name);err!=nil{return err}else if found{
			if exists&&record.Name==old.Name&&record.Alias==managedLinkAliasPrefix+old.ID{continue}
			return fmt.Errorf("interface name %q is already occupied by an unmanaged link",next.Name)
		}
		if next.Parent!=""{
			if _,found,err:=d.inspectLinkByName(ctx,path,next.Parent);err!=nil{return err}else if !found{return fmt.Errorf("VLAN parent interface %q does not exist",next.Parent)}
		}
	}
	if err:=d.verifyNoBridgePorts(ctx,path,payload.Previous.Links,payload.Desired.Links);err!=nil{return err}
	return nil
}

func (d *IPLinkDriver) Apply(ctx context.Context,plan DriverPlan)(RollbackToken,error){
	payload,err:=decodeIPLinkPlan(plan);if err!=nil{return nil,err}
	if len(plan.Changes)==0{return nil,nil}
	if runtime.GOOS!="linux"{return nil,fmt.Errorf("managed Linux virtual links are supported only on Linux")}
	path,err:=d.runner.LookPath("ip");if err!=nil{return nil,fmt.Errorf("locate iproute2: %w",err)}
	live,err:=d.inspectState(ctx,path);if err!=nil{return nil,err}
	if !sameIPLinkState(live,payload.Previous){return nil,fmt.Errorf("managed link state changed after preflight")}
	if err:=d.verifyLinkNamesForTransition(ctx,path,payload.Previous.Links,payload.Desired.Links);err!=nil{return nil,err}
	token,err:=json.Marshal(ipLinkRollbackToken{Previous:payload.Previous,Desired:payload.Desired})
	if err!=nil{return nil,fmt.Errorf("encode interface rollback token: %w",err)}
	if err:=d.verifyNoBridgePorts(ctx,path,payload.Previous.Links,payload.Desired.Links);err!=nil{return nil,err}
	if err:=d.applyDelta(ctx,path,payload.Previous,payload.Desired);err!=nil{
		live,inspectErr:=d.inspectState(ctx,path)
		if inspectErr==nil{inspectErr=d.verifyLinkOwnershipState(ctx,path,payload.Previous.Links,payload.Desired.Links)}
		if inspectErr==nil{live,inspectErr=correlateLiveAddressIDs(live,payload.Previous,payload.Desired)}
		if inspectErr==nil{inspectErr=validateRecoverableLinkState(live,payload.Previous,payload.Desired)}
		if inspectErr==nil{inspectErr=d.applyDelta(ctx,path,live,payload.Previous)}
		if inspectErr==nil{return nil,err}
		return RollbackToken(token),fmt.Errorf("%w (automatic recovery failed: %v)",err,inspectErr)
	}
	return RollbackToken(token),nil
}

func (d *IPLinkDriver) HealthCheck(ctx context.Context,desired Contract)error{
	if runtime.GOOS!="linux"{
		if len(desired.ManagedLinks)==0&&len(desired.ManagedAddresses)==0{return nil}
		return fmt.Errorf("managed Linux virtual links are supported only on Linux")
	}
	path,err:=d.runner.LookPath("ip");if err!=nil{return fmt.Errorf("locate iproute2 for interface health check: %w",err)}
	live,err:=d.inspectState(ctx,path);if err!=nil{return err}
	if !sameIPLinkState(live,linkStateFromContract(desired)){return fmt.Errorf("managed virtual links or addresses do not match the desired contract")}
	return nil
}
func (d *IPLinkDriver) HealthCheckPlan(ctx context.Context,desired Contract,plan DriverPlan)error{return d.HealthCheck(ctx,desired)}

func (d *IPLinkDriver) RecoveryCheckPlan(ctx context.Context,previous Contract,plan DriverPlan)error{
	payload,err:=decodeIPLinkPlan(plan);if err!=nil{return err}
	if len(payload.Previous.Links)==0&&len(payload.Previous.Addresses)==0&&len(payload.Desired.Links)==0&&len(payload.Desired.Addresses)==0{return nil}
	if runtime.GOOS!="linux"{return fmt.Errorf("managed Linux virtual links are supported only on Linux")}
	path,err:=d.runner.LookPath("ip");if err!=nil{return fmt.Errorf("locate iproute2 for interface recovery: %w",err)}
	if err:=d.verifyNoUnownedPlannedLinkNames(ctx,path,payload.Previous.Links,payload.Desired.Links);err!=nil{return err}
	live,err:=d.inspectState(ctx,path);if err!=nil{return err}
	live,err=correlateLiveAddressIDs(live,payload.Previous,payload.Desired);if err!=nil{return err}
	if err:=validateRecoverableLinkState(live,payload.Previous,payload.Desired);err!=nil{return err}
	if !sameIPLinkState(live,payload.Previous){return fmt.Errorf("managed virtual links or addresses have not returned to the previous contract")}
	return nil
}
func (d *IPLinkDriver) verifyNoUnownedPlannedLinkNames(ctx context.Context,path string,previous,desired []ManagedLink)error{
	planned:=make(map[string]map[string]struct{})
	for _,link:=range append(append([]ManagedLink(nil),previous...),desired...){if planned[link.Name]==nil{planned[link.Name]=make(map[string]struct{})};planned[link.Name][managedLinkAliasPrefix+link.ID]=struct{}{}}
	if len(planned)==0{return nil}
	raw,err:=d.runner.Run(ctx,path,"-j","-d","link","show");if err!=nil{return fmt.Errorf("inspect planned interface names during recovery: %w",err)}
	var links []managedIPLinkRecord
	if err:=json.Unmarshal(raw,&links);err!=nil{return fmt.Errorf("decode planned interface names during recovery: %w",err)}
	for _,link:=range links{aliases,ok:=planned[link.Name];if !ok{continue};if _,owned:=aliases[link.Alias];!owned{return fmt.Errorf("planned interface name %q is occupied without the expected Network Manager ownership alias; refusing to adopt or delete it",link.Name)}}
	return nil
}
func (d *IPLinkDriver) Rollback(ctx context.Context,_ DriverPlan,token RollbackToken)error{
	if len(token)==0{return nil}
	var rollback ipLinkRollbackToken
	if err:=json.Unmarshal(token,&rollback);err!=nil{return fmt.Errorf("decode interface rollback token: %w",err)}
	if runtime.GOOS!="linux"{return fmt.Errorf("managed Linux virtual links are supported only on Linux")}
	path,err:=d.runner.LookPath("ip");if err!=nil{return fmt.Errorf("locate iproute2 for interface rollback: %w",err)}
	live,err:=d.inspectState(ctx,path);if err!=nil{return err}
	if err:=d.verifyLinkOwnershipState(ctx,path,rollback.Previous.Links,rollback.Desired.Links);err!=nil{return err}
	live,err=correlateLiveAddressIDs(live,rollback.Previous,rollback.Desired);if err!=nil{return err}
	if err:=validateRecoverableLinkState(live,rollback.Previous,rollback.Desired);err!=nil{return fmt.Errorf("refusing interface rollback because managed state drifted: %w",err)}
	if err:=d.verifyNoBridgePorts(ctx,path,live.Links,rollback.Previous.Links);err!=nil{return err}
	return d.applyDelta(ctx,path,live,rollback.Previous)
}

func decodeIPLinkPlan(plan DriverPlan)(ipLinkDriverPlan,error){
	var payload ipLinkDriverPlan
	if len(plan.Opaque)==0{return payload,fmt.Errorf("interface plan payload is missing")}
	if err:=json.Unmarshal(plan.Opaque,&payload);err!=nil{return payload,fmt.Errorf("decode interface plan: %w",err)}
	if err:=ValidateContract(Contract{ManagedLinks:payload.Previous.Links,ManagedAddresses:payload.Previous.Addresses});err!=nil{return payload,fmt.Errorf("invalid previous interface state: %w",err)}
	if err:=ValidateContract(Contract{ManagedLinks:payload.Desired.Links,ManagedAddresses:payload.Desired.Addresses});err!=nil{return payload,fmt.Errorf("invalid desired interface state: %w",err)}
	return payload,nil
}
func linkStateFromContract(c Contract)ipLinkDriverState{return ipLinkDriverState{Links:append([]ManagedLink(nil),c.ManagedLinks...),Addresses:append([]ManagedAddress(nil),c.ManagedAddresses...)}}
func managedLinkMap(items []ManagedLink)map[string]ManagedLink{out:=make(map[string]ManagedLink,len(items));for _,v:=range items{out[v.ID]=v};return out}
func managedAddressMap(items []ManagedAddress)map[string]ManagedAddress{out:=make(map[string]ManagedAddress,len(items));for _,v:=range items{out[v.ID]=v};return out}

func linkChanges(oldList,newList []ManagedLink)[]Change{
	oldMap,newMap:=managedLinkMap(oldList),managedLinkMap(newList);ids:=map[string]struct{}{}
	for id:=range oldMap{ids[id]=struct{}{}};for id:=range newMap{ids[id]=struct{}{}}
	ordered:=make([]string,0,len(ids));for id:=range ids{ordered=append(ordered,id)};sort.Strings(ordered)
	out:=make([]Change,0)
	for _,id:=range ordered{a,had:=oldMap[id];b,has:=newMap[id];switch{
	case !had&&has:out=append(out,Change{Resource:"link:"+id,Action:"create",After:linkSummary(b),Risk:"medium"})
	case had&&!has:out=append(out,Change{Resource:"link:"+id,Action:"remove",Before:linkSummary(a),Risk:"high"})
	case had&&has&&!sameManagedLinkConfig(a,b):
		action:="update";risk:="medium"
		if !sameManagedLinkIdentity(a,b){action="recreate";risk="high"}
		out=append(out,Change{Resource:"link:"+id,Action:action,Before:linkSummary(a),After:linkSummary(b),Risk:risk})
	}}
	return out
}
func addressChanges(oldList,newList []ManagedAddress)[]Change{
	oldMap,newMap:=managedAddressMap(oldList),managedAddressMap(newList);ids:=map[string]struct{}{}
	for id:=range oldMap{ids[id]=struct{}{}};for id:=range newMap{ids[id]=struct{}{}}
	ordered:=make([]string,0,len(ids));for id:=range ids{ordered=append(ordered,id)};sort.Strings(ordered)
	out:=make([]Change,0)
	for _,id:=range ordered{a,had:=oldMap[id];b,has:=newMap[id];switch{
	case !had&&has:out=append(out,Change{Resource:"address:"+id,Action:"add",After:addressSummary(b),Risk:"medium"})
	case had&&!has:out=append(out,Change{Resource:"address:"+id,Action:"remove",Before:addressSummary(a),Risk:"high"})
	case had&&has&&!sameManagedAddress(a,b):out=append(out,Change{Resource:"address:"+id,Action:"update",Before:addressSummary(a),After:addressSummary(b),Risk:"high"})
	}}
	return out
}
func linkSummary(v ManagedLink)string{b,_:=json.Marshal(v);return string(b)}
func addressSummary(v ManagedAddress)string{b,_:=json.Marshal(v);return string(b)}
func sameManagedLinkIdentity(a,b ManagedLink)bool{return a.ID==b.ID&&a.Name==b.Name&&a.Kind==b.Kind&&a.Parent==b.Parent&&a.VLANID==b.VLANID}
func sameManagedLinkConfig(a,b ManagedLink)bool{return sameManagedLinkIdentity(a,b)&&(b.MTU==0||a.MTU==b.MTU)&&a.Up==b.Up}
func sameManagedAddress(a,b ManagedAddress)bool{return a.ID==b.ID&&a.LinkID==b.LinkID&&canonicalInterfacePrefix(a.Prefix)==canonicalInterfacePrefix(b.Prefix)}

func (d *IPLinkDriver) inspectState(ctx context.Context,path string)(ipLinkDriverState,error){
	raw,err:=d.runner.Run(ctx,path,"-j","-d","link","show")
	if err!=nil{return ipLinkDriverState{},fmt.Errorf("list Linux links: %w",err)}
	var links []managedIPLinkRecord
	if err:=json.Unmarshal(raw,&links);err!=nil{return ipLinkDriverState{},fmt.Errorf("decode Linux link inventory: %w",err)}
	state:=ipLinkDriverState{Links:[]ManagedLink{},Addresses:[]ManagedAddress{}}
	for _,record:=range links{
		if !strings.HasPrefix(record.Alias,managedLinkAliasPrefix){continue}
		id:=strings.TrimPrefix(record.Alias,managedLinkAliasPrefix)
		if !validManagedID(id){return ipLinkDriverState{},fmt.Errorf("interface %q has an invalid Network Manager ownership alias",record.Name)}
		managed:=ManagedLink{ID:id,Name:record.Name,Kind:record.Info.Kind,Parent:record.Parent,MTU:record.MTU,Up:containsStringFold(record.Flags,"UP")}
		if record.Info.Data.ID!=nil{managed.VLANID=*record.Info.Data.ID}
		state.Links=append(state.Links,managed)
		addressRaw,err:=d.runner.Run(ctx,path,"-j","address","show","dev",record.Name)
		if err!=nil{return ipLinkDriverState{},fmt.Errorf("inspect addresses on managed link %q: %w",record.Name,err)}
		var addressLinks []ipAddressLinkRecord
		if err:=json.Unmarshal(addressRaw,&addressLinks);err!=nil{return ipLinkDriverState{},fmt.Errorf("decode addresses on managed link %q: %w",record.Name,err)}
		for _,addressLink:=range addressLinks{for _,item:=range addressLink.Addresses{
			ip,parseErr:=netip.ParseAddr(item.Local);if parseErr!=nil{return ipLinkDriverState{},fmt.Errorf("invalid address on managed link %q",record.Name)}
			if ip.IsLinkLocalUnicast(){continue}
			prefix:=netip.PrefixFrom(ip,item.PrefixLen)
			state.Addresses=append(state.Addresses,ManagedAddress{ID:"",LinkID:id,Prefix:prefix.String()})
		}}
	}
	sortIPLinkState(&state)
	return state,nil
}
func containsStringFold(items []string,want string)bool{for _,item:=range items{if strings.EqualFold(item,want){return true}};return false}

func (d *IPLinkDriver) inspectLinkByName(ctx context.Context,path,name string)(managedIPLinkRecord,bool,error){
	raw,err:=d.runner.Run(ctx,path,"-j","-d","link","show","dev",name)
	if err!=nil{if isMissingKernelObject(err){return managedIPLinkRecord{},false,nil};return managedIPLinkRecord{},false,fmt.Errorf("inspect interface %q: %w",name,err)}
	var records []managedIPLinkRecord;if err:=json.Unmarshal(raw,&records);err!=nil{return managedIPLinkRecord{},false,fmt.Errorf("decode interface %q: %w",name,err)}
	if len(records)==0{return managedIPLinkRecord{},false,nil}
	return records[0],true,nil
}

func (d *IPLinkDriver) verifyLinkNamesForTransition(ctx context.Context,path string,previous,desired []ManagedLink)error{
	oldByID:=managedLinkMap(previous)
	for _,next:=range desired{
		old,exists:=oldByID[next.ID]
		if exists{
			oldRecord,oldFound,err:=d.inspectLinkByName(ctx,path,old.Name)
			if err!=nil{return err}
			if !oldFound||oldRecord.Alias!=managedLinkAliasPrefix+old.ID{
				return fmt.Errorf("previous managed interface %q is no longer owned by Network Manager",old.Name)
			}
			if old.Name==next.Name{continue}
		}
		if _,found,err:=d.inspectLinkByName(ctx,path,next.Name);err!=nil{return err}else if found{
			return fmt.Errorf("interface name %q became occupied after preflight; refusing to overwrite an unmanaged link",next.Name)
		}
	}
	return nil
}

func (d *IPLinkDriver) verifyLinkOwnershipState(ctx context.Context,path string,previous,desired []ManagedLink)error{
	allowed:=make(map[string]map[string]struct{})
	kinds:=make(map[string]map[string]struct{})
	add:=func(items []ManagedLink){
		for _,item:=range items{
			if allowed[item.Name]==nil{allowed[item.Name]=make(map[string]struct{});kinds[item.Name]=make(map[string]struct{})}
			allowed[item.Name][managedLinkAliasPrefix+item.ID]=struct{}{}
			kinds[item.Name][item.Kind]=struct{}{}
		}
	}
	add(previous);add(desired)
	for name,aliases:=range allowed{
		record,found,err:=d.inspectLinkByName(ctx,path,name)
		if err!=nil{return err}
		if !found{continue}
		if _,ok:=aliases[record.Alias];!ok{
			return fmt.Errorf("interface %q exists without an expected Network Manager ownership alias; manual recovery is required",name)
		}
		if _,ok:=kinds[name][record.Info.Kind];!ok{
			return fmt.Errorf("interface %q has an unexpected link type during transaction recovery",name)
		}
	}
	return nil
}

func (d *IPLinkDriver) verifyNoBridgePorts(ctx context.Context,path string,previous,desired []ManagedLink)error{
	next:=managedLinkMap(desired)
	for _,old:=range previous{
		if old.Kind!="bridge"{continue}
		nextLink,ok:=next[old.ID]
		if ok&&sameManagedLinkIdentity(old,nextLink){continue}
		raw,err:=d.runner.Run(ctx,path,"-j","link","show","master",old.Name)
		if err!=nil{return fmt.Errorf("inspect members of bridge %q: %w",old.Name,err)}
		var members []managedIPLinkRecord;if err:=json.Unmarshal(raw,&members);err!=nil{return fmt.Errorf("decode members of bridge %q: %w",old.Name,err)}
		if len(members)>0{return fmt.Errorf("refusing to recreate or delete bridge %q while it has attached ports",old.Name)}
	}
	return nil
}

func (d *IPLinkDriver) applyDelta(ctx context.Context,path string,from,to ipLinkDriverState)error{
	oldLinks,newLinks:=managedLinkMap(from.Links),managedLinkMap(to.Links)
	oldAddresses,newAddresses:=managedAddressMap(from.Addresses),managedAddressMap(to.Addresses)
	recreatedLinks:=make(map[string]bool)
	for _,old:=range from.Links{
		next,ok:=newLinks[old.ID]
		if !ok||!sameManagedLinkIdentity(old,next){recreatedLinks[old.ID]=true}
	}
	for _,old:=range from.Addresses{
		next,ok:=newAddresses[old.ID]
		if !ok||!sameManagedAddress(old,next)||recreatedLinks[old.LinkID]{
			link:=oldLinks[old.LinkID]
			if _,err:=d.runner.Run(ctx,path,"address","del",old.Prefix,"dev",link.Name);err!=nil&&!isMissingKernelObject(err){return fmt.Errorf("remove address %q: %w",old.ID,err)}
		}
	}
	for _,old:=range from.Links{
		next,ok:=newLinks[old.ID]
		if ok&&sameManagedLinkIdentity(old,next){continue}
		if _,err:=d.runner.Run(ctx,path,"link","delete","dev",old.Name);err!=nil&&!isMissingKernelObject(err){return fmt.Errorf("delete managed interface %q: %w",old.Name,err)}
	}
	for _,next:=range to.Links{
		old,ok:=oldLinks[next.ID]
		if ok&&sameManagedLinkIdentity(old,next){continue}
		args:=[]string{"link","add","name",next.Name,"type",next.Kind}
		switch next.Kind{
		case "bridge","dummy":
		case "vlan":args=[]string{"link","add","link",next.Parent,"name",next.Name,"type","vlan","id",strconv.Itoa(next.VLANID)}
		}
		if _,err:=d.runner.Run(ctx,path,args...);err!=nil{return fmt.Errorf("create managed interface %q: %w",next.Name,err)}
		if _,err:=d.runner.Run(ctx,path,"link","set","dev",next.Name,"alias",managedLinkAliasPrefix+next.ID);err!=nil{
			if _,cleanupErr:=d.runner.Run(context.WithoutCancel(ctx),path,"link","delete","dev",next.Name);cleanupErr!=nil{
				return fmt.Errorf("mark managed interface %q: %w (cleanup also failed: %v)",next.Name,err,cleanupErr)
			}
			return fmt.Errorf("mark managed interface %q: %w",next.Name,err)
		}
	}
	for _,next:=range to.Links{
		if next.MTU>0{if _,err:=d.runner.Run(ctx,path,"link","set","dev",next.Name,"mtu",strconv.Itoa(next.MTU));err!=nil{return fmt.Errorf("set MTU for managed interface %q: %w",next.Name,err)}}
		state:="down";if next.Up{state="up"}
		if _,err:=d.runner.Run(ctx,path,"link","set","dev",next.Name,state);err!=nil{return fmt.Errorf("set administrative state for managed interface %q: %w",next.Name,err)}
	}
	for _,next:=range to.Addresses{
		old,ok:=oldAddresses[next.ID]
		if ok&&sameManagedAddress(old,next)&&!recreatedLinks[next.LinkID]{continue}
		link:=newLinks[next.LinkID]
		if _,err:=d.runner.Run(ctx,path,"address","replace",next.Prefix,"dev",link.Name,"noprefixroute");err!=nil{return fmt.Errorf("assign address %q to %q: %w",next.Prefix,link.Name,err)}
	}
	return nil
}

func sortIPLinkState(state *ipLinkDriverState){
	sort.Slice(state.Links,func(i,j int)bool{return state.Links[i].ID<state.Links[j].ID})
	sort.Slice(state.Addresses,func(i,j int)bool{a,b:=state.Addresses[i],state.Addresses[j];if a.LinkID!=b.LinkID{return a.LinkID<b.LinkID};return canonicalInterfacePrefix(a.Prefix)<canonicalInterfacePrefix(b.Prefix)})
}
func sameIPLinkState(actual,expected ipLinkDriverState)bool{
	a:=ipLinkDriverState{Links:append([]ManagedLink(nil),actual.Links...),Addresses:append([]ManagedAddress(nil),actual.Addresses...)}
	b:=ipLinkDriverState{Links:append([]ManagedLink(nil),expected.Links...),Addresses:append([]ManagedAddress(nil),expected.Addresses...)}
	sortIPLinkState(&a);sortIPLinkState(&b)
	if len(a.Links)!=len(b.Links)||len(a.Addresses)!=len(b.Addresses){return false}
	for i:=range a.Links{if !sameManagedLinkConfig(a.Links[i],b.Links[i]){return false}}
	for i:=range a.Addresses{if a.Addresses[i].LinkID!=b.Addresses[i].LinkID||canonicalInterfacePrefix(a.Addresses[i].Prefix)!=canonicalInterfacePrefix(b.Addresses[i].Prefix){return false}}
	return true
}
func correlateLiveAddressIDs(live ipLinkDriverState,previous,desired ipLinkDriverState)(ipLinkDriverState,error){
	known:=make(map[string]string)
	for _,address:=range previous.Addresses{known[address.LinkID+"|"+canonicalInterfacePrefix(address.Prefix)]=address.ID}
	for _,address:=range desired.Addresses{
		key:=address.LinkID+"|"+canonicalInterfacePrefix(address.Prefix)
		if _,exists:=known[key];!exists{known[key]=address.ID}
	}
	for i:=range live.Addresses{
		key:=live.Addresses[i].LinkID+"|"+canonicalInterfacePrefix(live.Addresses[i].Prefix)
		id,ok:=known[key]
		if !ok{return ipLinkDriverState{},fmt.Errorf("managed link %q has an address outside both sides of the transaction: %s",live.Addresses[i].LinkID,live.Addresses[i].Prefix)}
		live.Addresses[i].ID=id
	}
	return live,nil
}

func validateRecoverableLinkState(live,previous,desired ipLinkDriverState)error{
	previousLinks,desiredLinks:=managedLinkMap(previous.Links),managedLinkMap(desired.Links)
	for _,link:=range live.Links{
		old,oldOK:=previousLinks[link.ID]
		next,nextOK:=desiredLinks[link.ID]
		if !oldOK&&!nextOK{return fmt.Errorf("unexpected manager-owned link ID %q is present",link.ID)}
		matchesPrevious:=oldOK&&sameManagedLinkIdentity(link,old)
		matchesDesired:=nextOK&&sameManagedLinkIdentity(link,next)
		if !matchesPrevious&&!matchesDesired{return fmt.Errorf("managed link %q has an unexpected identity or configuration",link.ID)}
		if link.Kind!="bridge"&&link.Kind!="dummy"&&link.Kind!="vlan"{return fmt.Errorf("managed link %q has an unsupported kind",link.ID)}
	}
	if _,err:=correlateLiveAddressIDs(live,previous,desired);err!=nil{return err}
	return nil
}

func validateManagedLink(v ManagedLink)error{
	if !validManagedID(v.ID){return fmt.Errorf("managed link ID %q is invalid",v.ID)}
	if !validInterfaceName(v.Name){return fmt.Errorf("managed link %q name must be a valid Linux interface name",v.ID)}
	switch v.Kind{
	case "bridge","dummy":
		if v.Parent!=""||v.VLANID!=0{return fmt.Errorf("managed %s link %q cannot have a parent or VLAN ID",v.Kind,v.ID)}
	case "vlan":
		if !validInterfaceName(v.Parent){return fmt.Errorf("managed VLAN link %q requires a valid parent interface",v.ID)}
		if v.VLANID<1||v.VLANID>4094{return fmt.Errorf("managed VLAN link %q ID must be in range 1-4094",v.ID)}
	default:return fmt.Errorf("managed link %q kind must be bridge, dummy, or vlan",v.ID)
	}
	if v.MTU!=0&&(v.MTU<576||v.MTU>65535){return fmt.Errorf("managed link %q MTU is outside 576-65535",v.ID)}
	return nil
}
func canonicalInterfacePrefix(value string)string{
	prefix,err:=netip.ParsePrefix(strings.TrimSpace(value))
	if err!=nil{return strings.TrimSpace(value)}
	return prefix.String()
}

func validateManagedAddress(v ManagedAddress)error{
	if !validManagedID(v.ID)||!validManagedID(v.LinkID){return fmt.Errorf("managed address or link ID is invalid")}
	prefix,err:=netip.ParsePrefix(v.Prefix)
	if err!=nil{return fmt.Errorf("managed address %q must be an IP address with a prefix length",v.ID)}
	if prefix.Addr().IsUnspecified()||prefix.Addr().IsMulticast()||prefix.Addr().IsLinkLocalUnicast(){return fmt.Errorf("managed address %q must be a non-link-local unicast interface address",v.ID)}
	return nil
}
