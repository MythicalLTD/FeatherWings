package networkmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"strings"
)

var routeMutationMu sync.RWMutex

const (
	managedRouteProtocol = 241
	managedRouteTableMin = 10000
	managedRouteTableMax = 19999
	managedRulePriorityMin = 10000
	managedRulePriorityMax = 19999
)

type routeDriverState struct { Routes []ManagedRoute `json:"routes,omitempty"`; Rules []ManagedRule `json:"rules,omitempty"` }
type routeDriverPlan struct {
	Previous routeDriverState `json:"previous"`
	Desired routeDriverState `json:"desired"`
	PlannedDevices []string `json:"planned_devices,omitempty"`
}
type routeRollbackToken struct { Previous routeDriverState `json:"previous"`; Desired routeDriverState `json:"desired"` }

// IPRouteDriver manages only FeatherWings-owned routes and policy rules.
type IPRouteDriver struct { runner CommandRunner }

func NewIPRouteDriver(runner CommandRunner) *IPRouteDriver {
	if runner == nil { runner = ExecCommandRunner() }
	return &IPRouteDriver{runner:runner}
}
func (d *IPRouteDriver) Name() string { return "linux-iproute" }

func (d *IPRouteDriver) Plan(_ context.Context, previous, desired Contract) (DriverPlan,error) {
	before,after:=routeStateFromContract(previous),routeStateFromContract(desired)
	opaque,err:=json.Marshal(routeDriverPlan{Previous:before,Desired:after,PlannedDevices:plannedNetworkDevices(desired)})
	if err!=nil{return DriverPlan{},fmt.Errorf("encode iproute plan: %w",err)}
	changes:=append(managedRouteChanges(before.Routes,after.Routes),managedRuleChanges(before.Rules,after.Rules)...)
	sort.Slice(changes,func(i,j int)bool{return changes[i].Resource<changes[j].Resource})
	return DriverPlan{Driver:d.Name(),Changes:changes,Opaque:opaque},nil
}

func (d *IPRouteDriver) Preflight(ctx context.Context,plan DriverPlan)error{
	routeMutationMu.RLock();defer routeMutationMu.RUnlock()
	payload,err:=decodeRouteDriverPlan(plan);if err!=nil{return err}
	if len(payload.Previous.Routes)==0&&len(payload.Previous.Rules)==0&&len(payload.Desired.Routes)==0&&len(payload.Desired.Rules)==0{return nil}
	if runtime.GOOS!="linux"{return fmt.Errorf("managed routes and policy rules are supported only on Linux")}
	ipPath,err:=d.runner.LookPath("ip");if err!=nil{return fmt.Errorf("iproute2 is required for managed routes and policy rules: %w",err)}
	plannedDevices:=make(map[string]struct{},len(payload.PlannedDevices))
	for _,device:=range payload.PlannedDevices{plannedDevices[device]=struct{}{}}
	for _,managedRoute:=range payload.Desired.Routes{
		if _,linkErr:=net.InterfaceByName(managedRoute.Device);linkErr!=nil{
			if _,planned:=plannedDevices[managedRoute.Device];!planned{return fmt.Errorf("managed route %q references unavailable interface %q",managedRoute.ID,managedRoute.Device)}
		}
	}
	live,err:=d.inspectManagedState(ctx,ipPath);if err!=nil{return fmt.Errorf("inspect existing managed routes and rules: %w",err)}
	if !sameRouteDriverState(live,payload.Previous){return fmt.Errorf("managed routing state drifted from the persisted contract; refusing to overwrite unmanaged or externally changed routes/rules")}
	return nil
}
func (d *IPRouteDriver) Apply(ctx context.Context,plan DriverPlan)(RollbackToken,error){
	routeMutationMu.RLock();defer routeMutationMu.RUnlock()
	payload,err:=decodeRouteDriverPlan(plan);if err!=nil{return nil,err}
	if len(plan.Changes)==0{return nil,nil}
	if runtime.GOOS!="linux"{return nil,fmt.Errorf("managed routes and policy rules are supported only on Linux")}
	ipPath,err:=d.runner.LookPath("ip");if err!=nil{return nil,fmt.Errorf("locate iproute2: %w",err)}
	live,err:=d.inspectManagedState(ctx,ipPath);if err!=nil{return nil,err}
	if !sameRouteDriverState(live,payload.Previous){return nil,fmt.Errorf("managed routing state changed after preflight; refusing to overwrite externally changed routes or rules")}
	token,err:=json.Marshal(routeRollbackToken{Previous:payload.Previous,Desired:payload.Desired});if err!=nil{return nil,fmt.Errorf("encode iproute rollback token: %w",err)}
	if err:=d.applyStateDelta(ctx,ipPath,payload.Previous,payload.Desired);err!=nil{return RollbackToken(token),err}
	return RollbackToken(token),nil
}
func (d *IPRouteDriver) HealthCheck(ctx context.Context,desired Contract)error{
	state:=routeStateFromContract(desired)
	if runtime.GOOS!="linux"{if len(state.Routes)==0&&len(state.Rules)==0{return nil};return fmt.Errorf("managed routes and policy rules are supported only on Linux")}
	ipPath,err:=d.runner.LookPath("ip")
	if err!=nil{if len(state.Routes)==0&&len(state.Rules)==0{return nil};return fmt.Errorf("locate iproute2 for health check: %w",err)}
	live,err:=d.inspectManagedState(ctx,ipPath);if err!=nil{return err}
	if !sameRouteDriverState(live,state){return fmt.Errorf("managed routes or policy rules do not match desired contract")}
	return nil
}
func (d *IPRouteDriver) HealthCheckPlan(ctx context.Context,desired Contract,plan DriverPlan)error{
	routeMutationMu.RLock();defer routeMutationMu.RUnlock()
	if runtime.GOOS!="linux"{return fmt.Errorf("managed routes and policy rules are supported only on Linux")}
	if _,err:=d.runner.LookPath("ip");err!=nil{return fmt.Errorf("iproute2 is unavailable; cannot verify a transaction that changed routes or policy rules: %w",err)}
	return d.HealthCheck(ctx,desired)
}
func (d *IPRouteDriver) RecoveryCheckPlan(ctx context.Context,previous Contract,plan DriverPlan)error{
	routeMutationMu.RLock();defer routeMutationMu.RUnlock()
	payload,err:=decodeRouteDriverPlan(plan);if err!=nil{return err}
	if runtime.GOOS!="linux"{if len(payload.Previous.Routes)==0&&len(payload.Previous.Rules)==0{return nil};return fmt.Errorf("managed routes and policy rules are supported only on Linux")}
	ipPath,err:=d.runner.LookPath("ip");if err!=nil{return fmt.Errorf("locate iproute2 for route recovery: %w",err)}
	live,err:=d.inspectManagedState(ctx,ipPath);if err!=nil{return err}
	if !sameRouteDriverState(live,payload.Previous){return fmt.Errorf("managed routes or policy rules have not returned to the previous contract")}
	return nil
}
func (d *IPRouteDriver) Rollback(ctx context.Context,_ DriverPlan,token RollbackToken)error{
	routeMutationMu.RLock();defer routeMutationMu.RUnlock()
	if len(token)==0{return nil}
	var rollback routeRollbackToken
	if err:=json.Unmarshal(token,&rollback);err!=nil{return fmt.Errorf("decode iproute rollback token: %w",err)}
	if runtime.GOOS!="linux"{return fmt.Errorf("managed routes and policy rules are supported only on Linux")}
	ipPath,err:=d.runner.LookPath("ip");if err!=nil{return fmt.Errorf("locate iproute2 for rollback: %w",err)}
	live,err:=d.inspectManagedState(ctx,ipPath);if err!=nil{return err}
	live,err=correlateRouteDriverState(live,rollback.Previous,rollback.Desired);if err!=nil{return fmt.Errorf("refusing iproute rollback because live state is not part of this transaction: %w",err)}
	return d.applyStateDelta(ctx,ipPath,live,rollback.Previous)
}
func decodeRouteDriverPlan(plan DriverPlan)(routeDriverPlan,error){
	var payload routeDriverPlan
	if len(plan.Opaque)==0{return payload,fmt.Errorf("iproute plan payload is missing")}
	if err:=json.Unmarshal(plan.Opaque,&payload);err!=nil{return payload,fmt.Errorf("decode iproute plan: %w",err)}
	if err:=ValidateContract(Contract{ManagedRoutes:payload.Previous.Routes,ManagedRules:payload.Previous.Rules});err!=nil{return payload,fmt.Errorf("invalid previous iproute state: %w",err)}
	if err:=ValidateContract(Contract{ManagedRoutes:payload.Desired.Routes,ManagedRules:payload.Desired.Rules});err!=nil{return payload,fmt.Errorf("invalid desired iproute state: %w",err)}
	return payload,nil
}
func plannedNetworkDevices(contract Contract)[]string{
	devices:=make(map[string]struct{})
	for _,link:=range contract.ManagedLinks{devices[link.Name]=struct{}{}}
	for _,managedNetwork:=range contract.ManagedDockerNetworks{
		if !strings.EqualFold(managedNetwork.Driver,"bridge"){continue}
		if name:=strings.TrimSpace(managedNetwork.Options["com.docker.network.bridge.name"]);name!=""{devices[name]=struct{}{}}
	}
	out:=make([]string,0,len(devices))
	for name:=range devices{out=append(out,name)}
	sort.Strings(out)
	return out
}

func routeStateFromContract(c Contract)routeDriverState{return routeDriverState{Routes:append([]ManagedRoute(nil),c.ManagedRoutes...),Rules:append([]ManagedRule(nil),c.ManagedRules...)}}

func managedRouteChanges(oldList,newList []ManagedRoute)[]Change{
	oldByID,newByID:=map[string]ManagedRoute{},map[string]ManagedRoute{}
	for _,v:=range oldList{oldByID[v.ID]=v};for _,v:=range newList{newByID[v.ID]=v}
	ids:=map[string]struct{}{};for id:=range oldByID{ids[id]=struct{}{}};for id:=range newByID{ids[id]=struct{}{}}
	ordered:=make([]string,0,len(ids));for id:=range ids{ordered=append(ordered,id)};sort.Strings(ordered)
	out:=make([]Change,0,len(ordered))
	for _,id:=range ordered{a,had:=oldByID[id];b,has:=newByID[id];switch{
	case !had&&has:out=append(out,Change{Resource:"route:"+id,Action:"add",After:managedRouteSummary(b),Risk:"medium"})
	case had&&!has:out=append(out,Change{Resource:"route:"+id,Action:"remove",Before:managedRouteSummary(a),Risk:"high"})
	case had&&has&&!sameManagedRoute(a,b):out=append(out,Change{Resource:"route:"+id,Action:"update",Before:managedRouteSummary(a),After:managedRouteSummary(b),Risk:"high"})
	}}
	return out
}
func managedRuleChanges(oldList,newList []ManagedRule)[]Change{
	oldByID,newByID:=map[string]ManagedRule{},map[string]ManagedRule{}
	for _,v:=range oldList{oldByID[v.ID]=v};for _,v:=range newList{newByID[v.ID]=v}
	ids:=map[string]struct{}{};for id:=range oldByID{ids[id]=struct{}{}};for id:=range newByID{ids[id]=struct{}{}}
	ordered:=make([]string,0,len(ids));for id:=range ids{ordered=append(ordered,id)};sort.Strings(ordered)
	out:=make([]Change,0,len(ordered))
	for _,id:=range ordered{a,had:=oldByID[id];b,has:=newByID[id];switch{
	case !had&&has:out=append(out,Change{Resource:"rule:"+id,Action:"add",After:managedRuleSummary(b),Risk:"medium"})
	case had&&!has:out=append(out,Change{Resource:"rule:"+id,Action:"remove",Before:managedRuleSummary(a),Risk:"high"})
	case had&&has&&!sameManagedRule(a,b):out=append(out,Change{Resource:"rule:"+id,Action:"update",Before:managedRuleSummary(a),After:managedRuleSummary(b),Risk:"high"})
	}}
	return out
}
func managedRouteSummary(v ManagedRoute)string{b,_:=json.Marshal(v);return string(b)}
func managedRuleSummary(v ManagedRule)string{b,_:=json.Marshal(v);return string(b)}
func sameManagedRoute(a,b ManagedRoute)bool{return a.ID==b.ID&&sameManagedRouteConfig(a,b)}
func managedRouteKernelKey(route ManagedRoute)string{
	return fmt.Sprintf("%d|%s|%d",route.Table,canonicalPrefix(route.Destination),route.Metric)
}
func sameManagedRule(a,b ManagedRule)bool{return a.ID==b.ID&&sameManagedRuleConfig(a,b)}

func (d *IPRouteDriver) inspectManagedState(ctx context.Context,ipPath string)(routeDriverState,error){
	state:=routeDriverState{Routes:[]ManagedRoute{},Rules:[]ManagedRule{}}
	for _,family:=range []int{4,6}{
		raw,err:=d.runner.Run(ctx,ipPath,"-"+strconv.Itoa(family),"-N","-j","route","show","table","all")
		if err!=nil{return routeDriverState{},fmt.Errorf("list IPv%d routes: %w",family,err)}
		var routes []ipRouteRecord
		if err:=json.Unmarshal(raw,&routes);err!=nil{return routeDriverState{},fmt.Errorf("decode IPv%d route inventory: %w",family,err)}
		var rawRoutes []map[string]json.RawMessage
		if err:=json.Unmarshal(raw,&rawRoutes);err!=nil{return routeDriverState{},fmt.Errorf("decode IPv%d raw route inventory: %w",family,err)}
		for index,record:=range routes{
			table:=parseJSONInt(record.Table)
			if table<managedRouteTableMin||table>managedRouteTableMax{continue}
			if err:=validateManagedKernelRouteRecord(record,rawRoutes[index]);err!=nil{return routeDriverState{},fmt.Errorf("reserved routing table %d: %w",table,err)}
			if strings.TrimSpace(record.Protocol)!=strconv.Itoa(managedRouteProtocol){return routeDriverState{},fmt.Errorf("reserved routing table %d contains a route not owned by FeatherWings",table)}
			destination:=strings.TrimSpace(record.Dst)
			if destination=="default" { if family==4 { destination="0.0.0.0/0" } else { destination="::/0" } }
			if destination=="" { return routeDriverState{},fmt.Errorf("reserved routing table %d contains a route with no destination",table) }
			destination=inventoryRoutePrefix(destination,family)
			state.Routes=append(state.Routes,ManagedRoute{Destination:destination,Gateway:strings.TrimSpace(record.Gateway),Device:strings.TrimSpace(record.Dev),Table:table,Metric:record.Metric})
		}
		raw,err=d.runner.Run(ctx,ipPath,"-"+strconv.Itoa(family),"-N","-j","rule","show")
		if err!=nil{return routeDriverState{},fmt.Errorf("list IPv%d policy rules: %w",family,err)}
		var rules []ipRuleRecord
		if err:=json.Unmarshal(raw,&rules);err!=nil{return routeDriverState{},fmt.Errorf("decode IPv%d policy rules: %w",family,err)}
		var rawRules []map[string]json.RawMessage
		if err:=json.Unmarshal(raw,&rawRules);err!=nil{return routeDriverState{},fmt.Errorf("decode IPv%d raw policy rules: %w",family,err)}
		for index,record:=range rules{
			priority:=parseJSONInt(record.Priority)
			table:=parseJSONInt(record.Table)
			isManaged,scopeErr:=validateManagedPolicyRuleScope(priority,table)
			if scopeErr!=nil{return routeDriverState{},scopeErr}
			if !isManaged{continue}
			if err:=validateManagedKernelRuleRecord(rawRules[index]);err!=nil{return routeDriverState{},fmt.Errorf("reserved policy rule priority %d: %w",priority,err)}
			managedRule,err:=managedRuleFromInventory(family,record,rawRules[index])
			if err!=nil{return routeDriverState{},err}
			state.Rules=append(state.Rules,managedRule)
		}
	}
	sortRouteDriverState(&state)
	return state,nil
}

func validateManagedPolicyRuleScope(priority,table int)(bool,error){
	priorityReserved:=priority>=managedRulePriorityMin&&priority<=managedRulePriorityMax
	tableReserved:=table>=managedRouteTableMin&&table<=managedRouteTableMax
	if !priorityReserved&&tableReserved{
		return false,fmt.Errorf("unmanaged policy rule at priority %d references reserved FeatherWings table %d",priority,table)
	}
	return priorityReserved,nil
}

func validateManagedKernelRouteRecord(record ipRouteRecord,raw map[string]json.RawMessage)error{
	allowed:=map[string]struct{}{"dst":{},"gateway":{},"dev":{},"table":{},"protocol":{},"scope":{},"type":{},"metric":{},"prefsrc":{},"flags":{},"pref":{}}
	for key:=range raw{if _,ok:=allowed[key];!ok{return fmt.Errorf("unsupported route attribute %q",key)}}
	if rawPref,ok:=raw["pref"];ok{
		var preference string
		if err:=json.Unmarshal(rawPref,&preference);err!=nil{return fmt.Errorf("decode route preference: %w",err)}
		if preference!="medium"{return fmt.Errorf("unsupported route preference %q",preference)}
	}
	if record.Type!=""&&record.Type!="unicast"{return fmt.Errorf("unsupported route type %q",record.Type)}
	if record.Scope!=""{
		expectedScope:="link"
		if record.Gateway!=""{expectedScope="global"}
		if record.Scope!=expectedScope{return fmt.Errorf("unsupported route scope %q (expected %q)",record.Scope,expectedScope)}
	}
	if rawPrefsrc,ok:=raw["prefsrc"];ok{
		var preferred string
		if err:=json.Unmarshal(rawPrefsrc,&preferred);err!=nil{return fmt.Errorf("decode preferred source: %w",err)}
		if strings.TrimSpace(preferred)!=""{return fmt.Errorf("preferred source routes are not supported")}
	}
	if rawFlags,ok:=raw["flags"];ok{
		var flags []string
		if err:=json.Unmarshal(rawFlags,&flags);err!=nil{return fmt.Errorf("decode route flags: %w",err)}
		if len(flags)>0{return fmt.Errorf("route flags %v are not supported",flags)}
	}
	return nil
}

func validateManagedKernelRuleRecord(raw map[string]json.RawMessage)error{
	allowed:=map[string]struct{}{"priority":{},"src":{},"srclen":{},"dst":{},"dstlen":{},"table":{},"fwmark":{},"fwmask":{},"not":{},"iif":{},"oif":{}}
	for key:=range raw{if _,ok:=allowed[key];!ok{return fmt.Errorf("unsupported policy rule selector %q",key)}}
	return nil
}

func managedRuleFromInventory(family int,r ipRuleRecord,rawInventory ...map[string]json.RawMessage)(ManagedRule,error){
	priority,table:=parseJSONInt(r.Priority),parseJSONInt(r.Table)
	if table<managedRouteTableMin||table>managedRouteTableMax{return ManagedRule{},fmt.Errorf("reserved rule priority %d points outside FeatherWings routing tables",priority)}
	if r.Not{return ManagedRule{},fmt.Errorf("reserved rule priority %d uses unsupported inverted selector",priority)}
	mark:=parseJSONUint(r.FwMark)
	markMask:=parseJSONUint(r.FwMask)
	if len(r.FwMark)>0&&len(r.FwMask)==0{
		markMask=^uint32(0)
	}
	return ManagedRule{Family:family,Priority:priority,Source:inventoryPrefix(r.Src,r.SrcLen,family),Destination:inventoryPrefix(r.Dst,r.DstLen,family),Table:table,Mark:mark,MarkMask:markMask,InputInterface:strings.TrimSpace(r.IIF),OutputInterface:strings.TrimSpace(r.OIF)},nil
}
func inventoryRoutePrefix(value string,family int)string{
	value=strings.TrimSpace(value)
	if value==""||strings.Contains(value,"/"){return canonicalPrefix(value)}
	address,err:=netip.ParseAddr(value)
	if err!=nil{return value}
	if address.Is4()!=(family==4){return value}
	return netip.PrefixFrom(address,address.BitLen()).String()
}
func inventoryPrefix(value string,length *int,family int)string{
	value=strings.TrimSpace(value)
	if value==""||value=="all"{return ""}
	if !strings.Contains(value,"/"){
		if length!=nil{value=fmt.Sprintf("%s/%d",value,*length)}else{
			address,err:=netip.ParseAddr(value)
			if err==nil&&address.Is4()==(family==4){value=netip.PrefixFrom(address,address.BitLen()).String()}
		}
	}
	if p,err:=netip.ParsePrefix(value);err==nil{return p.Masked().String()}
	return value
}
func parseJSONInt(raw json.RawMessage)int{if len(raw)==0{return 0};var n int;if json.Unmarshal(raw,&n)==nil{return n};var s string;if json.Unmarshal(raw,&s)==nil{n,_=strconv.Atoi(s)};return n}
func parseJSONUint(raw json.RawMessage)uint32{if len(raw)==0{return 0};var n uint32;if json.Unmarshal(raw,&n)==nil{return n};var s string;if json.Unmarshal(raw,&s)==nil{u,e:=strconv.ParseUint(strings.TrimSpace(s),0,32);if e==nil{return uint32(u)};u,e=strconv.ParseUint(strings.TrimSpace(s),10,32);if e==nil{return uint32(u)}};return 0}

func correlateRouteDriverState(live,previous,desired routeDriverState)(routeDriverState,error){
	out:=routeDriverState{Routes:append([]ManagedRoute(nil),live.Routes...),Rules:append([]ManagedRule(nil),live.Rules...)}
	for i:=range out.Routes{
		matched:=""
		for _,expected:=range previous.Routes{if sameManagedRouteConfig(out.Routes[i],expected){matched=expected.ID;break}}
		if matched==""{for _,expected:=range desired.Routes{if sameManagedRouteConfig(out.Routes[i],expected){matched=expected.ID;break}}}
		if matched==""{return routeDriverState{},fmt.Errorf("unexpected live route %s in table %d",out.Routes[i].Destination,out.Routes[i].Table)}
		out.Routes[i].ID=matched
	}
	for i:=range out.Rules{
		matched:=""
		for _,expected:=range previous.Rules{if sameManagedRuleConfig(out.Rules[i],expected){matched=expected.ID;break}}
		if matched==""{for _,expected:=range desired.Rules{if sameManagedRuleConfig(out.Rules[i],expected){matched=expected.ID;break}}}
		if matched==""{return routeDriverState{},fmt.Errorf("unexpected live policy rule at priority %d",out.Rules[i].Priority)}
		out.Rules[i].ID=matched
	}
	return out,nil
}

func sameRouteDriverState(a,b routeDriverState)bool{
	left:=routeDriverState{Routes:append([]ManagedRoute(nil),a.Routes...),Rules:append([]ManagedRule(nil),a.Rules...)}
	right:=routeDriverState{Routes:append([]ManagedRoute(nil),b.Routes...),Rules:append([]ManagedRule(nil),b.Rules...)}
	sortRouteDriverState(&left);sortRouteDriverState(&right)
	if len(left.Routes)!=len(right.Routes)||len(left.Rules)!=len(right.Rules){return false}
	for i:=range left.Routes{if !sameManagedRouteConfig(left.Routes[i],right.Routes[i]){return false}}
	for i:=range left.Rules{if !sameManagedRuleConfig(left.Rules[i],right.Rules[i]){return false}}
	return true
}
func sameManagedRouteConfig(a,b ManagedRoute)bool{return canonicalPrefix(a.Destination)==canonicalPrefix(b.Destination)&&normalizeIPString(a.Gateway)==normalizeIPString(b.Gateway)&&a.Device==b.Device&&a.Table==b.Table&&a.Metric==b.Metric}
func effectiveRuleMarkMask(rule ManagedRule)uint32{if rule.Mark!=0&&rule.MarkMask==0{return ^uint32(0)};return rule.MarkMask}
func sameManagedRuleConfig(a,b ManagedRule)bool{return a.Family==b.Family&&a.Priority==b.Priority&&canonicalOptionalPrefix(a.Source)==canonicalOptionalPrefix(b.Source)&&canonicalOptionalPrefix(a.Destination)==canonicalOptionalPrefix(b.Destination)&&a.Table==b.Table&&a.Mark==b.Mark&&effectiveRuleMarkMask(a)==effectiveRuleMarkMask(b)&&a.InputInterface==b.InputInterface&&a.OutputInterface==b.OutputInterface}
func sortRouteDriverState(s *routeDriverState){
	sort.Slice(s.Routes,func(i,j int)bool{a,b:=s.Routes[i],s.Routes[j];if a.Table!=b.Table{return a.Table<b.Table};if canonicalPrefix(a.Destination)!=canonicalPrefix(b.Destination){return canonicalPrefix(a.Destination)<canonicalPrefix(b.Destination)};if a.Metric!=b.Metric{return a.Metric<b.Metric};return a.Device<b.Device})
	sort.Slice(s.Rules,func(i,j int)bool{a,b:=s.Rules[i],s.Rules[j];if a.Family!=b.Family{return a.Family<b.Family};if a.Priority!=b.Priority{return a.Priority<b.Priority};return a.ID<b.ID})
}

func (d *IPRouteDriver) applyStateDelta(ctx context.Context,ipPath string,from,to routeDriverState)error{
	oldRoutes,newRoutes:=map[string]ManagedRoute{},map[string]ManagedRoute{};oldRules,newRules:=map[string]ManagedRule{},map[string]ManagedRule{}
	for _,v:=range from.Routes{oldRoutes[v.ID]=v};for _,v:=range to.Routes{newRoutes[v.ID]=v};for _,v:=range from.Rules{oldRules[v.ID]=v};for _,v:=range to.Rules{newRules[v.ID]=v}
	for _,v:=range from.Rules{if n,ok:=newRules[v.ID];ok&&sameManagedRule(v,n){continue};if e:=d.runRule(ctx,ipPath,"del",v);e!=nil&&!isMissingKernelObject(e){return fmt.Errorf("remove policy rule %q: %w",v.ID,e)}}
	// Replace desired kernel route keys first. This makes metric/path swaps
	// safe: an existing route at a desired key is atomically replaced in place.
	desiredRouteKeys:=make(map[string]struct{},len(to.Routes))
	for _,v:=range to.Routes{desiredRouteKeys[managedRouteKernelKey(v)]=struct{}{}}
	for _,v:=range to.Routes{
		old,ok:=oldRoutes[v.ID]
		if ok&&sameManagedRoute(old,v){continue}
		if e:=d.runRoute(ctx,ipPath,"replace",v);e!=nil{return fmt.Errorf("install route %q: %w",v.ID,e)}
	}
	// Delete only keys that are absent from the desired state. Deleting by
	// stale logical ID could remove a different route that has just replaced it.
	for _,v:=range from.Routes{
		if _,kept:=desiredRouteKeys[managedRouteKernelKey(v)];kept{continue}
		if e:=d.runRoute(ctx,ipPath,"del",v);e!=nil&&!isMissingKernelObject(e){return fmt.Errorf("remove route %q: %w",v.ID,e)}
	}
	for _,v:=range to.Rules{if o,ok:=oldRules[v.ID];ok&&sameManagedRule(o,v){continue};if e:=d.runRule(ctx,ipPath,"add",v);e!=nil{return fmt.Errorf("install policy rule %q: %w",v.ID,e)}}
	return nil
}
func (d *IPRouteDriver) runRoute(ctx context.Context,path,action string,r ManagedRoute)error{
	p,err:=netip.ParsePrefix(strings.TrimSpace(r.Destination));if err!=nil{return fmt.Errorf("parse managed route %q destination: %w",r.ID,err)}
	args:=[]string{"-"+strconv.Itoa(familyForAddr(p.Addr())),"route",action,p.Masked().String(),"table",strconv.Itoa(r.Table),"proto",strconv.Itoa(managedRouteProtocol),"metric",strconv.Itoa(r.Metric),"dev",strings.TrimSpace(r.Device)}
	if gateway:=strings.TrimSpace(r.Gateway);gateway!=""{if _,err:=netip.ParseAddr(gateway);err!=nil{return fmt.Errorf("parse managed route %q gateway: %w",r.ID,err)};args=append(args,"via",gateway)}
	_,err=d.runner.Run(ctx,path,args...);return err
}
func (d *IPRouteDriver) runRule(ctx context.Context,path,action string,r ManagedRule)error{
	a:=[]string{"-"+strconv.Itoa(r.Family),"rule",action,"priority",strconv.Itoa(r.Priority)}
	if r.Source!=""{a=append(a,"from",r.Source)};if r.Destination!=""{a=append(a,"to",r.Destination)}
	if r.Mark!=0||r.MarkMask!=0{mark:=fmt.Sprintf("%#x",r.Mark);mark+=fmt.Sprintf("/%#x",effectiveRuleMarkMask(r));a=append(a,"fwmark",mark)}
	if r.InputInterface!=""{a=append(a,"iif",r.InputInterface)};if r.OutputInterface!=""{a=append(a,"oif",r.OutputInterface)}
	a=append(a,"table",strconv.Itoa(r.Table));_,e:=d.runner.Run(ctx,path,a...);return e
}
func isMissingKernelObject(err error)bool{if err==nil{return false};s:=strings.ToLower(err.Error());return strings.Contains(s,"no such process")||strings.Contains(s,"cannot find")||strings.Contains(s,"no such file or directory")||strings.Contains(s,"not found")}

func validateManagedRoute(r ManagedRoute)error{
	if !validManagedID(r.ID){return fmt.Errorf("managed route ID %q is invalid",r.ID)}
	p,e:=netip.ParsePrefix(strings.TrimSpace(r.Destination));if e!=nil{return fmt.Errorf("managed route %q destination must be a CIDR prefix: %w",r.ID,e)}
	if p!=p.Masked(){return fmt.Errorf("managed route %q destination must be canonical",r.ID)}
	if r.Gateway!=""{g,e:=netip.ParseAddr(strings.TrimSpace(r.Gateway));if e!=nil{return fmt.Errorf("managed route %q gateway must be an IP address",r.ID)};if g.Is4()!=p.Addr().Is4(){return fmt.Errorf("managed route %q gateway family differs from destination",r.ID)};if g.IsUnspecified()||g.IsMulticast(){return fmt.Errorf("managed route %q gateway must be unicast",r.ID)}}
	if !validInterfaceName(r.Device){return fmt.Errorf("managed route %q device is invalid",r.ID)}
	if r.Table<managedRouteTableMin||r.Table>managedRouteTableMax{return fmt.Errorf("managed route %q table must be in reserved range %d-%d",r.ID,managedRouteTableMin,managedRouteTableMax)}
	if r.Metric<0||uint64(r.Metric)>uint64(^uint32(0)){return fmt.Errorf("managed route %q metric is outside valid range",r.ID)}
	if p.Addr().Is6() && r.Metric == 0 { return fmt.Errorf("managed IPv6 route %q metric must be positive because the kernel normalizes metric zero", r.ID) }
	return nil
}
func validateManagedRule(r ManagedRule)error{
	if !validManagedID(r.ID){return fmt.Errorf("managed routing rule ID %q is invalid",r.ID)}
	if r.Family!=4&&r.Family!=6{return fmt.Errorf("managed routing rule %q family must be 4 or 6",r.ID)}
	if r.Priority<managedRulePriorityMin||r.Priority>managedRulePriorityMax{return fmt.Errorf("managed routing rule %q priority must be in reserved range %d-%d",r.ID,managedRulePriorityMin,managedRulePriorityMax)}
	if r.Table<managedRouteTableMin||r.Table>managedRouteTableMax{return fmt.Errorf("managed routing rule %q table must be in reserved range %d-%d",r.ID,managedRouteTableMin,managedRouteTableMax)}
	if r.Source==""&&r.Destination==""&&r.Mark==0&&r.MarkMask==0&&r.InputInterface==""&&r.OutputInterface==""{return fmt.Errorf("managed routing rule %q must have a selector",r.ID)}
	for field,value:=range map[string]string{"source":r.Source,"destination":r.Destination}{if value==""{continue};p,e:=netip.ParsePrefix(value);if e!=nil{return fmt.Errorf("managed routing rule %q %s must be a CIDR prefix",r.ID,field)};if p.Addr().Is4()!=(r.Family==4){return fmt.Errorf("managed routing rule %q %s family does not match",r.ID,field)};if p!=p.Masked(){return fmt.Errorf("managed routing rule %q %s must be canonical",r.ID,field)}}
	if !validOptionalInterfaceName(r.InputInterface)||!validOptionalInterfaceName(r.OutputInterface){return fmt.Errorf("managed routing rule %q has an invalid interface selector",r.ID)}
	return nil
}
func validManagedID(s string)bool{if len(s)<1||len(s)>63{return false};for i,r:=range s{if r>='a'&&r<='z'||r>='A'&&r<='Z'||r>='0'&&r<='9'||i>0&&(r=='-'||r=='_'||r=='.'){continue};return false};return true}
func validInterfaceName(s string)bool{return len(s)>0&&len(s)<=15&&validOptionalInterfaceName(s)}
func validOptionalInterfaceName(s string)bool{if len(s)>15{return false};for _,r:=range s{if r>='a'&&r<='z'||r>='A'&&r<='Z'||r>='0'&&r<='9'||r=='_'||r=='-'||r=='.'||r==':'{continue};return false};return true}
func canonicalPrefix(s string)string{p,e:=netip.ParsePrefix(strings.TrimSpace(s));if e!=nil{return strings.TrimSpace(s)};return p.Masked().String()}
func canonicalOptionalPrefix(s string)string{if strings.TrimSpace(s)==""{return ""};return canonicalPrefix(s)}
func normalizeIPString(s string)string{if strings.TrimSpace(s)==""{return ""};a,e:=netip.ParseAddr(strings.TrimSpace(s));if e!=nil{return strings.TrimSpace(s)};return a.String()}
func familyForAddr(a netip.Addr)int{if a.Is4(){return 4};return 6}
