package networkmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	ipv4ForwardingSysctl = "net.ipv4.ip_forward"
	ipv6ForwardingSysctl = "net.ipv6.conf.all.forwarding"
)

type forwardingState struct {
	Baseline map[string]bool \`json:"baseline,omitempty"\`
	Target map[string]bool \`json:"target,omitempty"\`
}

type IPForwardingDriver struct {
	runner CommandRunner
}

func NewIPForwardingDriver(runner CommandRunner) *IPForwardingDriver {
	if runner==nil { runner=ExecCommandRunner() }
	return &IPForwardingDriver{runner:runner}
}
func (d *IPForwardingDriver) Name()string{return "linux-forwarding"}

func (d *IPForwardingDriver) Plan(ctx context.Context,previous,desired Contract)(DriverPlan,error){
	target:=forwardingTargets(desired.ManagedForwarding)
	changes:=make([]Change,0,len(target)+2)
	state:=forwardingState{Baseline:make(map[string]bool,len(target)),Target:target}
	if runtime.GOOS!="linux" {
		if len(target)>0{return DriverPlan{},fmt.Errorf("managed IP forwarding is supported only on Linux")}
		if previous.ManagedForwarding!=nil {
			changes=append(changes,Change{Resource:"forwarding:policy",Action:"release",Risk:"low"})
		}
	}else{
		if len(target)>0 {
			path,err:=d.runner.LookPath("sysctl");if err!=nil{return DriverPlan{},fmt.Errorf("sysctl is required for managed IP forwarding: %w",err)}
			previousTargets:=forwardingTargets(previous.ManagedForwarding)
			keys:=make([]string,0,len(target))
			for key:=range target{keys=append(keys,key)}
			sort.Strings(keys)
			for _,key:=range keys{
				value,err:=d.readValue(ctx,path,key);if err!=nil{return DriverPlan{},err}
				state.Baseline[key]=value
				if previousValue,wasManaged:=previousTargets[key];wasManaged&&value!=previousValue {
					changes=append(changes,Change{Resource:"forwarding:"+key,Action:"repair",Before:strconv.FormatBool(value),After:strconv.FormatBool(target[key]),Risk:"high"})
				}else if !wasManaged||value!=target[key] {
					changes=append(changes,Change{Resource:"forwarding:"+key,Action:"set",Before:strconv.FormatBool(value),After:strconv.FormatBool(target[key]),Risk:"high"})
				}
			}
		}
		if len(target)==0&&previous.ManagedForwarding!=nil {
			changes=append(changes,Change{Resource:"forwarding:policy",Action:"release",Risk:"low"})
		}
	}
	opaque,err:=json.Marshal(state);if err!=nil{return DriverPlan{},fmt.Errorf("encode forwarding plan: %w",err)}
	return DriverPlan{Driver:d.Name(),Changes:changes,Opaque:opaque},nil
}

func (d *IPForwardingDriver) Preflight(ctx context.Context,plan DriverPlan)error{
	if len(plan.Changes)==0{return nil}
	var state forwardingState
	if err:=json.Unmarshal(plan.Opaque,&state);err!=nil{return fmt.Errorf("decode forwarding plan: %w",err)}
	if len(state.Target)==0{return nil}
	if runtime.GOOS!="linux"{return fmt.Errorf("managed IP forwarding is supported only on Linux")}
	path,err:=d.runner.LookPath("sysctl");if err!=nil{return fmt.Errorf("locate sysctl: %w",err)}
	for key,baseline:=range state.Baseline{
		current,err:=d.readValue(ctx,path,key);if err!=nil{return err}
		if current!=baseline{return fmt.Errorf("%s changed after the network plan was prepared",key)}
	}
	return nil
}

func (d *IPForwardingDriver) Apply(ctx context.Context,plan DriverPlan)(RollbackToken,error){
	if len(plan.Changes)==0{return nil,nil}
	var state forwardingState
	if err:=json.Unmarshal(plan.Opaque,&state);err!=nil{return nil,fmt.Errorf("decode forwarding plan: %w",err)}
	if len(state.Target)==0{return nil,nil}
	if runtime.GOOS!="linux"{return nil,fmt.Errorf("managed IP forwarding is supported only on Linux")}
	path,err:=d.runner.LookPath("sysctl");if err!=nil{return nil,fmt.Errorf("locate sysctl: %w",err)}
	token,err:=json.Marshal(state);if err!=nil{return nil,fmt.Errorf("encode forwarding rollback token: %w",err)}
	keys:=make([]string,0,len(state.Target));for key:=range state.Target{keys=append(keys,key)};sort.Strings(keys)
	for key,baseline:=range state.Baseline{
		current,readErr:=d.readValue(ctx,path,key);if readErr!=nil{return nil,readErr}
		if current!=baseline{return nil,fmt.Errorf("%s changed after preflight; refusing to apply forwarding policy",key)}
	}
	for _,key:=range keys{
		target:=state.Target[key]
		if state.Baseline[key]==target{continue}
		if _,err:=d.runner.Run(ctx,path,"-w",key+"="+boolToSysctl(target));err!=nil{return RollbackToken(token),fmt.Errorf("set %s: %w",key,err)}
	}
	return RollbackToken(token),nil
}

func (d *IPForwardingDriver) HealthCheckPlan(ctx context.Context,desired Contract,plan DriverPlan)error{
	if desired.ManagedForwarding!=nil{return d.HealthCheck(ctx,desired)}
	if len(plan.Changes)==0{return nil}
	var state forwardingState
	if err:=json.Unmarshal(plan.Opaque,&state);err!=nil{return fmt.Errorf("decode forwarding recovery plan: %w",err)}
	if len(state.Target)==0{return nil}
	if runtime.GOOS!="linux"{return fmt.Errorf("managed IP forwarding is supported only on Linux")}
	path,err:=d.runner.LookPath("sysctl");if err!=nil{return fmt.Errorf("locate sysctl for forwarding recovery: %w",err)}
	for key,baseline:=range state.Baseline{
		current,err:=d.readValue(ctx,path,key);if err!=nil{return err}
		if current!=baseline{return fmt.Errorf("%s is %t after interrupted transaction; expected pre-transaction value %t",key,current,baseline)}
	}
	return nil
}

func (d *IPForwardingDriver) HealthCheck(ctx context.Context,desired Contract)error{
	target:=forwardingTargets(desired.ManagedForwarding)
	if len(target)==0{return nil}
	if runtime.GOOS!="linux"{return fmt.Errorf("managed IP forwarding is supported only on Linux")}
	path,err:=d.runner.LookPath("sysctl");if err!=nil{return fmt.Errorf("locate sysctl for forwarding health check: %w",err)}
	for key,want:=range target{
		got,err:=d.readValue(ctx,path,key);if err!=nil{return err}
		if got!=want{return fmt.Errorf("%s is %t; the managed contract requires %t",key,got,want)}
	}
	return nil
}

func (d *IPForwardingDriver) Rollback(ctx context.Context,_ DriverPlan,token RollbackToken)error{
	if len(token)==0{return nil}
	var state forwardingState
	if err:=json.Unmarshal(token,&state);err!=nil{return fmt.Errorf("decode forwarding rollback token: %w",err)}
	if runtime.GOOS!="linux"{return fmt.Errorf("managed IP forwarding is supported only on Linux")}
	path,err:=d.runner.LookPath("sysctl");if err!=nil{return fmt.Errorf("locate sysctl for forwarding rollback: %w",err)}
	for key,baseline:=range state.Baseline{
		current,err:=d.readValue(ctx,path,key);if err!=nil{return err}
		target,managed:=state.Target[key]
		if !managed||current==baseline{continue}
		if current!=target{return fmt.Errorf("refusing to roll back %s because its live value drifted from the transaction",key)}
		if _,err:=d.runner.Run(ctx,path,"-w",key+"="+boolToSysctl(baseline));err!=nil{return fmt.Errorf("restore %s: %w",key,err)}
	}
	return nil
}

func forwardingTargets(policy *ManagedForwardingPolicy)map[string]bool{
	out:=make(map[string]bool,2)
	if policy==nil{return out}
	if policy.IPv4!=nil{out[ipv4ForwardingSysctl]=*policy.IPv4}
	if policy.IPv6!=nil{out[ipv6ForwardingSysctl]=*policy.IPv6}
	return out
}
func (d *IPForwardingDriver) readValue(ctx context.Context,path,key string)(bool,error){
	output,err:=d.runner.Run(ctx,path,"-n",key);if err!=nil{return false,fmt.Errorf("read %s: %w",key,err)}
	value:=strings.TrimSpace(string(output))
	switch value{case "1","true":return true,nil;case "0","false":return false,nil;default:return false,fmt.Errorf("sysctl returned invalid value %q for %s",value,key)}
}
func boolToSysctl(value bool)string{if value{return "1"};return "0"}
