package networkmanager

import (
	"strings"
	"testing"
)

func TestManagedFailoverGroupValidation(t *testing.T) {
	routes:=map[string]ManagedRoute{
		"primary":{ID:"primary",Destination:"0.0.0.0/0",Device:"eth0",Gateway:"192.0.2.1",Table:10080,Metric:100},
		"backup":{ID:"backup",Destination:"0.0.0.0/0",Device:"eth1",Gateway:"198.51.100.1",Table:10080,Metric:200},
	}
	group:=ManagedFailoverGroup{ID:"wan",PrimaryRouteID:"primary",BackupRouteID:"backup",ProbeTarget:"203.0.113.1",IntervalSeconds:15,TimeoutSeconds:2,ProbeCount:2,MaxLossPercent:20,FailureThreshold:3,RecoveryThreshold:4,PreferredMetric:100,StandbyMetric:200}
	if err:=validateManagedFailoverGroup(group,routes);err!=nil{t.Fatalf("valid failover group rejected: %v",err)}
	group.ActiveRouteID="backup"
	if err:=validateManagedFailoverGroup(group,routes);err==nil||!strings.Contains(err.Error(),"metrics"){t.Fatalf("expected route metric mismatch, got %v",err)}
}

func TestEvaluateFailoverThresholds(t *testing.T) {
	group:=ManagedFailoverGroup{PrimaryRouteID:"primary",BackupRouteID:"backup",FailureThreshold:3,RecoveryThreshold:2}
	state:=failoverRuntimeState{PrimaryFailures:2}
	if got:=evaluateFailoverSwitch("primary",group,state,failoverProbeResult{Available:false},failoverProbeResult{Available:true});got!="primary"{t.Fatalf("failed over early: %s",got)}
	state.PrimaryFailures=3
	if got:=evaluateFailoverSwitch("primary",group,state,failoverProbeResult{Available:false},failoverProbeResult{Available:true});got!="backup"{t.Fatalf("expected backup, got %s",got)}
	state.PrimaryRecoveries=1
	if got:=evaluateFailoverSwitch("backup",group,state,failoverProbeResult{Available:true},failoverProbeResult{Available:true});got!="backup"{t.Fatalf("failed back early: %s",got)}
	state.PrimaryRecoveries=2
	if got:=evaluateFailoverSwitch("backup",group,state,failoverProbeResult{Available:true},failoverProbeResult{Available:true});got!="primary"{t.Fatalf("expected failback, got %s",got)}
}

func TestParseFailoverProbe(t *testing.T) {
	latency,loss,err:=ParseFailoverProbe("3 packets transmitted, 2 received, 33% packet loss\nrtt min/avg/max/mdev = 10.0/12.5/15.0/1.0 ms")
	if err!=nil{t.Fatal(err)}
	if latency!=12.5||loss!=33{t.Fatalf("unexpected probe: latency=%v loss=%v",latency,loss)}
	if _,_,err:=ParseFailoverProbe("no packet statistics");err==nil{t.Fatal("expected parse error")}
}

func TestFailoverConfigIgnoresActivePath(t *testing.T) {
	a:=ManagedFailoverGroup{ID:"wan",PrimaryRouteID:"primary",BackupRouteID:"backup",ProbeTarget:"203.0.113.1",PreferredMetric:100,StandbyMetric:200,ActiveRouteID:"primary"}
	b:=a;b.ActiveRouteID="backup"
	if !sameManagedFailoverConfig(a,b){t.Fatal("active route is runtime state, not failover configuration")}
}

func TestFailoverGroupRemovalRequiresApproval(t *testing.T) {
	primary:=ManagedRoute{ID:"primary",Destination:"0.0.0.0/0",Device:"eth0",Gateway:"192.0.2.1",Table:10080,Metric:100}
	backup:=ManagedRoute{ID:"backup",Destination:"0.0.0.0/0",Device:"eth1",Gateway:"198.51.100.1",Table:10080,Metric:200}
	group:=ManagedFailoverGroup{ID:"wan",PrimaryRouteID:"primary",BackupRouteID:"backup",ProbeTarget:"203.0.113.1",IntervalSeconds:15,TimeoutSeconds:2,ProbeCount:2,MaxLossPercent:20,FailureThreshold:3,RecoveryThreshold:4,PreferredMetric:100,StandbyMetric:200}
	previous:=Contract{ManagedRoutes:[]ManagedRoute{primary,backup},FailoverGroups:[]ManagedFailoverGroup{group}}
	desired:=Contract{ManagedRoutes:[]ManagedRoute{primary,backup}}
	if err:=ValidateTransition(previous,desired,nil);err==nil||!strings.Contains(err.Error(),"failover:wan"){t.Fatalf("expected explicit failover approval, got %v",err)}
	if err:=ValidateTransition(previous,desired,[]string{"failover:wan"});err!=nil{t.Fatalf("approved failover removal rejected: %v",err)}
}

func TestFailoverProbeTargetMustUseManagedRoute(t *testing.T) {
	routes:=map[string]ManagedRoute{
		"primary":{ID:"primary",Destination:"10.0.0.0/8",Device:"eth0",Gateway:"10.0.0.1",Table:10080,Metric:100},
		"backup":{ID:"backup",Destination:"10.0.0.0/8",Device:"eth1",Gateway:"10.0.0.2",Table:10080,Metric:200},
	}
	group:=ManagedFailoverGroup{ID:"wan",PrimaryRouteID:"primary",BackupRouteID:"backup",ProbeTarget:"203.0.113.1",IntervalSeconds:15,TimeoutSeconds:2,ProbeCount:2,MaxLossPercent:20,FailureThreshold:3,RecoveryThreshold:4,PreferredMetric:100,StandbyMetric:200}
	if err:=validateManagedFailoverGroup(group,routes);err==nil||!strings.Contains(err.Error(),"inside the managed route"){t.Fatalf("expected out-of-route probe target rejection, got %v",err)}
}
package networkmanager

import (
	"context"
	"testing"
	"time"
)

type timedFailoverRunner struct {
	timeout time.Duration
	args []string
	output []byte
}
func (r *timedFailoverRunner) LookPath(name string)(string,error){return "/usr/bin/ping",nil}
func (r *timedFailoverRunner) Run(context.Context,string,...string)([]byte,error){return nil,nil}
func (r *timedFailoverRunner) RunWithTimeout(_ context.Context,timeout time.Duration,_ string,args ...string)([]byte,error){
	r.timeout=timeout;r.args=append([]string(nil),args...)
	return []byte("3 packets transmitted, 3 received, 0% packet loss\nrtt min/avg/max/mdev = 10.0/12.5/15.0/1.0 ms"),nil
}

func TestICMPFailoverProbeUsesWholeProbeTimeout(t *testing.T) {
	runner:=&timedFailoverRunner{}
	probe:=ICMPFailoverProbeRunner{Runner:runner}
	_,_,_,err:=probe.Probe(context.Background(),"eth0","203.0.113.1",3,3)
	if err==nil {
		// The production implementation checks for Linux and a real interface;
		// this test only exercises the timeout calculation on Linux test hosts.
	}
	if runner.timeout!=11*time.Second {
		t.Fatalf("expected 11-second total probe timeout, got %s",runner.timeout)
	}
	if len(runner.args)==0||runner.args[0]!="-n" {
		t.Fatalf("unexpected ping arguments: %#v",runner.args)
	}
}
