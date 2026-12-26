package networkmanager

import (
	"strings"
	"context"
	"fmt"
	"runtime"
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

func TestManagedFailoverRequiresPreferredMetricToBeLower(t *testing.T) {
	routes := map[string]ManagedRoute{
		"primary": {ID:"primary",Destination:"0.0.0.0/0",Device:"eth0",Gateway:"192.0.2.1",Table:10080,Metric:200},
		"backup": {ID:"backup",Destination:"0.0.0.0/0",Device:"eth1",Gateway:"198.51.100.1",Table:10080,Metric:100},
	}
	group := ManagedFailoverGroup{ID:"wan",PrimaryRouteID:"primary",BackupRouteID:"backup",ProbeTarget:"203.0.113.1",IntervalSeconds:15,TimeoutSeconds:2,ProbeCount:2,MaxLossPercent:20,FailureThreshold:3,RecoveryThreshold:4,PreferredMetric:200,StandbyMetric:100}
	if err := validateManagedFailoverGroup(group,routes); err == nil || !strings.Contains(err.Error(),"lower than its standby") {
		t.Fatalf("expected preferred metric ordering to be enforced, got %v", err)
	}
}

type tableProbeCommandRunner struct { commands [][]string }
func (r *tableProbeCommandRunner) LookPath(name string) (string,error) {
	if name=="ip" { return "/sbin/ip",nil }; if name=="ping" { return "/bin/ping",nil }; return "",fmt.Errorf("not found")
}
func (r *tableProbeCommandRunner) Run(_ context.Context,path string,args ...string)([]byte,error) {
	r.commands=append(r.commands,append([]string{path},args...))
	if path=="/bin/ping" { return []byte("1 packets transmitted, 1 received, 0% packet loss\nrtt min/avg/max/mdev = 1.0/1.0/1.0/0.0 ms"),nil }
	return nil,nil
}
func TestICMPFailoverProbeSelectsManagedTable(t *testing.T) {
	if runtime.GOOS != "linux" { t.Skip("table-bound ICMP probes are Linux-only") }
	runner:=&tableProbeCommandRunner{}
	ok,_,loss,err:=(ICMPFailoverProbeRunner{Runner:runner}).ProbeTable(context.Background(),"lo","127.0.0.1",10080,1,1)
	if err!=nil||!ok||loss!=0 { t.Fatalf("table-bound probe failed: ok=%v loss=%v err=%v",ok,loss,err) }
	if len(runner.commands)!=3 { t.Fatalf("expected add rule, ping, and delete rule; got %#v",runner.commands) }
	if runner.commands[0][1]!="-4"||runner.commands[0][2]!="rule"||runner.commands[0][3]!="add"||runner.commands[0][9]!="10080" {
		t.Fatalf("probe did not add the managed-table rule: %#v",runner.commands[0])
	}
	pingArgs:=runner.commands[1]
	foundMark:=false
	for i,arg:=range pingArgs { if arg=="-m"&&i+1<len(pingArgs){foundMark=true} }
	if !foundMark { t.Fatalf("ping was not marked for table selection: %#v",pingArgs) }
	if runner.commands[2][3]!="del" { t.Fatalf("temporary table rule was not removed: %#v",runner.commands[2]) }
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
	previous:=Contract{
		ManagedRoutes:[]ManagedRoute{primary,backup},
		ManagedRules:[]ManagedRule{{ID:"wan-policy",Family:4,Priority:10080,Source:"10.80.0.0/16",Table:10080}},
		FailoverGroups:[]ManagedFailoverGroup{group},
	}
	desired:=Contract{
		ManagedRoutes:[]ManagedRoute{primary,backup},
		ManagedRules:append([]ManagedRule(nil),previous.ManagedRules...),
	}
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

func TestFailoverGroupRequiresManagedPolicyRuleForItsTable(t *testing.T) {
	primary:=ManagedRoute{ID:"primary",Destination:"0.0.0.0/0",Device:"eth0",Gateway:"192.0.2.1",Table:10080,Metric:100}
	backup:=ManagedRoute{ID:"backup",Destination:"0.0.0.0/0",Device:"eth1",Gateway:"198.51.100.1",Table:10080,Metric:200}
	group:=ManagedFailoverGroup{ID:"wan",PrimaryRouteID:"primary",BackupRouteID:"backup",ProbeTarget:"203.0.113.1",IntervalSeconds:15,TimeoutSeconds:2,ProbeCount:2,MaxLossPercent:20,FailureThreshold:3,RecoveryThreshold:4,PreferredMetric:100,StandbyMetric:200}
	contract:=Contract{ManagedRoutes:[]ManagedRoute{primary,backup},FailoverGroups:[]ManagedFailoverGroup{group}}
	if err:=ValidateContract(contract);err==nil||!strings.Contains(err.Error(),"no managed policy rule selects it for address family"){
		t.Fatalf("expected unused failover routing table rejection, got %v",err)
	}
	contract.ManagedRules=[]ManagedRule{{ID:"wan-policy",Family:4,Priority:10080,Source:"10.80.0.0/16",Table:10080}}
	if err:=ValidateContract(contract);err!=nil{
		t.Fatalf("failover group with a selected routing table rejected: %v",err)
	}
}
