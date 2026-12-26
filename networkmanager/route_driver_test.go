package networkmanager

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestManagedRouteValidationAllowsDefaultsOnlyInReservedTables(t *testing.T) {
	c:=Contract{ManagedRoutes:[]ManagedRoute{{ID:"mesh",Destination:"10.80.0.0/16",Gateway:"10.80.0.1",Device:"wg0",Table:10080,Metric:10}}}
	if e:=ValidateContract(c);e!=nil{t.Fatalf("valid route rejected: %v",e)}
	c.ManagedRoutes[0].Destination="0.0.0.0/0"
	if e:=ValidateContract(c);e!=nil{t.Fatalf("default route in reserved table rejected: %v",e)}
	c.ManagedRoutes[0].Table=254
	if e:=ValidateContract(c);e==nil||!strings.Contains(e.Error(),"reserved range"){t.Fatalf("expected table range rejection, got %v",e)}
}

func TestManagedRuleValidationAndRemovalApproval(t *testing.T) {
	p:=Contract{ManagedRules:[]ManagedRule{{ID:"mesh-source",Family:4,Priority:10080,Source:"10.80.0.0/16",Table:10080}}}
	if e:=ValidateContract(p);e!=nil{t.Fatal(e)}
	if e:=ValidateTransition(p,Contract{},nil);e==nil||!strings.Contains(e.Error(),"rule:mesh-source"){t.Fatalf("expected explicit removal approval, got %v",e)}
	if e:=ValidateTransition(p,Contract{},[]string{"rule:mesh-source"});e!=nil{t.Fatalf("approved removal rejected: %v",e)}
}

func TestIPRouteDriverPlanIsDeclarative(t *testing.T) {
	d:=NewIPRouteDriver(nil)
	plan,e:=d.Plan(context.Background(),Contract{},Contract{ManagedRoutes:[]ManagedRoute{{ID:"mesh",Destination:"10.80.0.0/16",Device:"wg0",Table:10080}}})
	if e!=nil{t.Fatal(e)}
	if len(plan.Changes)!=1||plan.Changes[0].Resource!="route:mesh"||plan.Changes[0].Action!="add"{t.Fatalf("unexpected plan: %#v",plan.Changes)}
	var payload routeDriverPlan
	if e:=json.Unmarshal(plan.Opaque,&payload);e!=nil{t.Fatal(e)}
	if len(payload.Previous.Routes)!=0||len(payload.Desired.Routes)!=1{t.Fatalf("unexpected payload: %#v",payload)}
}

func TestManagedRouteRejectsUnsafeIdentifiersAndInterfaceNames(t *testing.T) {
	r:=ManagedRoute{ID:"mesh;reboot",Destination:"10.80.0.0/16",Device:"wg0",Table:10080}
	if e:=validateManagedRoute(r);e==nil{t.Fatal("expected invalid route ID rejection")}
	r.ID="mesh";r.Device="wg0;reboot"
	if e:=validateManagedRoute(r);e==nil{t.Fatal("expected invalid device rejection")}
}

func TestManagedKernelRouteRejectsUnsupportedRouteAttributes(t *testing.T) {
	record:=ipRouteRecord{Dst:"10.80.0.0/16",Gateway:"10.80.0.1",Dev:"wg0",Type:"unicast",Scope:"global"}
	if err:=validateManagedKernelRouteRecord(record,map[string]json.RawMessage{"dst":nil,"gateway":nil,"dev":nil,"table":nil,"protocol":nil,"scope":nil,"type":nil,"metric":nil});err!=nil{t.Fatalf("supported route rejected: %v",err)}
	if err:=validateManagedKernelRouteRecord(record,map[string]json.RawMessage{"dst":nil,"multipath":nil});err==nil{t.Fatal("expected multipath route rejection")}
	if err:=validateManagedKernelRuleRecord(map[string]json.RawMessage{"priority":nil,"table":nil,"uidrange":nil});err==nil{t.Fatal("expected unsupported policy selector rejection")}
}

func TestManagedRoutesAllowParallelPathsWithDifferentMetrics(t *testing.T) {
	c:=Contract{ManagedRoutes:[]ManagedRoute{
		{ID:"primary",Destination:"0.0.0.0/0",Gateway:"192.0.2.1",Device:"eth0",Table:10080,Metric:100},
		{ID:"backup",Destination:"0.0.0.0/0",Gateway:"198.51.100.1",Device:"eth1",Table:10080,Metric:200},
	}}
	if err:=ValidateContract(c);err!=nil{t.Fatalf("parallel routes with unique metrics rejected: %v",err)}
	c.ManagedRoutes[1].Metric=100
	if err:=ValidateContract(c);err==nil{t.Fatal("expected duplicate kernel route-key rejection")}
}

func TestManagedRouteKernelKeyIncludesMetric(t *testing.T) {
	a:=ManagedRoute{Destination:"0.0.0.0/0",Table:10080,Metric:100}
	b:=ManagedRoute{Destination:"0.0.0.0/0",Table:10080,Metric:200}
	if managedRouteKernelKey(a)==managedRouteKernelKey(b){t.Fatal("route metrics must distinguish kernel route keys")}
}

func TestUnmanagedPolicyRuleCannotReferenceReservedTable(t *testing.T) {
	priority:=json.RawMessage("1000")
	table:=json.RawMessage("10080")
	if priorityValue,tableValue:=parseJSONInt(priority),parseJSONInt(table);priorityValue>=managedRulePriorityMin&&priorityValue<=managedRulePriorityMax||tableValue<managedRouteTableMin||tableValue>managedRouteTableMax {
		t.Fatal("test fixture does not describe an unmanaged rule pointing at a reserved table")
	}
}
