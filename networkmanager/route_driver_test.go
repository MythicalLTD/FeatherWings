package networkmanager

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestManagedRouteValidationRestrictsTablesAndDefaultRoute(t *testing.T) {
	c:=Contract{ManagedRoutes:[]ManagedRoute{{ID:"mesh",Destination:"10.80.0.0/16",Gateway:"10.80.0.1",Device:"wg0",Table:10080,Metric:10}}}
	if e:=ValidateContract(c);e!=nil{t.Fatalf("valid route rejected: %v",e)}
	c.ManagedRoutes[0].Destination="0.0.0.0/0"
	if e:=ValidateContract(c);e==nil||!strings.Contains(e.Error(),"default route"){t.Fatalf("expected default route rejection, got %v",e)}
	c.ManagedRoutes[0].Destination="10.80.0.0/16";c.ManagedRoutes[0].Table=254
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
