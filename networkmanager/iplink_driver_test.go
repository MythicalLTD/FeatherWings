package networkmanager

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

func TestManagedLinkValidation(t *testing.T) {
	link:=ManagedLink{ID:"mesh-bridge",Name:"fwmesh0",Kind:"bridge",MTU:1500,Up:true}
	if err:=validateManagedLink(link);err!=nil{t.Fatalf("valid bridge rejected: %v",err)}
	link=ManagedLink{ID:"bad",Name:"bad/name",Kind:"dummy"}
	if err:=validateManagedLink(link);err==nil{t.Fatal("expected invalid interface name rejection")}
	link=ManagedLink{ID:"vlan",Name:"fwvlan10",Kind:"vlan",Parent:"eth0",VLANID:4095}
	if err:=validateManagedLink(link);err==nil||!strings.Contains(err.Error(),"1-4094"){
		t.Fatalf("expected invalid VLAN ID, got %v",err)
	}
}

func TestManagedAddressMustReferenceOwnedLink(t *testing.T) {
	contract:=Contract{
		ManagedLinks:[]ManagedLink{{ID:"mesh",Name:"fwmesh0",Kind:"bridge"}},
		ManagedAddresses:[]ManagedAddress{{ID:"mesh-ip",LinkID:"mesh",Prefix:"10.80.0.1/24"}},
	}
	if err:=ValidateContract(contract);err!=nil{t.Fatalf("valid managed address rejected: %v",err)}
	contract.ManagedAddresses[0].LinkID="eth0"
	if err:=ValidateContract(contract);err==nil{t.Fatal("expected unknown managed link rejection")}
}

func TestLinkRemovalRequiresApproval(t *testing.T) {
	previous:=Contract{ManagedLinks:[]ManagedLink{{ID:"mesh",Name:"fwmesh0",Kind:"bridge"}}}
	if err:=ValidateTransition(previous,Contract{},nil);err==nil||!strings.Contains(err.Error(),"link:mesh"){
		t.Fatalf("expected link removal approval, got %v",err)
	}
	if err:=ValidateTransition(previous,Contract{},[]string{"link:mesh"});err!=nil{
		t.Fatalf("approved link removal rejected: %v",err)
	}
}

func TestIPLinkPlanIsDeclarative(t *testing.T) {
	driver:=NewIPLinkDriver(nil)
	plan,err:=driver.Plan(context.Background(),Contract{},Contract{
		ManagedLinks:[]ManagedLink{{ID:"mesh",Name:"fwmesh0",Kind:"bridge",Up:true}},
	})
	if err!=nil{t.Fatal(err)}
	if len(plan.Changes)!=1||plan.Changes[0].Resource!="link:mesh"{
		t.Fatalf("unexpected link plan: %#v",plan.Changes)
	}
}

func TestManagedAddressesPreserveHostBits(t *testing.T) {
	one:=ManagedAddress{ID:"one",LinkID:"mesh",Prefix:"10.80.0.1/24"}
	two:=ManagedAddress{ID:"two",LinkID:"mesh",Prefix:"10.80.0.2/24"}
	if err:=validateManagedAddress(one);err!=nil{t.Fatalf("host address with prefix rejected: %v",err)}
	if sameManagedAddress(one,two){t.Fatal("different host addresses in the same subnet must not compare equal")}
	if canonicalInterfacePrefix(one.Prefix)!="10.80.0.1/24"{
		t.Fatalf("host bits lost: %s",canonicalInterfacePrefix(one.Prefix))
	}
}

func TestIPLinkDriverApplyHealthAndRollback(t *testing.T) {
	if runtime.GOOS!="linux"{t.Skip("iproute2 driver mutation tests are Linux-only")}
	runner:=newFakeIPCommandRunner()
	driver:=NewIPLinkDriver(runner)
	previous:=Contract{}
	desired:=Contract{ManagedLinks:[]ManagedLink{{
		ID:"test-bridge",Name:"fwtest0",Kind:"bridge",MTU:1500,Up:true,
	}}}
	plan,err:=driver.Plan(context.Background(),previous,desired)
	if err!=nil{t.Fatal(err)}
	if err:=driver.Preflight(context.Background(),plan);err!=nil{t.Fatal(err)}
	token,err:=driver.Apply(context.Background(),plan)
	if err!=nil{t.Fatal(err)}
	if err:=driver.HealthCheck(context.Background(),desired);err!=nil{t.Fatal(err)}
	if _,ok:=runner.links["fwtest0"];!ok{t.Fatal("managed bridge was not created")}
	if err:=driver.Rollback(context.Background(),plan,token);err!=nil{t.Fatal(err)}
	if _,ok:=runner.links["fwtest0"];ok{t.Fatal("managed bridge remained after rollback")}
}

func TestManagedAddressRejectsLinkLocalPrefixes(t *testing.T) {
	address:=ManagedAddress{ID:"link-local",LinkID:"mesh",Prefix:"fe80::1/64"}
	if err:=validateManagedAddress(address);err==nil||!strings.Contains(err.Error(),"non-link-local"){
		t.Fatalf("expected link-local address rejection, got %v",err)
	}
}

func TestIPLinkDriverDoesNotHideUnownedOrphanAfterCleanupFailure(t *testing.T) {
	if runtime.GOOS!="linux"{t.Skip("iproute2 driver mutation tests are Linux-only")}
	runner:=newFakeIPCommandRunner()
	runner.failAlias=true
	runner.failLinkDelete=true
	driver:=NewIPLinkDriver(runner)
	desired:=Contract{ManagedLinks:[]ManagedLink{{
		ID:"orphaned-bridge",Name:"fworphan0",Kind:"bridge",Up:true,
	}}}
	plan,err:=driver.Plan(context.Background(),Contract{},desired)
	if err!=nil{t.Fatal(err)}
	if err:=driver.Preflight(context.Background(),plan);err!=nil{t.Fatal(err)}
	token,applyErr:=driver.Apply(context.Background(),plan)
	if applyErr==nil{t.Fatal("expected alias and cleanup failure")}
	if len(token)==0{t.Fatal("driver must return a rollback token when cleanup cannot be verified")}
	if _,ok:=runner.links["fworphan0"];!ok{t.Fatal("test setup did not leave the simulated orphan")}
	if err:=driver.Rollback(context.Background(),plan,token);err==nil||!strings.Contains(err.Error(),"ownership alias"){
		t.Fatalf("rollback must fail closed on an unowned orphan, got %v",err)
	}
}
