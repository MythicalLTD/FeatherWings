func TestIPLinkDriverApplyHealthAndRollback(t *testing.T) {
	if runtime.GOOS!="linux" { t.Skip("iproute2 driver mutation tests are Linux-only") }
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
