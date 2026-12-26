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
