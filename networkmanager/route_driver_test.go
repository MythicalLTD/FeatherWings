
func TestIPRouteDriverApplyHealthAndRollback(t *testing.T) {
	if runtime.GOOS!="linux" { t.Skip("iproute2 driver mutation tests are Linux-only") }
	runner:=newFakeIPCommandRunner()
	driver:=NewIPRouteDriver(runner)
	previous:=Contract{}
	desired:=Contract{ManagedRoutes:[]ManagedRoute{{
		ID:"loopback-test",Destination:"127.0.0.0/8",Device:"lo",Table:10080,Metric:10,
	}}}
	plan,err:=driver.Plan(context.Background(),previous,desired)
	if err!=nil{t.Fatal(err)}
	if err:=driver.Preflight(context.Background(),plan);err!=nil{t.Fatal(err)}
	token,err:=driver.Apply(context.Background(),plan)
	if err!=nil{t.Fatal(err)}
	if err:=driver.HealthCheck(context.Background(),desired);err!=nil{t.Fatal(err)}
	if len(runner.routes4)!=1{t.Fatalf("expected one installed route, got %#v",runner.routes4)}
	if err:=driver.Rollback(context.Background(),plan,token);err!=nil{t.Fatal(err)}
	if len(runner.routes4)!=0{t.Fatalf("route rollback left managed routes behind: %#v",runner.routes4)}
}

func TestIPLinkDriverApplyHealthAndRollback(t *testing.T) {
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
