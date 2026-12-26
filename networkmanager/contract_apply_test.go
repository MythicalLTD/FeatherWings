package networkmanager

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

type contractTestDriver struct { name string; failHealth bool; rollbacks int }
func (d *contractTestDriver) Name()string{return d.name}
func (d *contractTestDriver) Plan(context.Context,Contract,Contract)(DriverPlan,error){return DriverPlan{Driver:d.name},nil}
func (d *contractTestDriver) Preflight(context.Context,DriverPlan)error{return nil}
func (d *contractTestDriver) Apply(context.Context,DriverPlan)(RollbackToken,error){return RollbackToken("undo"),nil}
func (d *contractTestDriver) HealthCheck(context.Context,Contract)error{if d.failHealth{return errors.New("endpoint health check failed")};return nil}
func (d *contractTestDriver) Rollback(context.Context,DriverPlan,RollbackToken)error{d.rollbacks++;return nil}

func TestApplyContractPersistsOnlyAfterHealthChecks(t *testing.T){
	store,err:=NewFileContractStore(filepath.Join(t.TempDir(),"contract.json"));if err!=nil{t.Fatal(err)}
	reserved:=Reservation{Name:"wings-api",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP}
	manager,err:=New(Options{Inspector: fakeInspector{}, ProtectedPorts:[]Reservation{reserved},Store:store});if err!=nil{t.Fatal(err)}
	driver:=&contractTestDriver{name:"test"};coordinator,err:=NewCoordinator(driver);if err!=nil{t.Fatal(err)}
	desired:=Contract{Reservations:[]Reservation{reserved},Endpoints:[]Endpoint{{ID:"game",Public:EndpointIdentity{Address:"203.0.113.10",Port:25565,Protocol:ProtocolTCP},TargetAddress:"172.18.0.2",TargetPort:25565}}}
	result,err:=manager.ApplyContract(context.Background(),coordinator,desired,nil);if err!=nil{t.Fatal(err)}
	if !result.Committed{t.Fatal("expected transaction to commit")}
	loaded,err:=store.Load(context.Background());if err!=nil{t.Fatal(err)}
	if len(loaded.Endpoints)!=1||loaded.Endpoints[0].Public.Port!=25565{t.Fatalf("committed contract was not persisted: %+v",loaded)}
}

func TestApplyContractRollsBackOnHealthFailureAndPreservesStoredContract(t *testing.T){
	store,err:=NewFileContractStore(filepath.Join(t.TempDir(),"contract.json"));if err!=nil{t.Fatal(err)}
	reserved:=Reservation{Name:"wings-api",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP}
	manager,err:=New(Options{Inspector: fakeInspector{}, ProtectedPorts:[]Reservation{reserved},Store:store});if err!=nil{t.Fatal(err)}
	before:=manager.CurrentContract()
	driver:=&contractTestDriver{name:"test",failHealth:true};coordinator,err:=NewCoordinator(driver);if err!=nil{t.Fatal(err)}
	desired:=Contract{Reservations:[]Reservation{reserved},Endpoints:[]Endpoint{{ID:"game",Public:EndpointIdentity{Address:"203.0.113.10",Port:25565,Protocol:ProtocolTCP},TargetAddress:"172.18.0.2",TargetPort:25565}}}
	result,err:=manager.ApplyContract(context.Background(),coordinator,desired,nil);if err==nil{t.Fatal("expected health failure")}
	if result.Committed||driver.rollbacks!=1{t.Fatalf("expected rollback after failed health check: result=%+v rollbacks=%d",result,driver.rollbacks)}
	loaded,err:=store.Load(context.Background());if err!=nil{t.Fatal(err)}
	if len(loaded.Endpoints)!=len(before.Endpoints){t.Fatalf("stored contract changed after rollback: %+v",loaded)}
}

func TestDockerNetworkReplacementRequiresRouteDrain(t *testing.T) {
	previous:=Contract{
		ManagedDockerNetworks:[]ManagedDockerNetwork{{
			ID:"game-net",Name:"game-net",Driver:"bridge",
			Options:map[string]string{"com.docker.network.bridge.name":"br-game"},
		}},
		ManagedRoutes:[]ManagedRoute{{
			ID:"game-route",Destination:"10.81.0.0/16",Device:"br-game",Table:10080,Metric:10,
		}},
	}
	desired:=cloneContract(previous)
	desired.ManagedDockerNetworks[0].IPAMDriver="default"
	if err:=ValidateTransition(previous,desired,[]string{"docker-network:game-net"});err==nil||!strings.Contains(err.Error(),"remove or move the route in a separate transaction"){
		t.Fatalf("expected route drain guard, got %v",err)
	}
}
