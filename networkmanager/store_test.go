package networkmanager

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFileContractStoreRoundTripAndPermissions(t *testing.T) {
	path:=filepath.Join(t.TempDir(),"network-contract.json")
	store,err:=NewFileContractStore(path);if err!=nil{t.Fatal(err)}
	contract:=Contract{Reservations:[]Reservation{{Name:"wings-api",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP,Owner:"featherwings"}},Endpoints:[]Endpoint{{ID:"game",Public:EndpointIdentity{Address:"play.example.net",Port:25565,Protocol:ProtocolTCP},TargetAddress:"172.18.0.2",TargetPort:25565}}}
	if err:=store.Save(context.Background(),contract);err!=nil{t.Fatal(err)}
	info,err:=os.Stat(path);if err!=nil{t.Fatal(err)};if info.Mode().Perm()!=0600{t.Fatalf("expected 0600 file permissions, got %o",info.Mode().Perm())}
	loaded,err:=store.Load(context.Background());if err!=nil{t.Fatal(err)}
	if len(loaded.Reservations)!=1||len(loaded.Endpoints)!=1||loaded.Endpoints[0].Public.Address!="play.example.net"{t.Fatalf("unexpected contract: %+v",loaded)}
}

func TestFileContractStoreReturnsEmptyForMissingFile(t *testing.T){store,err:=NewFileContractStore(filepath.Join(t.TempDir(),"missing.json"));if err!=nil{t.Fatal(err)};contract,err:=store.Load(context.Background());if err!=nil{t.Fatal(err)};if len(contract.Reservations)!=0||len(contract.Endpoints)!=0{t.Fatalf("expected an empty contract, got %+v",contract)}}

func TestFileContractStoreRejectsSymlink(t *testing.T){
	dir:=t.TempDir();target:=filepath.Join(dir,"target.json");link:=filepath.Join(dir,"contract.json")
	if err:=os.WriteFile(target,[]byte(`{"version":1,"contract":{}}`),0600);err!=nil{t.Fatal(err)}
	if err:=os.Symlink(target,link);err!=nil{t.Skipf("symlinks unavailable: %v",err)}
	store,err:=NewFileContractStore(link);if err!=nil{t.Fatal(err)}
	if _,err:=store.Load(context.Background());err==nil{t.Fatal("expected symlink to be rejected")}
}

func TestFileContractStoreRejectsInvalidContract(t *testing.T){store,err:=NewFileContractStore(filepath.Join(t.TempDir(),"contract.json"));if err!=nil{t.Fatal(err)};invalid:=Contract{Reservations:[]Reservation{{Name:"bad",Address:"0.0.0.0",Port:70000,Protocol:ProtocolTCP}}};if err:=store.Save(context.Background(),invalid);err==nil{t.Fatal("expected invalid contract to be rejected")}}

func TestManagerPreservesPreviouslyProtectedReservations(t *testing.T){
	store,err:=NewFileContractStore(filepath.Join(t.TempDir(),"network-contract.json"));if err!=nil{t.Fatal(err)}
	previous:=Contract{Reservations:[]Reservation{{Name:"old-service",Address:"0.0.0.0",Port:9000,Protocol:ProtocolTCP}}}
	if err:=store.Save(context.Background(),previous);err!=nil{t.Fatal(err)}
	manager,err:=New(Options{Inspector: fakeInspector{}, Store:store,ProtectedPorts:[]Reservation{{Name:"wings-api",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP}}});if err!=nil{t.Fatal(err)}
	current:=manager.CurrentContract();if len(current.Reservations)!=2{t.Fatalf("expected existing and configured reservations to be retained: %+v",current.Reservations)}
}
