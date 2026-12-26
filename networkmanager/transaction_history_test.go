package networkmanager

import (
 "context"
	"encoding/base64"
	"encoding/json"
 "os"
 "path/filepath"
 "reflect"
 "testing"
 "time"
)



func TestHistoricalRollbackOfInitialTopologyCreatesEmptyBaseline(t *testing.T) {
	currentRaw := topologyFixture(2,"100.96.0.1","node-key","203.0.113.10:25565","10.20.0.10:25565")
	current := Contract{FeatherProxyTopology:currentRaw}
	previous := Contract{}
	restored, approvals, err := buildHistoricalFeatherProxyRollback(current,previous)
	if err != nil { t.Fatal(err) }
	var topology featherProxyTopology
	if err := json.Unmarshal(restored,&topology); err != nil { t.Fatal(err) }
	if topology.Revision != 3 || len(topology.Peers)!=0 || len(topology.Networks)!=0 || len(topology.Proxies)!=0 {
		t.Fatalf("expected an empty topology baseline at fresh revision 3, got %#v",topology)
	}
	expected := map[string]bool{"featherproxy:peer:node-a":false,"featherproxy:network:private-a":false,"featherproxy:proxy:proxy-a":false}
	for _, approval := range approvals { if _,ok:=expected[approval];ok { expected[approval]=true } }
	for approval, found := range expected { if !found { t.Errorf("missing approval %q in %#v",approval,approvals) } }
	liveTopology, err := decodeFeatherProxyTopology(currentRaw); if err != nil { t.Fatal(err) }
	restoredTopology, err := decodeFeatherProxyTopology(restored); if err != nil { t.Fatal(err) }
	if err := validateFeatherProxyTopologyTransition(liveTopology,restoredTopology,approvals); err != nil { t.Fatalf("initial topology rollback approvals rejected: %v",err) }
}

func TestHistoricalFeatherProxyRollbackUsesFreshRevisionAndNamespacedApprovals(t *testing.T) {
	previousRaw := topologyFixture(1,"100.96.0.1","node-key","203.0.113.10:25565","10.20.0.10:25565")
	var live featherProxyTopology
	if err := json.Unmarshal(previousRaw,&live); err != nil { t.Fatal(err) }
	live.Revision = 2
	key := make([]byte,32); for i := range key { key[i]=9 }
	live.Peers = append(live.Peers,featherProxyPeer{ID:"node-b",PublicKey:base64.StdEncoding.EncodeToString(key),MeshIP:"100.96.0.2",Endpoint:"198.51.100.11:51820"})
	live.Networks[0].Members = append(live.Networks[0].Members,featherProxyMember{ServerUUID:"server-c",NodeID:"node-a",IP:"10.20.0.12"})
	live.Networks = append(live.Networks,featherProxyNetwork{ID:"private-b",Name:"Private B",Subnet:"10.21.0.0/24",Slices:map[string]string{"node-a":"10.21.0.0/24"},Policy:"allow",Members:[]featherProxyMember{{ServerUUID:"server-d",NodeID:"node-a",IP:"10.21.0.10"}}})
	live.Proxies = append(live.Proxies,featherProxyProxy{ID:"proxy-b",NodeID:"node-a",Protocol:"tcp",Listen:"203.0.113.11:25565",Target:"10.20.0.12:25565"})
	liveRaw, err := json.Marshal(live); if err != nil { t.Fatal(err) }
	current := Contract{FeatherProxyTopology:liveRaw}
	previous := Contract{FeatherProxyTopology:previousRaw}
	restored, approvals, err := buildHistoricalFeatherProxyRollback(current,previous)
	if err != nil { t.Fatal(err) }
	var restoredTopology featherProxyTopology
	if err := json.Unmarshal(restored,&restoredTopology); err != nil { t.Fatal(err) }
	if restoredTopology.Revision != 3 { t.Fatalf("expected a fresh monotonic revision 3, got %d",restoredTopology.Revision) }
	expected := map[string]bool{
		"featherproxy:peer:node-b":false,
		"featherproxy:network:private-b":false,
		"featherproxy:member:private-a:server-c":false,
		"featherproxy:proxy:proxy-b":false,
	}
	for _, approval := range approvals { if _,ok:=expected[approval];ok { expected[approval]=true } }
	for approval, found := range expected { if !found { t.Errorf("missing reverse-removal approval %q in %#v",approval,approvals) } }
	liveTopology, err := decodeFeatherProxyTopology(liveRaw); if err != nil { t.Fatal(err) }
	restoredDecoded, err := decodeFeatherProxyTopology(restored); if err != nil { t.Fatal(err) }
	if err := validateFeatherProxyTopologyTransition(liveTopology,restoredDecoded,approvals); err != nil { t.Fatalf("generated namespaced approvals do not authorize the reverse transition: %v",err) }
}

func TestFileTransactionHistoryStoreRoundTrip(t *testing.T) {
 path:=filepath.Join(t.TempDir(),"network-transactions.json")
 store,err:=NewFileTransactionHistoryStore(path)
 if err!=nil { t.Fatal(err) }
 records:=[]TransactionRecord{{
  ID:"transaction-1",
  StartedAt:time.Date(2026,12,26,0,0,0,0,time.UTC),
  CompletedAt:time.Date(2026,12,26,0,0,1,0,time.UTC),
  Previous:Contract{},
  Desired:Contract{},
  Result:TransactionResult{TransactionID:"transaction-1",Committed:true,AppliedDrivers:[]string{"featherproxy"}},
 }}
 if err:=store.Save(context.Background(),records);err!=nil { t.Fatal(err) }
 loaded,err:=store.Load(context.Background())
 if err!=nil { t.Fatal(err) }
 if !reflect.DeepEqual(loaded,records) { t.Fatalf("round trip mismatch: got %#v want %#v",loaded,records) }
 info,err:=os.Stat(path)
 if err!=nil { t.Fatal(err) }
 if info.Mode().Perm()!=0600 { t.Fatalf("history file permissions = %o, want 600",info.Mode().Perm()) }
}

func TestFileTransactionHistoryStoreRejectsSymlink(t *testing.T) {
 dir:=t.TempDir()
 target:=filepath.Join(dir,"target")
 if err:=os.WriteFile(target,[]byte("{}"),0600);err!=nil { t.Fatal(err) }
 link:=filepath.Join(dir,"network-transactions.json")
 if err:=os.Symlink(target,link);err!=nil { t.Fatal(err) }
 store,err:=NewFileTransactionHistoryStore(link)
 if err!=nil { t.Fatal(err) }
 if _,err:=store.Load(context.Background());err==nil { t.Fatal("expected symlink history file to be rejected") }
}

func TestFileTransactionHistoryStoreRejectsTrailingJSON(t *testing.T) {
 path:=filepath.Join(t.TempDir(),"network-transactions.json")
 if err:=os.WriteFile(path,[]byte(`{"version":1,"transactions":[]} {}`),0600);err!=nil { t.Fatal(err) }
 store,err:=NewFileTransactionHistoryStore(path)
 if err!=nil { t.Fatal(err) }
 if _,err:=store.Load(context.Background());err==nil { t.Fatal("expected trailing JSON to be rejected") }
}
