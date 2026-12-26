package networkmanager

import (
 "context"
 "os"
 "path/filepath"
 "reflect"
 "testing"
 "time"
)

func TestFileTransactionHistoryStoreRoundTrip(t *testing.T) {
 path:=filepath.Join(t.TempDir(),"network-transactions.json")
 store,err:=NewFileTransactionHistoryStore(path)
 if err!=nil { t.Fatal(err) }
 records:=[]TransactionRecord{{
  ID:"transaction-1",
  StartedAt:time.Date(2026,12,26,0,0,0,0,time.UTC),
  CompletedAt:time.Date(2026,12,26,0,0,1,0,time.UTC),
  Previous:Contract{Reservations:[]Reservation{}},
  Desired:Contract{Endpoints:[]Endpoint{}},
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
