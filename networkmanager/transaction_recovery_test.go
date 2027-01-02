package networkmanager

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type recoveryCheckDriver struct {
	name string
	healthErr error
	healthCalls int
}
func (d *recoveryCheckDriver) Name()string{return d.name}
func (d *recoveryCheckDriver) Plan(context.Context,Contract,Contract)(DriverPlan,error){return DriverPlan{Driver:d.name},nil}
func (d *recoveryCheckDriver) Preflight(context.Context,DriverPlan)error{return nil}
func (d *recoveryCheckDriver) Apply(context.Context,DriverPlan)(RollbackToken,error){return nil,nil}
func (d *recoveryCheckDriver) HealthCheck(context.Context,Contract)error{d.healthCalls++;return d.healthErr}
func (d *recoveryCheckDriver) Rollback(context.Context,DriverPlan,RollbackToken)error{return nil}


func TestRecoveryContractComparisonIgnoresReconfiguredReservations(t *testing.T) {
	previous := Contract{Reservations: []Reservation{{Name:"api-old", Address:"127.0.0.1", Port:8080, Protocol:ProtocolTCP}}}
	current := Contract{Reservations: []Reservation{{Name:"api-new", Address:"127.0.0.1", Port:8081, Protocol:ProtocolTCP}}}
	if !contractsPersistedEqualIgnoringReservations(current, previous) {
		t.Fatal("startup listener configuration changes must not invalidate transaction checkpoints")
	}
}
func TestVerifyTransactionDesiredStateRequiresLiveDriverConfirmation(t *testing.T) {
	driver := &recoveryCheckDriver{name:"recovery-test", healthErr:errors.New("driver was rolled back")}
	coordinator, err := NewCoordinator(driver)
	if err != nil { t.Fatal(err) }
	record := TransactionRecord{Desired:Contract{}, DriverPlans:[]DriverPlan{{Driver:driver.Name()}}}
	if err := verifyTransactionDesiredState(context.Background(), coordinator, record); err == nil {
		t.Fatal("persisted desired contract must not be treated as committed when live driver state differs")
	}
}

func TestVerifyInterruptedTransactionRequiresEveryDriverToMatchPrevious(t *testing.T){
	store,err:=NewFileTransactionHistoryStore(t.TempDir()+"/history.json")
	if err!=nil{t.Fatal(err)}
	driver:=&recoveryCheckDriver{name:"recovery-test"}
	coordinator,err:=NewCoordinator(driver)
	if err!=nil{t.Fatal(err)}
	record:=TransactionRecord{
		ID:"interrupted-1",Phase:"applying",StartedAt:time.Now().UTC(),
		Previous:Contract{},Desired:Contract{Endpoints:[]Endpoint{{ID:"attempted-endpoint",Public:EndpointIdentity{Address:"203.0.113.10",Port:9000,Protocol:ProtocolTCP},TargetAddress:"10.80.0.10",TargetPort:9000}}},
		DriverPlans:[]DriverPlan{{Driver:driver.Name()}},
		Result:TransactionResult{TransactionID:"interrupted-1"},
	}
	if err:=store.Save(context.Background(),[]TransactionRecord{record});err!=nil{t.Fatal(err)}
	manager:=&Manager{historyStore:store,coordinator:coordinator,contract:Contract{},recoveryPending:[]TransactionRecord{record}}
	status,err:=manager.VerifyInterruptedTransaction(context.Background(),record.ID)
	if err!=nil{t.Fatal(err)}
	if status.Phase!="rolled_back"{t.Fatalf("unexpected recovery phase: %#v",status)}
	if len(manager.recoveryPending)!=0{t.Fatalf("recovery block was not cleared: %#v",manager.recoveryPending)}
	records,err:=store.Load(context.Background())
	if err!=nil{t.Fatal(err)}
	if len(records)!=1||records[0].Phase!="rolled_back"||records[0].Result.Committed{t.Fatalf("unexpected journal after recovery: %#v",records)}
	if driver.healthCalls!=1{t.Fatalf("expected one driver health check, got %d",driver.healthCalls)}
}

func TestVerifyInterruptedTransactionKeepsBlockWhenDriverDrifted(t *testing.T){
	store,err:=NewFileTransactionHistoryStore(t.TempDir()+"/history.json")
	if err!=nil{t.Fatal(err)}
	driver:=&recoveryCheckDriver{name:"recovery-test",healthErr:errors.New("managed route drift")}
	coordinator,err:=NewCoordinator(driver)
	if err!=nil{t.Fatal(err)}
	record:=TransactionRecord{
		ID:"interrupted-drift",Phase:"recovery_required",StartedAt:time.Now().UTC(),
		Previous:Contract{},Desired:Contract{},
		DriverPlans:[]DriverPlan{{Driver:driver.Name()}},
	}
	if err:=store.Save(context.Background(),[]TransactionRecord{record});err!=nil{t.Fatal(err)}
	manager:=&Manager{historyStore:store,coordinator:coordinator,contract:Contract{},recoveryPending:[]TransactionRecord{record}}
	if _,err:=manager.VerifyInterruptedTransaction(context.Background(),record.ID);err==nil||!strings.Contains(err.Error(),"managed route drift"){
		t.Fatalf("expected live-state drift error, got %v",err)
	}
	if len(manager.recoveryPending)!=1{t.Fatal("recovery block was cleared despite driver drift")}
}

func TestAppendTransactionRecordUpsertsInFlightJournal(t *testing.T){
	store,err:=NewFileTransactionHistoryStore(t.TempDir()+"/history.json")
	if err!=nil{t.Fatal(err)}
	manager:=&Manager{historyStore:store}
	started:=TransactionRecord{ID:"journal-1",Phase:"applying",StartedAt:time.Now().UTC()}
	if err:=manager.appendTransactionRecord(context.Background(),started);err!=nil{t.Fatal(err)}
	finished:=started
	finished.Phase="committed"
	finished.CompletedAt=time.Now().UTC()
	finished.Result.Committed=true
	if err:=manager.appendTransactionRecord(context.Background(),finished);err!=nil{t.Fatal(err)}
	records,err:=store.Load(context.Background())
	if err!=nil{t.Fatal(err)}
	if len(records)!=1||records[0].Phase!="committed"||!records[0].Result.Committed{
		t.Fatalf("transaction journal update created duplicates or lost final state: %#v",records)
	}
}

func TestPlanContractBlocksWhileRecoveryIsPending(t *testing.T){
	record:=TransactionRecord{ID:"blocked",Phase:"applying"}
	driver:=&recoveryCheckDriver{name:"recovery-test"}
	coordinator,err:=NewCoordinator(driver)
	if err!=nil{t.Fatal(err)}
	manager:=&Manager{coordinator:coordinator,recoveryPending:[]TransactionRecord{record}}
	_,err=manager.PlanContract(context.Background(),Contract{},nil)
	if err==nil||!strings.Contains(err.Error(),"recovery is pending"){
		t.Fatalf("expected plan to be blocked by interrupted transaction, got %v",err)
	}
}

type journalObserverDriver struct {
	store TransactionHistoryStore
	sawApplying bool
}
func (d *journalObserverDriver) Name()string{return "journal-observer"}
func (d *journalObserverDriver) Plan(context.Context,Contract,Contract)(DriverPlan,error){return DriverPlan{Driver:d.Name()},nil}
func (d *journalObserverDriver) Preflight(context.Context,DriverPlan)error{return nil}
func (d *journalObserverDriver) Apply(ctx context.Context,_ DriverPlan)(RollbackToken,error){
	records,err:=d.store.Load(ctx);if err!=nil{return nil,err}
	for _,record:=range records{if record.Phase=="applying"&&record.ID!=""{d.sawApplying=true;break}}
	if !d.sawApplying{return nil,errors.New("in-flight journal was not persisted before Apply")}
	return nil,nil
}
func (d *journalObserverDriver) HealthCheck(context.Context,Contract)error{return nil}
func (d *journalObserverDriver) Rollback(context.Context,DriverPlan,RollbackToken)error{return nil}

func TestManagerPersistsInFlightJournalBeforeDriverMutation(t *testing.T){
	store,err:=NewFileTransactionHistoryStore(t.TempDir()+"/history.json")
	if err!=nil{t.Fatal(err)}
	driver:=&journalObserverDriver{store:store}
	coordinator,err:=NewCoordinator(driver)
	if err!=nil{t.Fatal(err)}
	manager:=&Manager{historyStore:store,coordinator:coordinator}
	result,err:=manager.applyContractLocked(context.Background(),nil,Contract{},nil)
	if err!=nil{t.Fatal(err)}
	if !result.Committed{t.Fatalf("expected transaction to commit: %#v",result)}
	if !driver.sawApplying{t.Fatal("driver ran before journal was persisted")}
	records,err:=store.Load(context.Background())
	if err!=nil{t.Fatal(err)}
	if len(records)!=1||records[0].Phase!="committed"||!records[0].Result.Committed{
		t.Fatalf("journal did not transition to committed: %#v",records)
	}
}
