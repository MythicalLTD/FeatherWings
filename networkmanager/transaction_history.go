package networkmanager

import (
 "bytes"
 "errors"
 "context"
 "encoding/json"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "time"
)

var ErrTransactionNotPendingRecovery = errors.New("network transaction is not pending recovery")
var ErrTransactionNotFound = errors.New("network transaction not found")

const transactionHistoryVersion = 1
const maxTransactionHistoryEntries = 100
const maxTransactionHistorySize = 32 << 20

type TransactionRecord struct {
 ID string `json:"id"`
 Phase string `json:"phase,omitempty"`
 StartedAt time.Time `json:"started_at"`
 CompletedAt time.Time `json:"completed_at,omitempty"`
 Previous Contract `json:"previous"`
 Desired Contract `json:"desired"`
 DriverPlans []DriverPlan `json:"driver_plans,omitempty"`
 Result TransactionResult `json:"result"`
 Error string `json:"error,omitempty"`
}

type TransactionHistoryStore interface {
 Load(context.Context) ([]TransactionRecord,error)
 Save(context.Context,[]TransactionRecord) error
}

type transactionHistoryDocument struct {
 Version int `json:"version"`
 Transactions []TransactionRecord `json:"transactions"`
}

type FileTransactionHistoryStore struct { path string; mu sync.Mutex }

func NewFileTransactionHistoryStore(path string) (*FileTransactionHistoryStore,error) {
 path=filepath.Clean(strings.TrimSpace(path))
 if path=="."||path==""||!filepath.IsAbs(path) { return nil,fmt.Errorf("transaction history path must be absolute") }
 return &FileTransactionHistoryStore{path:path},nil
}

func (s *FileTransactionHistoryStore) Load(ctx context.Context) ([]TransactionRecord,error) {
 if s==nil { return nil,fmt.Errorf("transaction history store is not initialized") }
 if err:=ctx.Err();err!=nil{return nil,err}
 s.mu.Lock();defer s.mu.Unlock()
 info,err:=os.Lstat(s.path)
 if os.IsNotExist(err){return []TransactionRecord{},nil}
 if err!=nil{return nil,fmt.Errorf("stat transaction history: %w",err)}
 if info.Mode()&os.ModeSymlink!=0||!info.Mode().IsRegular(){return nil,fmt.Errorf("transaction history must be a regular, non-symlink file")}
 if info.Size()>maxTransactionHistorySize{return nil,fmt.Errorf("transaction history exceeds size limit")}
 file,err:=os.Open(s.path);if err!=nil{return nil,err};defer file.Close()
 data,err:=io.ReadAll(io.LimitReader(file,maxTransactionHistorySize+1));if err!=nil{return nil,err}
 if len(data)>maxTransactionHistorySize{return nil,fmt.Errorf("transaction history exceeds size limit")}
 decoder:=json.NewDecoder(bytes.NewReader(data));decoder.DisallowUnknownFields()
 var doc transactionHistoryDocument
 if err:=decoder.Decode(&doc);err!=nil{return nil,fmt.Errorf("decode transaction history: %w",err)}
 var trailing any
 if err:=decoder.Decode(&trailing);err!=io.EOF{return nil,fmt.Errorf("transaction history contains trailing data")}
 if doc.Version!=transactionHistoryVersion{return nil,fmt.Errorf("unsupported transaction history version %d",doc.Version)}
 if len(doc.Transactions)>maxTransactionHistoryEntries{return nil,fmt.Errorf("transaction history contains too many entries")}
 for _,record:=range doc.Transactions {
  if strings.TrimSpace(record.ID)==""{return nil,fmt.Errorf("transaction history entry has no ID")}
  if err:=ValidateContract(record.Previous);err!=nil{return nil,fmt.Errorf("invalid previous contract in transaction %s: %w",record.ID,err)}
  if err:=ValidateContract(record.Desired);err!=nil{return nil,fmt.Errorf("invalid desired contract in transaction %s: %w",record.ID,err)}
 }
 return doc.Transactions,nil
}

func (s *FileTransactionHistoryStore) Save(ctx context.Context,records []TransactionRecord) error {
 if s==nil{return fmt.Errorf("transaction history store is not initialized")}
 if err:=ctx.Err();err!=nil{return err}
 if len(records)>maxTransactionHistoryEntries{records=records[:maxTransactionHistoryEntries]}
 var data []byte
 for {
  var encoded bytes.Buffer
  enc:=json.NewEncoder(&encoded);enc.SetEscapeHTML(false)
  if err:=enc.Encode(transactionHistoryDocument{Version:transactionHistoryVersion,Transactions:records});err!=nil{return err}
  data=bytes.TrimSuffix(encoded.Bytes(),[]byte("\n"))
  if len(data)<=maxTransactionHistorySize{break}
  if len(records)<=1{return fmt.Errorf("single transaction history entry exceeds size limit")}
  records=records[:len(records)-1]
 }
 s.mu.Lock();defer s.mu.Unlock()
 dir:=filepath.Dir(s.path)
 if err:=os.MkdirAll(dir,0700);err!=nil{return err}
 if info,err:=os.Lstat(s.path);err==nil {
  if info.Mode()&os.ModeSymlink!=0||!info.Mode().IsRegular(){return fmt.Errorf("transaction history must be a regular, non-symlink file")}
 } else if !os.IsNotExist(err){return err}
 tmp,err:=os.CreateTemp(dir,".network-transactions-*");if err!=nil{return err}
 name:=tmp.Name();cleanup:=func(){_ = os.Remove(name)}
 if err:=tmp.Chmod(0600);err!=nil{_ = tmp.Close();cleanup();return err}
 if _,err:=tmp.Write(data);err!=nil{_ = tmp.Close();cleanup();return err}
 if err:=tmp.Sync();err!=nil{_ = tmp.Close();cleanup();return err}
 if err:=tmp.Close();err!=nil{cleanup();return err}
 if err:=ctx.Err();err!=nil{cleanup();return err}
 if err:=os.Rename(name,s.path);err!=nil{cleanup();return err}
 d,err:=os.Open(dir);if err!=nil{return err};defer d.Close()
 return d.Sync()
}

func (m *Manager) ListTransactions(ctx context.Context) ([]TransactionRecord,error) {
 if m==nil||m.historyStore==nil{return []TransactionRecord{},nil}
 return m.historyStore.Load(ctx)
}
func (m *Manager) GetTransaction(ctx context.Context,id string)(TransactionRecord,bool,error) {
 records,err:=m.ListTransactions(ctx);if err!=nil{return TransactionRecord{},false,err}
 for _,record:=range records{if record.ID==id{return record,true,nil}}
 return TransactionRecord{},false,nil
}
func upsertTransactionRecord(ctx context.Context,store TransactionHistoryStore,record TransactionRecord)error{
 if store==nil{return nil}
 records,err:=store.Load(ctx);if err!=nil{return err}
 for i:=range records{
  if records[i].ID==record.ID{
   records=append(records[:i],records[i+1:]...)
   break
  }
 }
 records=append([]TransactionRecord{record},records...)
 if len(records)>maxTransactionHistoryEntries{records=records[:maxTransactionHistoryEntries]}
 return store.Save(ctx,records)
}

func (m *Manager) appendTransactionRecord(ctx context.Context,record TransactionRecord)error{
 if m==nil||m.historyStore==nil{return nil}
 return upsertTransactionRecord(ctx,m.historyStore,record)
}

func cloneDriverPlans(plans []DriverPlan)[]DriverPlan{
 out:=make([]DriverPlan,len(plans))
 for i,plan:=range plans{
  out[i]=plan
  out[i].Changes=append([]Change(nil),plan.Changes...)
  out[i].Warnings=append([]string(nil),plan.Warnings...)
  out[i].Opaque=append(json.RawMessage(nil),plan.Opaque...)
 }
 return out
}


// verifyTransactionDesiredState prevents a renamed-but-not-durable desired
// contract from being treated as committed when the coordinator rolled its
// drivers back before process exit.
func verifyTransactionDesiredState(ctx context.Context, coordinator *Coordinator, record TransactionRecord) error {
	if coordinator == nil || len(record.DriverPlans) != len(coordinator.drivers) {
		return fmt.Errorf("transaction does not contain a complete driver plan for the configured drivers")
	}
	for i, driver := range coordinator.drivers {
		plan := record.DriverPlans[i]
		if plan.Driver != driver.Name() { return fmt.Errorf("transaction has a mismatched driver plan at index %d", i) }
		var err error
		if planAware, ok := driver.(interface { HealthCheckPlan(context.Context, Contract, DriverPlan) error }); ok {
			err = planAware.HealthCheckPlan(ctx, record.Desired, plan)
		} else {
			err = driver.HealthCheck(ctx, record.Desired)
		}
		if err != nil { return fmt.Errorf("driver %s does not match the desired contract: %w", driver.Name(), err) }
	}
	return nil
}

// VerifyInterruptedTransaction only clears a crash-recovery block after every
// configured driver confirms that the host matches the transaction's previous
// contract. It never mutates host networking state.
func (m *Manager) VerifyInterruptedTransaction(ctx context.Context,id string)(TransactionRecoveryStatus,error){
	if ctx==nil{ctx=context.Background()}
	if m==nil{return TransactionRecoveryStatus{},fmt.Errorf("network manager is not initialized")}
	unlockAllocations,err:=LockAllocationMutationContext(ctx)
	if err!=nil{return TransactionRecoveryStatus{},err}
	defer unlockAllocations()
	if err:=waitForContextLock(ctx,m.mu.TryLock);err!=nil{return TransactionRecoveryStatus{},err}
	defer m.mu.Unlock()
	if m.historyStore==nil{return TransactionRecoveryStatus{},fmt.Errorf("network transaction history is not configured")}
	var record *TransactionRecord
	for i:=range m.recoveryPending{
		if m.recoveryPending[i].ID==id{
			copy:=m.recoveryPending[i]
			record=&copy
			break
		}
	}
	if record==nil{return TransactionRecoveryStatus{},fmt.Errorf("%w: interrupted network transaction %q",ErrTransactionNotPendingRecovery,id)}
	if contractsPersistedEqualIgnoringReservations(m.contract,record.Desired)&&record.Phase=="applying"{
		if verifyErr:=verifyTransactionDesiredState(ctx,m.coordinator,*record);verifyErr==nil{
		record.Phase="committed"
		record.CompletedAt=time.Now().UTC()
		record.Result.Committed=true
		record.Error=""
		if err:=m.appendTransactionRecord(context.WithoutCancel(ctx),*record);err!=nil{
			return TransactionRecoveryStatus{},fmt.Errorf("persist completed interrupted transaction: %w",err)
		}
		remaining:=make([]TransactionRecord,0,len(m.recoveryPending)-1)
		for _,pending:=range m.recoveryPending{if pending.ID!=id{remaining=append(remaining,pending)}}
		m.recoveryPending=remaining
		return TransactionRecoveryStatus{TransactionID:id,Phase:record.Phase,StartedAt:record.StartedAt},nil
		}
	}
	featherProxyRevisionRecovery:=false
	if !contractsPersistedEqualIgnoringReservations(m.contract,record.Previous) {
		matches, currentRevision, previousRevision, compareErr := contractsEqualExceptFeatherProxyRevisionWithPlans(m.contract,record.Previous,record.DriverPlans)
		if compareErr != nil { return TransactionRecoveryStatus{},fmt.Errorf("compare FeatherProxy recovery baseline: %w",compareErr) }
		if !matches || currentRevision < previousRevision {
			return TransactionRecoveryStatus{},fmt.Errorf("current persisted contract does not match the previous contract or a monotonic FeatherProxy rollback baseline for interrupted transaction %q; automatic recovery verification is unsafe",id)
		}
		if currentRevision != previousRevision {
			desiredTopology,topologyErr:=topologyForContract(record.Desired)
			if topologyErr!=nil{return TransactionRecoveryStatus{},fmt.Errorf("decode interrupted FeatherProxy desired revision: %w",topologyErr)}
			if currentRevision<=desiredTopology.Revision{return TransactionRecoveryStatus{},fmt.Errorf("persisted FeatherProxy revision %d is not newer than interrupted desired revision %d",currentRevision,desiredTopology.Revision)}
		}
		featherProxyRevisionRecovery = currentRevision > previousRevision
	}
	if m.coordinator==nil||len(record.DriverPlans)!=len(m.coordinator.drivers){
		return TransactionRecoveryStatus{},fmt.Errorf("interrupted transaction %q does not contain a complete driver plan; manual recovery is required",id)
	}
	for i,driver:=range m.coordinator.drivers{
		plan:=record.DriverPlans[i]
		if plan.Driver!=driver.Name(){return TransactionRecoveryStatus{},fmt.Errorf("interrupted transaction %q has a mismatched driver plan at index %d",id,i)}
		if err:=ctx.Err();err!=nil{return TransactionRecoveryStatus{},err}
		var healthErr error
		if recoveryAware,ok:=driver.(interface{RecoveryCheckPlan(context.Context,Contract,DriverPlan)error});ok{
			healthErr=recoveryAware.RecoveryCheckPlan(ctx,record.Previous,plan)
		}else{
			// Forward-plan health checks are not valid recovery assertions: they
			// describe the desired side of the transaction, not its baseline.
			healthErr=driver.HealthCheck(ctx,record.Previous)
		}
		if healthErr!=nil{return TransactionRecoveryStatus{},fmt.Errorf("driver %s has not returned to the previous contract: %w",driver.Name(),healthErr)}
	}
	recovered:=cloneContract(record.Previous)
	// Built-in listener reservations are configuration-derived and may change
	// independently of the interrupted transaction. Keep the current startup set.
	recovered.Reservations=append([]Reservation(nil),m.contract.Reservations...)
	for _,driver:=range m.coordinator.drivers {
		if recovery,ok:=driver.(ContractRecovery);ok {
			var recoveryErr error
			recovered,recoveryErr=recovery.RecoverContract(ctx,recovered,record.DriverPlans)
			if recoveryErr!=nil{return TransactionRecoveryStatus{},fmt.Errorf("driver %s could not confirm the recovered contract baseline: %w",driver.Name(),recoveryErr)}
		}
	}
	if featherProxyRevisionRecovery && contractsPersistedEqualIgnoringReservations(recovered,record.Previous) {
		return TransactionRecoveryStatus{},fmt.Errorf("FeatherProxy rollback revision was accepted but no driver supplied the confirmed monotonic baseline")
	}
	if err:=ValidateContract(recovered);err!=nil{return TransactionRecoveryStatus{},fmt.Errorf("verified recovery contract is invalid: %w",err)}
	if !contractsPersistedEqual(recovered,m.contract) {
		if m.store==nil{return TransactionRecoveryStatus{},fmt.Errorf("verified recovery baseline requires persistence, but the network contract store is unavailable")}
		if err:=m.store.Save(context.WithoutCancel(ctx),recovered);err!=nil{return TransactionRecoveryStatus{},fmt.Errorf("persist verified recovery baseline before completing journal: %w",err)}
		m.contract=cloneContract(recovered)
	}
	if err:=m.refreshProtectedAfterRecoveryLocked(ctx,recovered);err!=nil{return TransactionRecoveryStatus{},err}
	record.Previous=cloneContract(recovered)
	record.Phase="rolled_back"
	record.CompletedAt=time.Now().UTC()
	recoveryMessage:="interrupted transaction verified: every configured driver matches the previous contract"
	if featherProxyRevisionRecovery { recoveryMessage += " with a verified monotonic FeatherProxy rollback revision" }
	if record.Error!=""{record.Error+="; "+recoveryMessage}else{record.Error=recoveryMessage}
	record.Result.Committed=false
	if err:=m.appendTransactionRecord(context.WithoutCancel(ctx),*record);err!=nil{
		return TransactionRecoveryStatus{},fmt.Errorf("persist verified recovery state: %w",err)
	}
	remaining:=make([]TransactionRecord,0,len(m.recoveryPending)-1)
	for _,pending:=range m.recoveryPending{if pending.ID!=id{remaining=append(remaining,pending)}}
	m.recoveryPending=remaining
	return TransactionRecoveryStatus{TransactionID:id,Phase:record.Phase,StartedAt:record.StartedAt,Error:record.Error},nil
}


// contractsEqualExceptFeatherProxyRevision permits only the agent's monotonic
// revision to differ; every other persisted contract field and topology content
// must remain identical.
func contractsEqualExceptFeatherProxyRevision(current, previous Contract) (bool,uint64,uint64,error) {
	if len(current.FeatherProxyTopology)==0 || len(previous.FeatherProxyTopology)==0 { return false,0,0,nil }
	currentTopology,err:=topologyForContract(current);if err!=nil{return false,0,0,err}
	previousTopology,err:=topologyForContract(previous);if err!=nil{return false,0,0,err}
	if !sameFeatherProxyTopologyContent(currentTopology,previousTopology){return false,currentTopology.Revision,previousTopology.Revision,nil}
	currentRevision,previousRevision:=currentTopology.Revision,previousTopology.Revision
	currentCopy:=cloneContract(current)
	previousCopy:=cloneContract(previous)
	currentCopy.Reservations=nil
	previousCopy.Reservations=nil
	currentTopology.Revision=0
	previousTopology.Revision=0
	currentCopy.FeatherProxyTopology,err=json.Marshal(currentTopology);if err!=nil{return false,0,0,err}
	previousCopy.FeatherProxyTopology,err=json.Marshal(previousTopology);if err!=nil{return false,0,0,err}
	return contractsPersistedEqual(currentCopy,previousCopy),currentRevision,previousRevision,nil
}

func contractsEqualExceptFeatherProxyRevisionWithPlans(current,previous Contract,plans []DriverPlan)(bool,uint64,uint64,error){
	if len(previous.FeatherProxyTopology)==0{
		for _,plan:=range plans{
			if plan.Driver!="featherproxy-topology"{continue}
			featherPlan,err:=decodeFeatherProxyDriverPlan(plan);if err!=nil{return false,0,0,err}
			if len(featherPlan.Before)==0{return false,0,0,nil}
			baseline:=cloneContract(previous);baseline.FeatherProxyTopology=append([]byte(nil),featherPlan.Before...)
			return contractsEqualExceptFeatherProxyRevision(current,baseline)
		}
	}
	return contractsEqualExceptFeatherProxyRevision(current,previous)
}

// RollbackTransaction restores the previous contract only if no later change has
// altered the managed contract. Calling this endpoint is explicit approval.

// buildHistoricalFeatherProxyRollback restores the previous topology contents
// under a fresh monotonic revision and creates the namespaced approvals required
// for every identity removed by the reverse transition.
func buildHistoricalFeatherProxyRollback(current, previous Contract) ([]byte, []string, error) {
	if len(current.FeatherProxyTopology) == 0 && len(previous.FeatherProxyTopology) == 0 { return nil, nil, nil }
	if len(current.FeatherProxyTopology) == 0 {
		return nil, nil, fmt.Errorf("historical rollback cannot restore a FeatherProxy topology when the live contract has no topology checkpoint")
	}
	live, err := topologyForContract(current)
	if err != nil { return nil, nil, fmt.Errorf("read current FeatherProxy topology for historical rollback: %w", err) }
	var target featherProxyTopology
	if len(previous.FeatherProxyTopology) == 0 {
		if live.Revision == ^uint64(0) { return nil, nil, fmt.Errorf("FeatherProxy topology revision cannot be incremented for historical rollback") }
		target.Revision = live.Revision + 1
		target.Mesh.Subnet = live.Mesh.Subnet
		target.Peers = []featherProxyPeer{}
		target.Networks = []featherProxyNetwork{}
		target.Proxies = []featherProxyProxy{}
	} else {
		target, err = topologyForContract(previous)
		if err != nil { return nil, nil, fmt.Errorf("read previous FeatherProxy topology for historical rollback: %w", err) }
		if sameFeatherProxyTopologyContent(live, target) {
			target.Revision = live.Revision
		} else {
			if live.Revision == ^uint64(0) { return nil, nil, fmt.Errorf("FeatherProxy topology revision cannot be incremented for historical rollback") }
			target.Revision = live.Revision + 1
		}
	}
	approvals := make([]string, 0)
	previousPeers := make(map[string]struct{}, len(target.Peers))
	for _, peer := range target.Peers { previousPeers[peer.ID] = struct{}{} }
	for _, peer := range live.Peers {
		if _, retained := previousPeers[peer.ID]; !retained { approvals = append(approvals, "featherproxy:peer:"+peer.ID) }
	}
	previousNetworks := make(map[string]featherProxyNetwork, len(target.Networks))
	for _, network := range target.Networks { previousNetworks[network.ID] = network }
	for _, network := range live.Networks {
		oldNetwork, retained := previousNetworks[network.ID]
		if !retained {
			approvals = append(approvals, "featherproxy:network:"+network.ID)
			continue
		}
		oldMembers := make(map[string]struct{}, len(oldNetwork.Members))
		for _, member := range oldNetwork.Members { oldMembers[member.ServerUUID] = struct{}{} }
		for _, member := range network.Members {
			if _, retained := oldMembers[member.ServerUUID]; !retained {
				approvals = append(approvals, "featherproxy:member:"+network.ID+":"+member.ServerUUID)
			}
		}
	}
	previousProxies := make(map[string]featherProxyProxy, len(target.Proxies))
	for _, proxy := range target.Proxies { previousProxies[proxy.ID] = proxy }
	for _, proxy := range live.Proxies {
		oldProxy, retained := previousProxies[proxy.ID]
		if !retained || oldProxy.NodeID != proxy.NodeID {
			approvals = append(approvals, "featherproxy:proxy:"+proxy.ID)
		}
	}
	document, err := json.Marshal(target)
	if err != nil { return nil, nil, fmt.Errorf("encode historical FeatherProxy rollback topology: %w", err) }
	return document, approvals, nil
}

func (m *Manager) RollbackTransaction(ctx context.Context,id string)(TransactionResult,error){
 if ctx==nil { ctx=context.Background() }
 if m==nil { return TransactionResult{},fmt.Errorf("network manager is not initialized") }
 unlockAllocations,err:=LockAllocationMutationContext(ctx)
 if err!=nil { return TransactionResult{},err }
 defer unlockAllocations()
 if err:=waitForContextLock(ctx,m.mu.TryLock);err!=nil { return TransactionResult{},err }
 defer m.mu.Unlock()
 if len(m.recoveryPending)>0{return TransactionResult{},fmt.Errorf("network transaction recovery is pending; verify transaction %q before rollback",m.recoveryPending[0].ID)}
 if m.historyStore==nil { return TransactionResult{},fmt.Errorf("network transaction history is not configured") }
 records,err:=m.historyStore.Load(ctx)
 if err!=nil { return TransactionResult{},err }
 var record TransactionRecord
 found:=false
 for _,candidate:=range records { if candidate.ID==id { record=candidate;found=true;break } }
 if !found { return TransactionResult{},fmt.Errorf("%w: %q",ErrTransactionNotFound,id) }
 if !record.Result.Committed { return TransactionResult{},fmt.Errorf("network transaction %q did not commit",id) }
 current:=cloneContract(m.contract)
 // Reconstruct the only permitted intermediate state from the committed
 // desired contract. This makes a route-drain stage resumable if the final
 // rollback fails after the drain has been committed.

 // Drain routes before deleting a virtual link they reference. The kernel
 // removes dependent routes when a link disappears, which would otherwise
 // make the route driver's reverse-order rollback impossible.
 linksToRemove:=make(map[string]struct{})
 for _,link:=range record.Desired.ManagedLinks{
  retained:=false
  for _,oldLink:=range record.Previous.ManagedLinks{
   if oldLink.ID==link.ID&&sameManagedLinkIdentity(oldLink,link){retained=true;break}
  }
  if !retained{linksToRemove[link.Name]=struct{}{}}
 }
 intermediate:=cloneContract(record.Desired)
 intermediate.Reservations=append([]Reservation(nil),current.Reservations...)
 removedRoutes:=make(map[string]struct{})
 keptRoutes:=make([]ManagedRoute,0,len(intermediate.ManagedRoutes))
 for _,route:=range intermediate.ManagedRoutes{
  if _,depends:=linksToRemove[route.Device];depends{
   removedRoutes[route.ID]=struct{}{}
  }else{keptRoutes=append(keptRoutes,route)}
 }
 intermediate.ManagedRoutes=keptRoutes
 keptFailovers:=make([]ManagedFailoverGroup,0,len(intermediate.FailoverGroups))
 for _,group:=range intermediate.FailoverGroups{
  _,primaryRemoved:=removedRoutes[group.PrimaryRouteID]
  _,backupRemoved:=removedRoutes[group.BackupRouteID]
  if primaryRemoved||backupRemoved{continue}
  keptFailovers=append(keptFailovers,group)
 }
 intermediate.FailoverGroups=keptFailovers
 atDesired:=contractsPersistedEqualIgnoringReservations(current,record.Desired)
 if !atDesired{
  matches,currentRevision,desiredRevision,compareErr:=contractsEqualExceptFeatherProxyRevision(current,record.Desired)
  atDesired=compareErr==nil&&matches&&currentRevision>desiredRevision
 }
 atDrainedStage:=len(removedRoutes)>0&&contractsPersistedEqualIgnoringReservations(current,intermediate)
 if len(removedRoutes)>0&&!atDrainedStage{
  matches,currentRevision,stageRevision,compareErr:=contractsEqualExceptFeatherProxyRevision(current,intermediate)
  atDrainedStage=compareErr==nil&&matches&&currentRevision>stageRevision
 }
 if !atDesired&&!atDrainedStage{
  return TransactionResult{},fmt.Errorf("network contract changed since transaction %q; refusing stale rollback",id)
 }
 if atDesired&&len(removedRoutes)>0{
  stageApprovals:=make([]string,0,len(removedRoutes)*2)
  for routeID:=range removedRoutes{stageApprovals=append(stageApprovals,"route:"+routeID)}
  for _,group:=range record.Desired.FailoverGroups{
   _,primaryRemoved:=removedRoutes[group.PrimaryRouteID]
   _,backupRemoved:=removedRoutes[group.BackupRouteID]
   if primaryRemoved||backupRemoved{stageApprovals=append(stageApprovals,"failover:"+group.ID)}
  }
  if _,stageErr:=m.applyContractLocked(ctx,nil,intermediate,stageApprovals);stageErr!=nil{
   return TransactionResult{},fmt.Errorf("drain routes before historical rollback: %w",stageErr)
  }
  current=cloneContract(m.contract)
 }else if atDrainedStage{
  // A previous attempt committed this exact drain. Continue from it
  // instead of rejecting it as a stale contract or draining twice.
  current=cloneContract(m.contract)
 }

 allowed:=make([]string,0)
 oldIDs:=make(map[string]struct{},len(record.Previous.Endpoints))
 for _,endpoint:=range record.Previous.Endpoints { oldIDs[endpoint.ID]=struct{}{} }
 for _,link:=range current.ManagedLinks{
  retained:=false
  for _,oldLink:=range record.Previous.ManagedLinks{if oldLink.ID==link.ID&&sameManagedLinkConfig(oldLink,link){retained=true;break}}
  if !retained{allowed=append(allowed,"link:"+link.ID)}
 }
 for _,address:=range current.ManagedAddresses{
  retained:=false
  for _,oldAddress:=range record.Previous.ManagedAddresses{if oldAddress.ID==address.ID&&sameManagedAddress(oldAddress,address){retained=true;break}}
  if !retained{allowed=append(allowed,"address:"+address.ID)}
 }
 for _,endpoint:=range current.Endpoints { if _,ok:=oldIDs[endpoint.ID];!ok { allowed=append(allowed,endpoint.ID) } }
 for _,route:=range current.ManagedRoutes {
  retained:=false
  for _,oldRoute:=range record.Previous.ManagedRoutes { if oldRoute.ID==route.ID { retained=true;break } }
  if !retained { allowed=append(allowed,"route:"+route.ID) }
 }
 for _,rule:=range current.ManagedRules {
  retained:=false
  for _,oldRule:=range record.Previous.ManagedRules { if oldRule.ID==rule.ID { retained=true;break } }
  if !retained { allowed=append(allowed,"rule:"+rule.ID) }
 }
 for _,dockerNetwork:=range current.ManagedDockerNetworks {
  var oldNetwork *ManagedDockerNetwork
  for i:=range record.Previous.ManagedDockerNetworks { if record.Previous.ManagedDockerNetworks[i].ID==dockerNetwork.ID { oldNetwork=&record.Previous.ManagedDockerNetworks[i];break } }
  if oldNetwork==nil||!sameManagedDockerNetworkSpec(*oldNetwork,dockerNetwork){allowed=append(allowed,"docker-network:"+dockerNetwork.ID)}
 }
 for _,attachment:=range current.ManagedDockerAttachments {
  var oldAttachment *ManagedDockerAttachment
  for i:=range record.Previous.ManagedDockerAttachments { if record.Previous.ManagedDockerAttachments[i].ID==attachment.ID { oldAttachment=&record.Previous.ManagedDockerAttachments[i];break } }
  if oldAttachment==nil||!sameManagedDockerAttachment(*oldAttachment,attachment){allowed=append(allowed,"docker-attachment:"+attachment.ID)}
 }
 for _,rule:=range current.ManagedFirewallRules{
  retained:=false
  for _,oldRule:=range record.Previous.ManagedFirewallRules{if oldRule.ID==rule.ID&&sameManagedFirewallRule(oldRule,rule){retained=true;break}}
  if !retained{allowed=append(allowed,"firewall:"+rule.ID)}
 }
 for _,rule:=range current.ManagedNATRules{
  retained:=false
  for i:=range record.Previous.ManagedNATRules{oldRule:=record.Previous.ManagedNATRules[i];if oldRule.ID==rule.ID&&sameManagedNATRule(oldRule,rule){retained=true;break}}
  if !retained{allowed=append(allowed,"nat:"+rule.ID)}
 }
 for _,rule:=range current.ManagedSNATRules{
  retained:=false
  for i:=range record.Previous.ManagedSNATRules{oldRule:=record.Previous.ManagedSNATRules[i];if oldRule.ID==rule.ID&&sameManagedSNATRule(oldRule,rule){retained=true;break}}
  if !retained{allowed=append(allowed,"snat:"+rule.ID)}
 }
 for _,dnsRecord:=range current.ManagedDNSRecords{
  var oldRecord *ManagedDNSRecord
  for i:=range record.Previous.ManagedDNSRecords{
   if record.Previous.ManagedDNSRecords[i].ID==dnsRecord.ID{
    oldRecord=&record.Previous.ManagedDNSRecords[i]
    break
   }
  }
  if oldRecord==nil||!sameManagedDNSRecord(*oldRecord,dnsRecord){
   allowed=append(allowed,"dns:"+dnsRecord.ID)
  }
 }
 if current.ManagedForwarding!=nil&&!sameManagedForwardingPolicy(current.ManagedForwarding,record.Previous.ManagedForwarding){
  allowed=append(allowed,"forwarding:policy")
 }
 for _,group:=range current.FailoverGroups{
  retained:=false
  for _,oldGroup:=range record.Previous.FailoverGroups{if oldGroup.ID==group.ID&&sameManagedFailoverConfig(oldGroup,group){retained=true;break}}
  if !retained{allowed=append(allowed,"failover:"+group.ID)}
 }
 rollbackTarget := cloneContract(record.Previous)
 rollbackTarget.Reservations = append([]Reservation(nil), current.Reservations...)
 topologyDocument, topologyApprovals, topologyErr := buildHistoricalFeatherProxyRollback(current, rollbackTarget)
 if topologyErr != nil { return TransactionResult{}, topologyErr }
 if topologyDocument != nil { rollbackTarget.FeatherProxyTopology = topologyDocument }
 allowed = append(allowed, topologyApprovals...)
 return m.applyContractLocked(ctx,nil,rollbackTarget,allowed)
}

// RepairInterruptedTransaction performs an explicitly requested mutating repair,
// then runs the ordinary read-only verification and protected-listener refresh.
func (m *Manager) RepairInterruptedTransaction(ctx context.Context,id string)(TransactionRecoveryStatus,error){
	if ctx==nil{ctx=context.Background()}
	if m==nil{return TransactionRecoveryStatus{},fmt.Errorf("network manager is unavailable")}
	var repairErr error
	func(){
		unlockAllocations,err:=LockAllocationMutationContext(ctx)
		if err!=nil{repairErr=err;return}
		defer unlockAllocations()
		if err:=waitForContextLock(ctx,m.mu.TryLock);err!=nil{repairErr=err;return}
		defer m.mu.Unlock()
		var record *TransactionRecord
		for i:=range m.recoveryPending{if m.recoveryPending[i].ID==id{snapshot:=m.recoveryPending[i];record=&snapshot;break}}
		if record==nil{repairErr=fmt.Errorf("%w: %q",ErrTransactionNotPendingRecovery,id);return}
		if m.coordinator==nil{repairErr=fmt.Errorf("network transaction coordinator is unavailable for repair");return}
		for _,plan:=range record.DriverPlans{
			for _,driver:=range m.coordinator.drivers{
				if driver.Name()!=plan.Driver{continue}
				if repairer,ok:=driver.(ContractRecoveryRepairer);ok{
					if err:=repairer.RepairRecoveryPlan(ctx,record.Previous,plan);err!=nil{repairErr=fmt.Errorf("repair driver %s: %w",driver.Name(),err);return}
				}
				break
			}
			if repairErr!=nil{return}
		}
	}()
	if repairErr!=nil{return TransactionRecoveryStatus{},repairErr}
	return m.VerifyInterruptedTransaction(ctx,id)
}

