package networkmanager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mythicalltd/featherwings/firewall/allocfw"
)

type FeatherProxyTopologyValidationError struct { Err error }
func (e *FeatherProxyTopologyValidationError) Error() string { return fmt.Sprintf("invalid FeatherProxy topology: %v", e.Err) }
func (e *FeatherProxyTopologyValidationError) Unwrap() error { return e.Err }

type FeatherProxyAgentError struct { Err error }
func (e *FeatherProxyAgentError) Error() string { return fmt.Sprintf("FeatherProxy agent request failed: %v", e.Err) }
func (e *FeatherProxyAgentError) Unwrap() error { return e.Err }

type FeatherProxyTopologyConflictError struct { Err error }
func (e *FeatherProxyTopologyConflictError) Error() string { return fmt.Sprintf("FeatherProxy topology conflict: %v", e.Err) }
func (e *FeatherProxyTopologyConflictError) Unwrap() error { return e.Err }

type FeatherProxyTopologyStaleError struct { Current, Desired uint64 }
func (e *FeatherProxyTopologyStaleError) Error() string { return fmt.Sprintf("FeatherProxy already has revision %d, newer than requested revision %d", e.Current, e.Desired) }
type FeatherProxyTopologyRebaseError struct { Current, Desired uint64 }
func (e *FeatherProxyTopologyRebaseError) Error() string { return fmt.Sprintf("FeatherProxy topology changed since the submitted revision; rebase required (live revision %d, requested revision %d)", e.Current, e.Desired) }

type FeatherProxyTopologyApplyError struct { Err error }
func (e *FeatherProxyTopologyApplyError) Error() string { return fmt.Sprintf("FeatherProxy topology transaction failed: %v", e.Err) }
func (e *FeatherProxyTopologyApplyError) Unwrap() error { return e.Err }

type Options struct {
	Inspector Inspector
	ProtectedPorts []Reservation
	AllocationFirewall *allocfw.Reconciler
	Allocations func() []AllocationBinding
	AllocationInventory func(context.Context) ([]AllocationBinding, error)
	Store ContractStore
	HistoryStore TransactionHistoryStore
	Drivers []Driver
}

// Manager coordinates host discovery, protected listener reservations and endpoint contracts.
// Host mutation is only possible through a fully transactional driver coordinator.
var allocationMutationMu sync.Mutex

// LockAllocationMutation coordinates allocation registration/configuration commits with network topology commits.
func LockAllocationMutation() func() {
	allocationMutationMu.Lock()
	return allocationMutationMu.Unlock
}

func waitForContextLock(ctx context.Context, tryLock func() bool) error {
	if ctx == nil { ctx = context.Background() }
	for {
		if err := ctx.Err(); err != nil { return err }
		if tryLock() { return nil }
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// LockAllocationMutationContext waits for allocation admission without outliving the request deadline.
func LockAllocationMutationContext(ctx context.Context) (func(), error) {
	if ctx == nil { ctx = context.Background() }
	if err := waitForContextLock(ctx, allocationMutationMu.TryLock); err != nil { return nil, err }
	return allocationMutationMu.Unlock, nil
}

type Manager struct {
	inspector Inspector
	protected []Reservation
	allocationFirewall *allocfw.Reconciler
	allocations func() []AllocationBinding
	allocationInventory func(context.Context) ([]AllocationBinding, error)
	store ContractStore
	historyStore TransactionHistoryStore
	mu sync.RWMutex
	contract Contract
	coordinator *Coordinator
	localNodeID string
	provisionalNodeID string
	persistencePending bool
	proxyBaselineUnavailable bool
	historyLoadErr error
	recoveryPending []TransactionRecord
	failoverMu sync.RWMutex
	failoverStatus map[string]FailoverStatus
}

func New(options Options) (*Manager, error) {
	inspector:=options.Inspector;if inspector==nil{inspector=NewCachedInspector(HostInspector(),defaultHostSnapshotCacheTTL)}
	protected:=append([]Reservation(nil),options.ProtectedPorts...)
	if err:=ValidateContract(Contract{Reservations:protected});err!=nil{return nil,fmt.Errorf("invalid protected port configuration: %w",err)}
	current:=Contract{Reservations:protected}
	persistMergedReservations := false
	var coordinator *Coordinator
	if len(options.Drivers)>0 {
		configuredCoordinator,err:=NewCoordinator(options.Drivers...)
		if err!=nil{return nil,fmt.Errorf("initialize network drivers: %w",err)}
		coordinator=configuredCoordinator
	}
	if options.Store!=nil {
		stored,err:=options.Store.Load(context.Background());if err!=nil{return nil,fmt.Errorf("load network contract: %w",err)}
		merged,err:=mergeProtectedReservations(stored.Reservations,protected);if err!=nil{return nil,err}
		current=cloneContract(stored)
		current.Reservations=merged
		if err:=cacheContractTopology(&stored);err!=nil{return nil,fmt.Errorf("validate stored FeatherProxy topology: %w",err)}
		if err:=cacheContractTopology(&current);err!=nil{return nil,fmt.Errorf("validate current FeatherProxy topology: %w",err)}
		if err:=ValidateContract(current);err!=nil{return nil,fmt.Errorf("stored network contract conflicts with current configuration: %w",err)}
		migrationPrevious := cloneContract(stored)
		customReservations := make([]Reservation, 0, len(stored.Reservations))
		for _, reservation := range stored.Reservations {
			if !isBuiltInWingsReservation(reservation) { customReservations = append(customReservations, reservation) }
		}
		migrationPrevious.Reservations = customReservations
		if err:=ValidateTransition(migrationPrevious,current,nil);err!=nil{return nil,fmt.Errorf("network contract migration is required: %w",err)}
		persistMergedReservations = !contractsPersistedEqual(Contract{Reservations: merged}, Contract{Reservations: stored.Reservations})
	}
	localNodeID := ""
	provisionalNodeID := ""
	var liveTopology []byte
	host, inspectErr := inspector.Inspect(context.Background())
	proxyBaselineUnavailable := inspectErr != nil && hasFeatherProxyDriver(options.Drivers)
	if len(current.FeatherProxyTopology) > 0 && (inspectErr != nil || host.FeatherProxy == nil || !host.FeatherProxy.Enabled || !host.FeatherProxy.Available) {
		proxyBaselineUnavailable = true
	}
	if inspectErr == nil && host.FeatherProxy != nil {
		localNodeID = strings.TrimSpace(host.FeatherProxy.NodeID)
		liveTopology = append([]byte(nil), host.FeatherProxy.Topology...)
		if host.FeatherProxy.Enabled && (!host.FeatherProxy.Available || (host.FeatherProxy.Revision > 0 && len(liveTopology) == 0)) {
			proxyBaselineUnavailable = true
		}
	}
	if localNodeID == "" {
		for _, raw := range [][]byte{current.FeatherProxyTopology, liveTopology} {
			if len(raw) == 0 { continue }
			topology, decodeErr := decodeFeatherProxyTopology(raw)
			if decodeErr == nil && len(topology.Peers) == 1 {
				provisionalNodeID = topology.Peers[0].ID
				break
			}
		}
	}
	reservationNodeID := localNodeID
	if reservationNodeID == "" { reservationNodeID = provisionalNodeID }

	// Keep the contract's explicit reservations/endpoints and add listeners from
	// both the persisted baseline and the live agent. The live topology is
	// authoritative for admission when a baseline is missing or a commit was
	// interrupted. If identity is unavailable, reserve all topology listeners
	// conservatively instead of preventing Wings from starting.
	baseContract := cloneContract(current)
	baseContract.FeatherProxyTopology = nil
	effective, err := EffectiveReservations(baseContract)
	if err != nil { return nil, fmt.Errorf("derive protected network listeners: %w", err) }
	seenProxyReservations := make(map[string]struct{})
	for _, raw := range [][]byte{current.FeatherProxyTopology, liveTopology} {
		if len(raw) == 0 { continue }
		proxyReservations, reservationErr := featherProxyReservationsForKnownNode(raw, reservationNodeID)
		if reservationErr != nil {
			proxyReservations, reservationErr = featherProxyReservationsForKnownNode(raw, "")
			if reservationErr != nil { proxyBaselineUnavailable = true; continue }
		}
		for _, reservation := range proxyReservations {
			key := fmt.Sprintf("%s|%s|%d|%s|%s", reservation.Name, reservation.Address, reservation.Port, reservation.Protocol, strings.Join(reservation.ResolvedAddresses, ","))
			if _, exists := seenProxyReservations[key]; exists { continue }
			seenProxyReservations[key] = struct{}{}
			effective = append(effective, reservation)
		}
	}
	effective, err = resolveReservationAddresses(context.Background(), effective)
	if err != nil { return nil, fmt.Errorf("resolve protected network listeners: %w", err) }
	if err := validateEffectiveReservationOverlaps(effective, reservationNodeID); err != nil { return nil, fmt.Errorf("resolved protected network listeners conflict: %w", err) }
	if persistMergedReservations && options.Store != nil { if err := options.Store.Save(context.Background(), current); err != nil { return nil, fmt.Errorf("persist protected network listeners: %w", err) } }
	var historyLoadErr error
	var recoveryPending []TransactionRecord
	if options.HistoryStore != nil {
		var records []TransactionRecord
		records,historyLoadErr=options.HistoryStore.Load(context.Background())
		if historyLoadErr==nil {
			for _,record:=range records{
				if record.Phase!="applying"&&record.Phase!="recovery_required"{continue}
				if record.Phase=="applying"&&contractsPersistedEqualIgnoringReservations(current,record.Desired){
					if verifyErr:=verifyTransactionDesiredState(context.Background(),coordinator,record);verifyErr==nil{
						record.Phase="committed"
						record.Result.Committed=true
						record.CompletedAt=time.Now().UTC()
						record.Error=""
						if err:=upsertTransactionRecord(context.Background(),options.HistoryStore,record);err!=nil{
							historyLoadErr=fmt.Errorf("complete interrupted committed transaction history: %w",err)
						}
						continue
					}else{
						record.Error=fmt.Sprintf("persisted desired contract is not confirmed by live drivers: %v",verifyErr)
					}
				}
				recoveryPending=append(recoveryPending,record)
			}
		}
	}
	return &Manager{inspector:inspector,protected:effective,allocationFirewall:options.AllocationFirewall,allocations:options.Allocations,allocationInventory:options.AllocationInventory,store:options.Store,historyStore:options.HistoryStore,historyLoadErr:historyLoadErr,recoveryPending:recoveryPending,contract:cloneContract(current),coordinator:coordinator,localNodeID:localNodeID,provisionalNodeID:provisionalNodeID,proxyBaselineUnavailable:proxyBaselineUnavailable},nil
}

func inspectFresh(inspector Inspector, ctx context.Context) (HostSnapshot, error) {
	if inspector == nil { return HostSnapshot{}, fmt.Errorf("network inspector is not initialized") }
	if fresh, ok := inspector.(interface { InspectFresh(context.Context) (HostSnapshot, error) }); ok {
		return fresh.InspectFresh(ctx)
	}
	return inspector.Inspect(ctx)
}

func (m *Manager) Status(ctx context.Context)(Status,error){
	if m==nil||m.inspector==nil{return Status{},fmt.Errorf("network manager is not initialized")}
	host,err:=m.inspector.Inspect(ctx);if err!=nil{return Status{},err}
	m.mu.RLock()
	contract:=cloneContract(m.contract)
	protected:=append([]Reservation(nil),m.protected...)
	var drivers []Driver
	if m.coordinator!=nil{drivers=append([]Driver(nil),m.coordinator.drivers...)}
	m.mu.RUnlock()
	status:=Status{Ready:true,DiscoveryReadOnly:true,ProtectedPorts:protected,Host:host,Contract:contract,Warnings:[]string{}}
	for _,driver:=range drivers{
		healthErr:=driver.HealthCheck(ctx,contract)
		driverStatus:=DriverHealthStatus{Driver:driver.Name(),Healthy:healthErr==nil}
		if healthErr!=nil{
			driverStatus.Error=healthErr.Error()
			status.Warnings=append(status.Warnings,fmt.Sprintf("managed network driver %s reports drift or is unavailable: %v",driver.Name(),healthErr))
		}
		status.DriverHealth=append(status.DriverHealth,driverStatus)
	}
	status.Warnings = append(status.Warnings, host.Warnings...)
	for _, reservation := range protected { if reservation.ResolutionWarning != "" { status.Warnings = append(status.Warnings, reservation.ResolutionWarning) } }
	m.mu.RLock()
	baselineUnavailable := m.proxyBaselineUnavailable
	persistencePending := m.persistencePending
	historyLoadErr := m.historyLoadErr
	recoveryPending := append([]TransactionRecord(nil),m.recoveryPending...)
	m.mu.RUnlock()
	if baselineUnavailable { status.Warnings = append(status.Warnings, "FeatherProxy listener baseline is unavailable; new allocation admission is deferred until a live topology can be loaded") }
	if persistencePending { status.Warnings = append(status.Warnings, "network contract persistence is pending; the last confirmed baseline will be retried before the next topology mutation") }
	if historyLoadErr != nil { status.Warnings = append(status.Warnings, "network transaction history is unavailable; transaction listing and rollback may be unavailable until the history file is repaired") }
	if len(recoveryPending)>0{
		for _,record:=range recoveryPending{
			status.RecoveryPending=append(status.RecoveryPending,TransactionRecoveryStatus{TransactionID:record.ID,Phase:record.Phase,StartedAt:record.StartedAt,Error:record.Error})
		}
		status.Warnings=append(status.Warnings,fmt.Sprintf("%d interrupted network transaction(s) require host-state verification before further mutations",len(recoveryPending)))
	}
	if len(host.Interfaces)==0{status.Warnings=append(status.Warnings,"no network interfaces were discovered")}
	status.AllocationConflicts, err = m.CheckAllocationConflictsContext(ctx)
	if err != nil { status.Warnings = append(status.Warnings, "server allocation inventory is incomplete: "+err.Error()) }
	if len(status.AllocationConflicts)>0{status.Warnings=append(status.Warnings,fmt.Sprintf("%d server allocation(s) conflict with protected infrastructure ports",len(status.AllocationConflicts)))}
	if m.allocationFirewall!=nil{firewallStatus:=m.allocationFirewall.Status(ctx);status.AllocationFirewall=&firewallStatus}
	status.FailoverGroups=m.FailoverStatuses()
	if len(contract.ManagedFirewallRules)>0||len(contract.ManagedNATRules)>0||len(contract.ManagedSNATRules)>0{
		if !host.Firewall.NftablesAvailable{
			status.Warnings=append(status.Warnings,"managed firewall/NAT rules are configured but nftables is unavailable")
		}
		if host.Firewall.UFWActive{
			status.Warnings=append(status.Warnings,"UFW is active; a Network Manager nftables accept rule cannot override a drop in another UFW chain")
		}
		if host.Firewall.FirewalldActive{
			status.Warnings=append(status.Warnings,"firewalld is active; a Network Manager nftables accept rule cannot override a drop in another firewalld chain")
		}
	}
	for _,rule:=range contract.ManagedNATRules{
		address,parseErr:=netip.ParseAddr(rule.TargetAddress)
		if parseErr!=nil{continue}
		if address.Is6(){
			if !host.Firewall.IPv6ForwardingKnown||!host.Firewall.IPv6Forwarding{status.Warnings=append(status.Warnings,"IPv6 DNAT is configured but kernel IPv6 forwarding is disabled or could not be inspected")}
		}else if !host.Firewall.IPv4ForwardingKnown||!host.Firewall.IPv4Forwarding{status.Warnings=append(status.Warnings,"IPv4 DNAT is configured but kernel IPv4 forwarding is disabled or could not be inspected")}
	}
	for _,rule:=range contract.ManagedSNATRules{
		family:=0
		for _,selector:=range []string{rule.Source,rule.Destination}{
			if selector==""{continue}
			prefix,parseErr:=netip.ParsePrefix(selector)
			if parseErr==nil{family=familyForAddr(prefix.Addr());break}
		}
		if family==6{
			if !host.Firewall.IPv6ForwardingKnown||!host.Firewall.IPv6Forwarding{status.Warnings=append(status.Warnings,"IPv6 SNAT is configured but kernel IPv6 forwarding is disabled or could not be inspected")}
		}else if family==4{
			if !host.Firewall.IPv4ForwardingKnown||!host.Firewall.IPv4Forwarding{status.Warnings=append(status.Warnings,"IPv4 SNAT is configured but kernel IPv4 forwarding is disabled or could not be inspected")}
		}
	}
	if status.Host.FeatherProxy != nil && status.Host.FeatherProxy.Enabled && status.Host.FeatherProxy.Available {
		if len(contract.FeatherProxyTopology) == 0 {
			if status.Host.FeatherProxy.Revision > 0 { status.Warnings = append(status.Warnings, "FeatherProxy has a live topology but no persisted Network Manager baseline; the first managed update will validate against the live agent") }
		} else if stored, decodeErr := topologyForContract(contract); decodeErr != nil {
			status.Warnings = append(status.Warnings, "persisted FeatherProxy topology is invalid")
		} else if live, liveErr := decodeFeatherProxyTopology(status.Host.FeatherProxy.Topology); liveErr != nil {
			status.Warnings = append(status.Warnings, "live FeatherProxy topology could not be validated")
		} else if !sameFeatherProxyTopology(stored, live) {
			status.Warnings = append(status.Warnings, fmt.Sprintf("FeatherProxy topology drift detected: stored revision %d, live revision %d", stored.Revision, live.Revision))
		}
	}
	if err:=ctx.Err();err!=nil{return Status{},err}
	return status,nil
}


 // PlanContract validates a desired contract and prepares every configured driver without mutating the host.
 // It performs the same admission checks needed before a transaction can be applied.
 func (m *Manager) PlanContract(ctx context.Context, desired Contract, allowedRemovals []string) (PreparedTransaction, error) {
 	if ctx == nil { ctx = context.Background() }
 	if m == nil { return PreparedTransaction{}, fmt.Errorf("network manager is not initialized") }
 	unlockAllocations, err := LockAllocationMutationContext(ctx)
 	if err != nil { return PreparedTransaction{}, err }
 	defer unlockAllocations()
 	if err := waitForContextLock(ctx, m.mu.TryLock); err != nil { return PreparedTransaction{}, err }
 	defer m.mu.Unlock()
 	if len(m.recoveryPending)>0{return PreparedTransaction{},fmt.Errorf("network transaction recovery is pending; verify transaction %q before planning new changes",m.recoveryPending[0].ID)}
 	if m.coordinator == nil || len(m.coordinator.drivers) == 0 { return PreparedTransaction{}, fmt.Errorf("a configured transactional network driver is required") }
 	previous := cloneContract(m.contract)
 	desired = cloneContract(desired)
 	desired.allowedRemovals = append([]string(nil), allowedRemovals...)
 	if err := cacheContractTopology(&previous); err != nil { return PreparedTransaction{}, fmt.Errorf("validate previous FeatherProxy topology: %w", err) }
 	if err := cacheContractTopology(&desired); err != nil { return PreparedTransaction{}, fmt.Errorf("validate desired FeatherProxy topology: %w", err) }
 	transaction, err := m.coordinator.Prepare(ctx, previous, desired, allowedRemovals)
 	if err != nil { return PreparedTransaction{}, err }
 	localNodeID := m.localNodeID
 	for _, plan := range transaction.DriverPlans {
 		if plan.featherProxyNodeID == "" { continue }
 		if localNodeID != "" && localNodeID != plan.featherProxyNodeID { return PreparedTransaction{}, fmt.Errorf("FeatherProxy inspector node ID %q does not match agent node ID %q", localNodeID, plan.featherProxyNodeID) }
 		localNodeID = plan.featherProxyNodeID
 	}
 	reservationNodeID:=localNodeID
 	if len(desired.FeatherProxyTopology)>0{topology,topologyErr:=topologyForContract(desired);if topologyErr!=nil{return PreparedTransaction{},topologyErr};if len(topology.Peers)==0&&len(allowedRemovals)>0{reservationNodeID=""}}
 	effective, err := EffectiveReservations(desired, reservationNodeID)
 	if err != nil { return PreparedTransaction{}, err }
 	effective = preserveLiveProxyReservations(m.protected,effective,len(desired.FeatherProxyTopology)==0&&len(allowedRemovals)==0)
 	effective = preserveReservationResolutions(m.protected, effective)
 	effective, err = resolveReservationAddresses(ctx, effective)
 	if err != nil { return PreparedTransaction{}, fmt.Errorf("resolve effective protected listeners: %w", err) }
 	if err:=validateContractProtectedListeners(desired,effective);err!=nil{return PreparedTransaction{},fmt.Errorf("validate firewall and NAT against confirmed protected listeners: %w",err)}
 	if err := validateEffectiveReservationOverlaps(effective, localNodeID); err != nil { return PreparedTransaction{}, fmt.Errorf("resolved protected listeners conflict: %w", err) }
 	previousByIdentity := make([]Reservation, 0, len(m.protected))
 	for _, reservation := range m.protected { previousByIdentity = append(previousByIdentity, reservation) }
 	newReservations := make([]Reservation, 0)
 	newProxyListeners := make([]Reservation, 0)
 	for _, reservation := range effective {
 		found := false
 		for _, old := range previousByIdentity { if sameReservation(old, reservation) { found = true; break } }
 		if !found {
 			newReservations = append(newReservations, reservation)
 			if reservation.Owner == "featherproxy" { newProxyListeners = append(newProxyListeners, reservation) }
 		}
 	}
 	if len(newReservations) > 0 && (m.allocations != nil || m.allocationInventory != nil) {
 		bindings, inventoryErr := m.allocationSnapshot(ctx)
 		if inventoryErr != nil { return PreparedTransaction{}, fmt.Errorf("inspect existing server allocation inventory before network mutation: %w", inventoryErr) }
 		if conflicts := FindAllocationConflicts(newReservations, bindings); len(conflicts) > 0 { return PreparedTransaction{}, fmt.Errorf("new protected listeners conflict with existing server allocations: %v", conflicts) }
 	}
 	if len(newProxyListeners) > 0 && m.inspector != nil {
 		host, inspectErr := inspectFresh(m.inspector, ctx)
 		if inspectErr != nil { return PreparedTransaction{}, fmt.Errorf("inspect host listeners before FeatherProxy update: %w", inspectErr) }
 		if !host.ListenerInventoryComplete { return PreparedTransaction{}, fmt.Errorf("host listener inventory is incomplete; refusing to plan FeatherProxy listener changes") }
 		var previousProxy []Reservation
 		for _, reservation := range m.protected { if reservation.Owner == "featherproxy" { previousProxy = append(previousProxy, reservation) } }
 		if conflicts := FindListenerConflicts(newProxyListeners, host.Listeners, previousProxy); len(conflicts) > 0 { return PreparedTransaction{}, fmt.Errorf("new FeatherProxy listeners are already bound by unmanaged host services: %v", conflicts) }
 	}
 	return transaction, nil
 }

func (m *Manager) CurrentContract() Contract {
	if m==nil{return Contract{}}
	m.mu.RLock();defer m.mu.RUnlock();return cloneContract(m.contract)
}

// CheckAllocationBindings checks one proposed server configuration before it is registered.
func (m *Manager) CheckAllocationBindings(bindings []AllocationBinding) []PortConflict {
	if m == nil { return []PortConflict{} }
	m.mu.RLock()
	protected := append([]Reservation(nil), m.protected...)
	unavailable := m.proxyBaselineUnavailable
	m.mu.RUnlock()
	if unavailable { return unavailableAllocationConflicts(bindings) }
	return FindAllocationConflicts(protected, bindings)
}

// CheckAllocationChanges blocks only conflicts newly introduced by an allocation update.
func (m *Manager) CheckAllocationChanges(current, proposed []AllocationBinding) []PortConflict {
	if m == nil { return []PortConflict{} }
	m.mu.RLock()
	protected := append([]Reservation(nil), m.protected...)
	unavailable := m.proxyBaselineUnavailable
	m.mu.RUnlock()
	if unavailable {
		known := make(map[string]struct{}, len(current))
		for _, binding := range current { known[allocationBindingKey(binding)] = struct{}{} }
		added := make([]AllocationBinding, 0)
		for _, binding := range proposed { if _, exists := known[allocationBindingKey(binding)]; !exists { added = append(added, binding) } }
		return unavailableAllocationConflicts(added)
	}
	return FindNewAllocationConflicts(protected, current, proposed)
}

func (m *Manager) allocationSnapshot(ctx context.Context) ([]AllocationBinding, error) {
	if m==nil{return []AllocationBinding{},nil};if m.allocationInventory!=nil{return m.allocationInventory(ctx)};if m.allocations!=nil{return m.allocations(),nil};return []AllocationBinding{},nil
}
func (m *Manager) CheckAllocationConflictsContext(ctx context.Context) ([]PortConflict,error) {
	if m==nil{return []PortConflict{},nil};bindings,err:=m.allocationSnapshot(ctx);if err!=nil{return nil,err}
	m.mu.RLock();protected:=append([]Reservation(nil),m.protected...);unavailable:=m.proxyBaselineUnavailable;m.mu.RUnlock()
	if unavailable{return unavailableAllocationConflicts(bindings),nil};return FindAllocationConflicts(protected,bindings),nil
}
func (m *Manager) CheckAllocationConflicts() []PortConflict {
	conflicts,err:=m.CheckAllocationConflictsContext(context.Background());if err!=nil{return unavailableAllocationConflicts(nil)};return conflicts
}

// ApplyContract requires transactional drivers; contract persistence happens only after every driver passes health checks.
func preserveLiveProxyReservations(existing,effective []Reservation,preserve bool)[]Reservation{
	if !preserve{return effective}
	out:=append([]Reservation(nil),effective...)
	for _,old:=range existing{if old.Owner!="featherproxy"{continue};found:=false;for _,current:=range out{if sameReservation(old,current){found=true;break}};if !found{out=append(out,old)}}
	return out
}

func (m *Manager) ApplyContract(ctx context.Context, coordinator *Coordinator, desired Contract, allowedRemovals []string) (TransactionResult, error) {
	if ctx == nil { ctx = context.Background() }
	if m == nil { return TransactionResult{}, fmt.Errorf("network manager is not initialized") }
	unlockAllocations, err := LockAllocationMutationContext(ctx)
	if err != nil { return TransactionResult{}, err }
	defer unlockAllocations()
	if err := waitForContextLock(ctx, m.mu.TryLock); err != nil { return TransactionResult{}, err }
	defer m.mu.Unlock()
	return m.applyContractLocked(ctx, coordinator, desired, allowedRemovals)
}

func (m *Manager) applyContractLocked(ctx context.Context, coordinator *Coordinator, desired Contract, allowedRemovals []string) (TransactionResult, error) {
	if m == nil { return TransactionResult{}, fmt.Errorf("network manager is not initialized") }
	if len(m.recoveryPending)>0{return TransactionResult{},fmt.Errorf("network transaction recovery is pending; verify transaction %q before applying changes",m.recoveryPending[0].ID)}
	if coordinator==nil { coordinator=m.coordinator }
	if coordinator==nil||len(coordinator.drivers)==0{return TransactionResult{},fmt.Errorf("a configured transactional network driver is required")}
	if m.persistencePending && m.store != nil {
		if err := m.store.Save(ctx, m.contract); err != nil { return TransactionResult{}, fmt.Errorf("persist previously confirmed rollback baseline before mutation: %w", err) }
		m.persistencePending = false
	}
	previous:=cloneContract(m.contract)
	desired.allowedRemovals = append([]string(nil), allowedRemovals...)
	if err := cacheContractTopology(&previous); err != nil { return TransactionResult{}, fmt.Errorf("validate previous FeatherProxy topology: %w", err) }
	if err := cacheContractTopology(&desired); err != nil { return TransactionResult{}, fmt.Errorf("validate desired FeatherProxy topology: %w", err) }
	localNodeID := m.localNodeID
	identityConfirmed := localNodeID != ""
	var liveTopology []byte
	if len(desired.FeatherProxyTopology) > 0 && !identityConfirmed {
		host, inspectErr := inspectFresh(m.inspector, ctx)
		if inspectErr == nil && host.FeatherProxy != nil {
			localNodeID = strings.TrimSpace(host.FeatherProxy.NodeID)
			liveTopology = append([]byte(nil), host.FeatherProxy.Topology...)
			identityConfirmed = localNodeID != ""
		}
		if localNodeID == "" { localNodeID = m.provisionalNodeID }
		if localNodeID == "" { topology,decodeErr:=topologyForContract(desired);if decodeErr!=nil{return TransactionResult{},decodeErr};if len(topology.Peers)==1{localNodeID=topology.Peers[0].ID} }
	}
	startedAt := time.Now().UTC()
	transaction,err:=coordinator.Prepare(ctx,previous,desired,allowedRemovals);if err!=nil{return TransactionResult{},err}
	for _, plan := range transaction.DriverPlans {
		if plan.featherProxyNodeID == "" { continue }
		if localNodeID != "" && localNodeID != plan.featherProxyNodeID { return TransactionResult{}, fmt.Errorf("FeatherProxy inspector node ID %q does not match agent node ID %q", localNodeID, plan.featherProxyNodeID) }
		localNodeID = plan.featherProxyNodeID
		identityConfirmed = true
	}
	if len(desired.FeatherProxyTopology)>0&&localNodeID==""{return TransactionResult{},fmt.Errorf("cannot determine this node's FeatherProxy identity for a multi-node topology")}
	reservationNodeID:=localNodeID
	if len(desired.FeatherProxyTopology)>0{topology,topologyErr:=topologyForContract(desired);if topologyErr!=nil{return TransactionResult{},topologyErr};if len(topology.Peers)==0&&len(allowedRemovals)>0{reservationNodeID=""}}
	effective,err:=EffectiveReservations(desired, reservationNodeID);if err!=nil{return TransactionResult{},err}
	effective=preserveLiveProxyReservations(m.protected,effective,len(desired.FeatherProxyTopology)==0&&len(allowedRemovals)==0)
	effective=preserveReservationResolutions(m.protected,effective)
	effective,err=resolveReservationAddresses(ctx,effective);if err!=nil{return TransactionResult{},fmt.Errorf("resolve effective protected listeners: %w",err)}
	if err:=validateContractProtectedListeners(desired,effective);err!=nil{return TransactionResult{},fmt.Errorf("validate firewall and NAT against confirmed protected listeners: %w",err)}
	if err:=validateEffectiveReservationOverlaps(effective, localNodeID);err!=nil{return TransactionResult{},fmt.Errorf("resolved protected listeners conflict: %w",err)}
	previousByName:=make(map[string][]Reservation,len(m.protected))
	proxyScopeKnownFromManager := m.localNodeID != "" || (m.provisionalNodeID != "" && !identityConfirmed)
	for _,reservation:=range m.protected {
		if reservation.Owner != "featherproxy" || proxyScopeKnownFromManager {
			previousByName[reservation.Name]=append(previousByName[reservation.Name],reservation)
		}
	}
	if !proxyScopeKnownFromManager {
		previousTopology := previous.FeatherProxyTopology
		if len(previousTopology) == 0 { previousTopology = liveTopology }
		if len(previousTopology) > 0 {
			var previousProxyReservations []Reservation
			var previousProxyErr error
			if len(previous.FeatherProxyTopology) > 0 {
				var previousTopologySnapshot featherProxyTopology
				previousTopologySnapshot, previousProxyErr = topologyForContract(previous)
				if previousProxyErr == nil { previousProxyReservations, previousProxyErr = featherProxyReservationsForKnownTopology(previousTopologySnapshot, localNodeID) }
			} else {
				previousProxyReservations, previousProxyErr = featherProxyReservationsForKnownNode(previousTopology, localNodeID)
			}
			if previousProxyErr != nil { return TransactionResult{}, previousProxyErr }
			for _, reservation := range previousProxyReservations { previousByName[reservation.Name] = append(previousByName[reservation.Name], reservation) }
		}
	}
	newReservations:=make([]Reservation,0)
	newProxyListeners:=make([]Reservation,0)
	for _,reservation:=range effective{
		alreadyProtected:=false
		for _,previousReservation:=range previousByName[reservation.Name] { if sameReservation(previousReservation,reservation) { alreadyProtected=true; break } }
		if !alreadyProtected{
			newReservations=append(newReservations,reservation)
			if reservation.Owner=="featherproxy"{newProxyListeners=append(newProxyListeners,reservation)}
		}
	}
	if m.allocations!=nil||m.allocationInventory!=nil {
		bindings,inventoryErr:=m.allocationSnapshot(ctx);if inventoryErr!=nil{return TransactionResult{},fmt.Errorf("inspect existing server allocation inventory before topology mutation: %w",inventoryErr)}
		if conflicts:=FindAllocationConflicts(newReservations,bindings);len(conflicts)>0{return TransactionResult{},fmt.Errorf("new public listeners conflict with existing server allocations: %v",conflicts)}
	}
	if len(newProxyListeners)>0 && m.inspector!=nil {
		host,inspectErr:=inspectFresh(m.inspector,ctx);if inspectErr!=nil{return TransactionResult{},fmt.Errorf("inspect host listeners before FeatherProxy update: %w",inspectErr)}
		if !host.ListenerInventoryComplete{return TransactionResult{},fmt.Errorf("host listener inventory is incomplete; refusing to mutate FeatherProxy topology")}
		var knownProxyReservations []Reservation
			var knownErr error
			if len(previous.FeatherProxyTopology) > 0 {
				var previousTopologySnapshot featherProxyTopology
				previousTopologySnapshot, knownErr = topologyForContract(previous)
				if knownErr == nil { knownProxyReservations, knownErr = featherProxyReservationsForKnownTopology(previousTopologySnapshot, localNodeID) }
			} else if host.FeatherProxy != nil && len(host.FeatherProxy.Topology) > 0 {
				knownProxyReservations, knownErr = featherProxyReservationsForKnownNode(host.FeatherProxy.Topology, localNodeID)
				if knownErr != nil { return TransactionResult{}, fmt.Errorf("read existing FeatherProxy listeners: %w", knownErr) }
			}
			if knownErr!=nil{return TransactionResult{},knownErr}
			if conflicts:=FindListenerConflicts(newProxyListeners,host.Listeners,knownProxyReservations);len(conflicts)>0{return TransactionResult{},fmt.Errorf("new FeatherProxy listeners are already bound by unmanaged host services: %v",conflicts)}
	}
	if m.historyStore!=nil{
		pendingRecord:=TransactionRecord{
			ID:transaction.ID,
			Phase:"applying",
			StartedAt:startedAt,
			Previous:cloneContract(previous),
			Desired:cloneContract(desired),
			DriverPlans:cloneDriverPlans(transaction.DriverPlans),
			Result:TransactionResult{TransactionID:transaction.ID,AppliedDrivers:[]string{},RolledBackDrivers:[]string{},RollbackErrors:[]string{}},
		}
		if err:=m.appendTransactionRecord(ctx,pendingRecord);err!=nil{
			return TransactionResult{TransactionID:transaction.ID},fmt.Errorf("persist in-flight transaction journal before mutation: %w",err)
		}
	}
	result,err:=coordinator.ExecuteAndCommit(ctx,transaction,func(commitCtx context.Context)error{
		if m.store!=nil{if err:=m.store.Save(commitCtx,desired);err!=nil{return fmt.Errorf("persist committed network contract: %w",err)}}
		m.contract=cloneContract(desired);m.protected=append([]Reservation(nil),effective...)
		if len(desired.FeatherProxyTopology)>0&&identityConfirmed{m.proxyBaselineUnavailable=false}
		if identityConfirmed{m.localNodeID=localNodeID;m.provisionalNodeID=""}else if localNodeID!=""&&m.provisionalNodeID==""{m.provisionalNodeID=localNodeID}
		return nil
	})
	if err != nil {
		var publishedSaveErr *ContractStoreSaveError
		if errors.As(err, &publishedSaveErr) && publishedSaveErr.Published {
			// The rename published the attempted contract even though directory durability
			// was not confirmed. Restore the last confirmed baseline independently of the
			// request deadline; rollback verification may still fail below.
			m.contract = cloneContract(previous)
			if m.store != nil {
				if restoreErr := m.store.Save(context.WithoutCancel(ctx), previous); restoreErr != nil {
					m.persistencePending = true
					err = fmt.Errorf("%w; restore previously confirmed network contract: %v", err, restoreErr)
				} else {
					m.persistencePending = false
				}
			}
		}
	}
	if err != nil && len(result.RollbackErrors) == 0 && len(result.AppliedDrivers) > 0 {
		recovered := cloneContract(previous)
		recoveryOK := true
		for _, driver := range coordinator.drivers {
			if recovery, ok := driver.(ContractRecovery); ok {
				var recoveryErr error
				recovered, recoveryErr = recovery.RecoverContract(context.WithoutCancel(ctx), recovered, transaction.DriverPlans)
				if recoveryErr != nil { m.proxyBaselineUnavailable = true; err = fmt.Errorf("%w; reconcile persisted state after rollback: %v", err, recoveryErr); recoveryOK = false; break }
			}
		}
		if recoveryOK {
			if effectiveRecovered, effectiveErr := EffectiveReservations(recovered, localNodeID); effectiveErr != nil {
				m.proxyBaselineUnavailable = true
				err = fmt.Errorf("%w; restored contract has invalid protected listeners: %v", err, effectiveErr)
			} else if effectiveRecovered, effectiveErr = resolveReservationAddresses(context.WithoutCancel(ctx), preserveReservationResolutions(m.protected,effectiveRecovered)); effectiveErr != nil {
				m.proxyBaselineUnavailable = true
				err = fmt.Errorf("%w; restored contract listeners could not be resolved: %v", err, effectiveErr)
			} else if effectiveErr = validateEffectiveReservationOverlaps(effectiveRecovered, localNodeID); effectiveErr != nil {
				m.proxyBaselineUnavailable = true
				err = fmt.Errorf("%w; restored contract listeners overlap: %v", err, effectiveErr)
			} else {
				// The driver has confirmed this baseline even if storage is temporarily unavailable.
				// Keep it in memory and retry persistence before the next mutation.
				m.contract = cloneContract(recovered)
				m.protected = effectiveRecovered
				if m.store != nil {
					if saveErr := m.store.Save(context.WithoutCancel(ctx), recovered); saveErr != nil {
						m.persistencePending = true
						err = fmt.Errorf("%w; persist restored contract (will retry before next mutation): %v", err, saveErr)
					} else { m.persistencePending = false }
				}
			}
		}
	}
	if err != nil && len(result.RollbackErrors) > 0 && len(desired.FeatherProxyTopology) > 0 {
		// A failed rollback leaves the live listener set uncertain. Fail closed:
		// protect both the requested topology and any topology still reported by
		// the agent until a later successful transaction establishes a baseline.
		uncertain := make([]Reservation, 0)
		requested, requestedErr := FeatherProxyReservations(desired.FeatherProxyTopology, localNodeID)
		if requestedErr != nil && localNodeID != "" {
			requested, requestedErr = FeatherProxyReservations(desired.FeatherProxyTopology)
		}
		if requestedErr == nil { uncertain = append(uncertain, requested...) }
		if m.inspector != nil {
			if host, inspectErr := inspectFresh(m.inspector, context.WithoutCancel(ctx)); inspectErr == nil && host.FeatherProxy != nil && len(host.FeatherProxy.Topology) > 0 {
				live, liveErr := FeatherProxyReservations(host.FeatherProxy.Topology, localNodeID)
				if liveErr != nil && localNodeID != "" { live, liveErr = FeatherProxyReservations(host.FeatherProxy.Topology) }
				if liveErr == nil { uncertain = append(uncertain, live...) }
			}
		}
		m.protected = appendUniqueReservations(m.protected, uncertain)
		m.proxyBaselineUnavailable = true
	}
	if result.TransactionID == "" { result.TransactionID = transaction.ID }
	phase:="committed"
	if !result.Committed{
		phase="rolled_back"
		if len(result.RollbackErrors)>0{phase="recovery_required"}
	}
	record := TransactionRecord{ID:transaction.ID,Phase:phase,StartedAt:startedAt,CompletedAt:time.Now().UTC(),Previous:cloneContract(previous),Desired:cloneContract(desired),DriverPlans:cloneDriverPlans(transaction.DriverPlans),Result:result}
	if err != nil { record.Error = err.Error() }
	if historyErr := m.appendTransactionRecord(context.WithoutCancel(ctx), record); historyErr != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("transaction history could not be persisted: %v", historyErr))
		if err != nil { err = fmt.Errorf("%w; persist transaction history: %v", err, historyErr) }
		if m.historyStore!=nil{
			pending:=record
			if phase!="recovery_required"{pending.Phase="applying"}
			pending.Result.Committed=false
			m.recoveryPending=append(m.recoveryPending,pending)
		}
	} else if phase=="recovery_required" {
		m.recoveryPending=append(m.recoveryPending,record)
	}
	return result,err
}

// ApplyFeatherProxyTopology applies the topology document produced by the Panel through the configured transactional driver.
func (m *Manager) ApplyFeatherProxyTopology(ctx context.Context, topology []byte, approvedRemovals ...[]string) (TransactionResult, error) {
	if ctx == nil { ctx = context.Background() }
	if m == nil { return TransactionResult{}, fmt.Errorf("network manager is not initialized") }
	unlockAllocations, lockErr := LockAllocationMutationContext(ctx)
	if lockErr != nil { return TransactionResult{}, lockErr }
	defer unlockAllocations()
	if lockErr := waitForContextLock(ctx, m.mu.TryLock); lockErr != nil { return TransactionResult{}, lockErr }
	defer m.mu.Unlock()
	desired := cloneContract(m.contract)
	desired.FeatherProxyTopology = append([]byte(nil), topology...)
	if len(desired.FeatherProxyTopology) == 0 { return TransactionResult{}, &FeatherProxyTopologyValidationError{Err: fmt.Errorf("FeatherProxy topology is empty")} }
	if err := cacheContractTopology(&desired); err != nil { return TransactionResult{}, &FeatherProxyTopologyValidationError{Err: err} }
	var approvals []string
	if len(approvedRemovals) > 0 { approvals = approvedRemovals[0] }
	result, err := m.applyContractLocked(ctx, nil, desired, approvals)
	if err == nil {
		if committed, decodeErr := decodeFeatherProxyTopology(desired.FeatherProxyTopology); decodeErr == nil {
			result.Revision = committed.Revision
		}
	}
	var agentErr *FeatherProxyAgentError
	var staleErr *FeatherProxyTopologyStaleError
	if err != nil && (len(result.AppliedDrivers) > 0 || errors.As(err, &agentErr)) { return result, &FeatherProxyTopologyApplyError{Err: err} }
	var rebaseErr *FeatherProxyTopologyRebaseError
	if err != nil && !errors.As(err, &staleErr) && !errors.As(err, &rebaseErr) { return result, &FeatherProxyTopologyConflictError{Err: err} }
	return result, err
}

// Monitor periodically inspects host and agent state, refreshing the in-memory
// listener admission snapshot without reconciling host routes, tunnels or firewall policy.
func (m *Manager) markProxyBaselineUnavailable() {
	if m == nil { return }
	m.mu.Lock()
	m.proxyBaselineUnavailable = true
	m.mu.Unlock()
}

// refreshProxyProtection replaces the listener snapshot only after the live
// agent topology has been read and validated under allocation admission.
func (m *Manager) refreshProxyProtection(ctx context.Context, host HostSnapshot) error {
	if m == nil { return fmt.Errorf("network manager is not initialized") }
	if host.FeatherProxy == nil || !host.FeatherProxy.Enabled {
		m.mu.RLock()
		hasProxy := false
		for _, reservation := range m.protected { if reservation.Owner == "featherproxy" { hasProxy = true; break } }
		m.mu.RUnlock()
		if hasProxy { m.markProxyBaselineUnavailable(); return fmt.Errorf("FeatherProxy listener baseline cannot be refreshed while the agent is unavailable") }
		m.mu.Lock(); m.proxyBaselineUnavailable = false; m.mu.Unlock()
		return nil
	}
	if !host.FeatherProxy.Available || (host.FeatherProxy.Revision > 0 && len(host.FeatherProxy.Topology) == 0) {
		m.markProxyBaselineUnavailable()
		return fmt.Errorf("FeatherProxy agent is unavailable or its topology inventory is incomplete")
	}
	unlockAllocations, err := LockAllocationMutationContext(ctx)
	if err != nil { return err }
	defer unlockAllocations()
	if err := waitForContextLock(ctx, m.mu.TryLock); err != nil { return err }
	defer m.mu.Unlock()
	freshHost, freshErr := inspectFresh(m.inspector, ctx)
	if freshErr != nil { m.proxyBaselineUnavailable = true; return fmt.Errorf("refresh host inventory under allocation admission: %w", freshErr) }
	if freshHost.FeatherProxy == nil || !freshHost.FeatherProxy.Enabled || !freshHost.FeatherProxy.Available || ((freshHost.FeatherProxy.Revision > 0 || len(m.contract.FeatherProxyTopology) > 0) && len(freshHost.FeatherProxy.Topology) == 0) {
		m.proxyBaselineUnavailable = true
		return fmt.Errorf("FeatherProxy agent became unavailable while refreshing listener protection")
	}
	host = freshHost
	base := cloneContract(m.contract)
	live := cloneContract(base)
	live.FeatherProxyTopology = append([]byte(nil), host.FeatherProxy.Topology...)
	nodeID:=strings.TrimSpace(host.FeatherProxy.NodeID)
	if nodeID==""{nodeID=m.localNodeID;if nodeID==""{nodeID=m.provisionalNodeID}}
	knownTopology:=host.FeatherProxy.Topology
	if len(knownTopology)==0{knownTopology=base.FeatherProxyTopology}
	if nodeID==""&&len(knownTopology)>0{
		topology,decodeErr:=decodeFeatherProxyTopology(knownTopology)
		if decodeErr!=nil{m.proxyBaselineUnavailable=true;return decodeErr}
		if len(topology.Peers)==1{nodeID=topology.Peers[0].ID}else if len(topology.Peers)>1{m.proxyBaselineUnavailable=true;return fmt.Errorf("cannot scope historical FeatherProxy reservations without a confirmed local node identity")}
	}
	baseWithoutProxy:=cloneContract(base);baseWithoutProxy.FeatherProxyTopology=nil
	reservations,baseErr:=EffectiveReservations(baseWithoutProxy)
	if baseErr!=nil{m.proxyBaselineUnavailable=true;return fmt.Errorf("derive persisted explicit reservations: %w",baseErr)}
	if len(base.FeatherProxyTopology)>0{
		persistedProxy,persistedErr:=featherProxyReservationsForKnownNode(base.FeatherProxyTopology,nodeID)
		if persistedErr!=nil{m.proxyBaselineUnavailable=true;return fmt.Errorf("derive persisted local FeatherProxy reservations: %w",persistedErr)}
		reservations=appendUniqueReservations(reservations,persistedProxy)
	}
	liveWithoutProxy:=cloneContract(live);liveWithoutProxy.FeatherProxyTopology=nil
	current,currentErr:=EffectiveReservations(liveWithoutProxy)
	if currentErr!=nil{m.proxyBaselineUnavailable=true;return fmt.Errorf("derive live explicit reservations: %w",currentErr)}
	var currentProxy []Reservation
	if len(host.FeatherProxy.Topology)>0{
		proxyReservations,proxyErr:=featherProxyReservationsForKnownNode(host.FeatherProxy.Topology,nodeID)
		if proxyErr!=nil{m.proxyBaselineUnavailable=true;return fmt.Errorf("derive live local FeatherProxy reservations: %w",proxyErr)}
		currentProxy=proxyReservations
	}
	current=appendUniqueReservations(current,currentProxy)

	reservations = appendUniqueReservations(reservations, current)
	reservations = preserveReservationResolutions(m.protected, reservations)
	reservations, err = resolveReservationAddresses(ctx, reservations)
	if err != nil { m.proxyBaselineUnavailable = true; return fmt.Errorf("resolve live protected listeners: %w", err) }
	if err := validateEffectiveReservationOverlaps(reservations, nodeID); err != nil { m.proxyBaselineUnavailable = true; return fmt.Errorf("validate refreshed protected listeners: %w", err) }

	m.protected = reservations
	m.localNodeID = nodeID
	m.provisionalNodeID = ""
	if nodeID == "" {
		if topology, decodeErr := decodeFeatherProxyTopology(host.FeatherProxy.Topology); decodeErr == nil && len(topology.Peers) == 1 { m.provisionalNodeID = topology.Peers[0].ID }
	}
	m.proxyBaselineUnavailable = false
	return nil
}

// Monitor periodically inspects host and agent state, reporting only material changes.
// It refreshes confirmed listener protection under the allocation mutation lock.
// refreshProtectedAfterRecoveryLocked rebuilds admission protection only after every driver
// has confirmed the recovered baseline. The caller holds m.mu and allocation admission.
func effectiveReservationsForRecovery(contract Contract,nodeID string)([]Reservation,error){
	if len(contract.FeatherProxyTopology)>0{
		topology,err:=topologyForContract(contract)
		if err!=nil{return nil,err}
		switch len(topology.Peers){
		case 0:
			nodeID=""
		case 1:
			if nodeID==""{nodeID=topology.Peers[0].ID}
		default:
			if nodeID==""{return nil,fmt.Errorf("cannot derive local FeatherProxy reservations without a confirmed node identity")}
		}
	}
	return EffectiveReservations(contract,nodeID)
}

func (m *Manager) refreshProtectedAfterRecoveryLocked(ctx context.Context,recovered Contract)error{
	hasProxy:=m.proxyBaselineUnavailable||len(recovered.FeatherProxyTopology)>0
	for _,reservation:=range m.protected{if reservation.Owner=="featherproxy"{hasProxy=true;break}}
	if !hasProxy{
		effective,err:=EffectiveReservations(recovered)
		if err!=nil{return err}
		effective=preserveReservationResolutions(m.protected,effective)
		effective,err=resolveReservationAddresses(ctx,effective)
		if err!=nil{return err}
		m.protected=effective
		return nil
	}
	host,err:=inspectFresh(m.inspector,ctx)
	if err!=nil{m.proxyBaselineUnavailable=true;return fmt.Errorf("refresh protected listeners after recovery: %w",err)}
	if host.FeatherProxy==nil||!host.FeatherProxy.Enabled||!host.FeatherProxy.Available{
		m.proxyBaselineUnavailable=true
		return fmt.Errorf("FeatherProxy listener baseline is unavailable after recovery")
	}
	if (host.FeatherProxy.Revision>0||len(recovered.FeatherProxyTopology)>0)&&len(host.FeatherProxy.Topology)==0{
		m.proxyBaselineUnavailable=true
		return fmt.Errorf("FeatherProxy topology inventory is incomplete after recovery")
	}
	contract:=cloneContract(recovered)
	if len(contract.FeatherProxyTopology)==0{contract.FeatherProxyTopology=append([]byte(nil),host.FeatherProxy.Topology...)}
	nodeID:=strings.TrimSpace(host.FeatherProxy.NodeID)
	if nodeID==""{nodeID=m.localNodeID;if nodeID==""{nodeID=m.provisionalNodeID}}
	effective,err:=effectiveReservationsForRecovery(contract,nodeID)
	if err!=nil{m.proxyBaselineUnavailable=true;return fmt.Errorf("derive protected listeners after recovery: %w",err)}
	effective=preserveReservationResolutions(m.protected,effective)
	effective,err=resolveReservationAddresses(ctx,effective)
	if err!=nil{m.proxyBaselineUnavailable=true;return fmt.Errorf("resolve protected listeners after recovery: %w",err)}
	if err:=validateEffectiveReservationOverlaps(effective,nodeID);err!=nil{m.proxyBaselineUnavailable=true;return fmt.Errorf("validate protected listeners after recovery: %w",err)}
	m.protected=effective
	if nodeID!=""{m.localNodeID=nodeID;m.provisionalNodeID=""}
	m.proxyBaselineUnavailable=false
	return nil
}

func (m *Manager) Monitor(ctx context.Context, interval time.Duration, onChange func(Status, error)) {
	if interval <= 0 { interval = 30 * time.Second }
	var previous string
	inspect := func() {
		inspectCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		status, err := m.Status(inspectCtx)
		if err != nil {
			cancel()
			m.markProxyBaselineUnavailable()
			signature := "error:" + err.Error()
			if signature != previous { if onChange != nil { onChange(Status{}, err) }; previous = signature }
			return
		}
		refreshErr := m.refreshProxyProtection(inspectCtx, status.Host)
		if refreshErr != nil {
			m.markProxyBaselineUnavailable()
			status.Warnings = append(status.Warnings, "FeatherProxy listener protection refresh failed: "+refreshErr.Error())
		}
		m.mu.RLock()
		status.ProtectedPorts = append([]Reservation(nil), m.protected...)
		status.Contract = cloneContract(m.contract)
		baselineUnavailable := m.proxyBaselineUnavailable
		m.mu.RUnlock()
		baselineWarning := "FeatherProxy listener baseline is unavailable; new allocation admission is deferred until a live topology can be loaded"
		filteredWarnings := status.Warnings[:0]
		for _, warning := range status.Warnings { if warning != baselineWarning { filteredWarnings = append(filteredWarnings, warning) } }
		status.Warnings = filteredWarnings
		status.AllocationConflicts, err = m.CheckAllocationConflictsContext(inspectCtx)
		if err != nil { status.Warnings = append(status.Warnings, "server allocation inventory is incomplete: "+err.Error()) }
		if baselineUnavailable { status.Warnings = append(status.Warnings, baselineWarning) }
		status.Host.CapturedAt = time.Time{}
		if status.AllocationFirewall != nil { status.AllocationFirewall.LastReconcileAt = nil; status.AllocationFirewall.LastChangeAt = nil }
		encoded, marshalErr := json.Marshal(status)
		if marshalErr != nil { return }
		digest := sha256.Sum256(encoded)
		signature := hex.EncodeToString(digest[:])
		if signature != previous { if onChange != nil { onChange(status, nil) }; previous = signature }
	}
	inspect()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for { select { case <-ctx.Done(): return; case <-ticker.C: inspect() } }
}

func (m *Manager) ReconcileAllocationFirewall(ctx context.Context,dryRun bool)(allocfw.Plan,error){
	if m==nil||m.allocationFirewall==nil{return allocfw.Plan{},fmt.Errorf("allocation firewall is not initialized")}
	return m.allocationFirewall.Reconcile(ctx,dryRun)
}

var defaultManager atomic.Pointer[Manager]
func SetDefault(manager *Manager){defaultManager.Store(manager)}
func Default()*Manager{return defaultManager.Load()}

func hasFeatherProxyDriver(drivers []Driver) bool {
	for _, driver := range drivers { if driver != nil && driver.Name() == "featherproxy-topology" { return true } }
	return false
}

func allocationBindingKey(binding AllocationBinding) string {
	address := binding.Address
	if address == "" { address = "0.0.0.0" }
	return fmt.Sprintf("%s|%s|%d|%s", binding.ServerID, normalizeAddress(address), binding.Port, binding.Protocol)
}

func unavailableAllocationConflicts(bindings []AllocationBinding) []PortConflict {
	conflicts := make([]PortConflict, 0, len(bindings))
	seen := make(map[string]struct{}, len(bindings))
	for _, binding := range bindings {
		if binding.Port < 1 || binding.Port > 65535 { continue }
		key := allocationBindingKey(binding)
		if _, exists := seen[key]; exists { continue }
		seen[key] = struct{}{}
		address := binding.Address
		if address == "" { address = "0.0.0.0" }
		conflicts = append(conflicts, PortConflict{ServerID: binding.ServerID, Address: address, Port: binding.Port, Protocol: binding.Protocol, ProtectedPort: "featherproxy:baseline-unavailable", Owner: "featherproxy"})
	}
	return conflicts
}

func appendUniqueReservations(existing, additions []Reservation) []Reservation {
	out := append([]Reservation(nil), existing...)
	index := make(map[string]int, len(out)+len(additions))
	keyFor := func(r Reservation) string { return fmt.Sprintf("%s|%s|%d|%s|%s|%s", r.Name, r.Address, r.Port, r.Protocol, r.Owner, r.NodeID) }
	for i, reservation := range out { index[keyFor(reservation)] = i }
	for _, reservation := range additions {
		key := keyFor(reservation)
		if i, ok := index[key]; ok {
			seen := make(map[string]struct{}, len(out[i].ResolvedAddresses)+len(reservation.ResolvedAddresses))
			for _, address := range out[i].ResolvedAddresses { seen[normalizeAddress(address)] = struct{}{} }
			for _, address := range reservation.ResolvedAddresses {
				normalized := normalizeAddress(address)
				if _, exists := seen[normalized]; exists { continue }
				seen[normalized] = struct{}{}
				out[i].ResolvedAddresses = append(out[i].ResolvedAddresses, normalized)
			}
			continue
		}
		index[key] = len(out)
		out = append(out, reservation)
	}
	return out
}
