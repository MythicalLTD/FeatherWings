package networkmanager

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"time"
)

var (
	pingLatencyPattern = regexp.MustCompile(`time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms`)
	pingLossPattern = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)%\s*packet loss`)
	pingAveragePattern = regexp.MustCompile(`(?:rtt|round-trip).*?=\s*[0-9.]+/([0-9.]+)/`)
)

func failoverRuntimeConfigKey(probeTarget string,primary,backup ManagedRoute)string{
	return fmt.Sprintf("%s|%s|%s|%s|%d|%d|%s|%s|%s|%d|%d",probeTarget,primary.Device,primary.Gateway,primary.Destination,primary.Table,primary.Metric,backup.Device,backup.Gateway,backup.Destination,backup.Table,backup.Metric)
}

type failoverRuntimeState struct {
	PrimaryFailures int
	PrimaryRecoveries int
	ConfigKey string
}

type FailoverProbeRunner interface {
	Probe(context.Context, string, string, int, int) (bool, float64, float64, error)
}

// TableBoundFailoverProbeRunner is required by the monitor: it selects the
// managed route table explicitly instead of relying on the host's main table.
type TableBoundFailoverProbeRunner interface {
	FailoverProbeRunner
	ProbeTable(context.Context, string, string, int, int, int) (bool, float64, float64, error)
}

type timedCommandRunner interface {
	RunWithTimeout(context.Context, time.Duration, string, ...string) ([]byte, error)
}

type ICMPFailoverProbeRunner struct { Runner CommandRunner }

func (p ICMPFailoverProbeRunner) Probe(ctx context.Context, interfaceName, target string, timeoutSeconds, count int) (bool, float64, float64, error) {
	return p.probe(ctx, interfaceName, target, 0, timeoutSeconds, count)
}

// ProbeTable pins the probe packet to the failover group's managed routing table
// with a temporary fwmark rule, while retaining the interface binding.
func (p ICMPFailoverProbeRunner) ProbeTable(ctx context.Context, interfaceName, target string, table, timeoutSeconds, count int) (bool, float64, float64, error) {
	if table < managedRouteTableMin || table > managedRouteTableMax { return false, 0, 100, fmt.Errorf("failover probe table %d is outside the managed range", table) }
	return p.probe(ctx, interfaceName, target, table, timeoutSeconds, count)
}

func (p ICMPFailoverProbeRunner) probe(ctx context.Context, interfaceName, target string, table, timeoutSeconds, count int) (up bool, latency, loss float64, resultErr error) {
	runner := p.Runner
	if runner == nil { runner = ExecCommandRunner() }
	if runtime.GOOS != "linux" { return false, 0, 100, fmt.Errorf("path-bound ICMP probes are supported only on Linux") }
	address, err := netip.ParseAddr(target)
	if err != nil || address.IsUnspecified() || address.IsMulticast() { return false, 0, 100, fmt.Errorf("probe target must be a unicast IP address") }
	if !validInterfaceName(interfaceName) { return false, 0, 100, fmt.Errorf("probe interface %q is invalid", interfaceName) }
	if _, err := net.InterfaceByName(interfaceName); err != nil { return false, 0, 100, fmt.Errorf("probe interface %q is unavailable: %w", interfaceName, err) }
	if timeoutSeconds < 1 || timeoutSeconds > 3 || count < 1 || count > 3 { return false, 0, 100, fmt.Errorf("probe timeout and count must be between 1 and 3") }
	pingPath, err := runner.LookPath("ping")
	if err != nil { return false, 0, 100, fmt.Errorf("ping is required for path health checks: %w", err) }
	args := []string{"-n", "-q", "-c", strconv.Itoa(count), "-W", strconv.Itoa(timeoutSeconds), "-I", interfaceName}
	if table > 0 {
		ipPath, lookupErr := runner.LookPath("ip")
		if lookupErr != nil { return false, 0, 100, fmt.Errorf("iproute2 is required for table-bound failover probes: %w", lookupErr) }
		var rawMark [4]byte
		if _, err := rand.Read(rawMark[:]); err != nil { return false, 0, 100, fmt.Errorf("generate failover probe mark: %w", err) }
		mark := binary.BigEndian.Uint32(rawMark[:])
		if mark == 0 { mark = 1 }
		markValue := fmt.Sprintf("%#x/0xffffffff", mark)
		family := familyForAddr(address)
		routeMutationMu.Lock()
		ruleArgs := []string{"-" + strconv.Itoa(family), "rule", "add", "priority", "1", "fwmark", markValue, "table", strconv.Itoa(table)}
		if _, err := runner.Run(ctx, ipPath, ruleArgs...); err != nil { routeMutationMu.Unlock(); return false, 0, 100, fmt.Errorf("select managed failover routing table %d: %w", table, err) }
		defer func() {
			defer routeMutationMu.Unlock()
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			deleteArgs := []string{"-" + strconv.Itoa(family), "rule", "del", "priority", "1", "fwmark", markValue, "table", strconv.Itoa(table)}
			if _, cleanupErr := runner.Run(cleanupCtx, ipPath, deleteArgs...); cleanupErr != nil {
				if resultErr != nil { resultErr = fmt.Errorf("%v; failed to remove temporary failover probe rule: %w", resultErr, cleanupErr) } else { resultErr = fmt.Errorf("failed to remove temporary failover probe rule: %w", cleanupErr); up = false }
			}
		}()
		args = append(args, "-m", fmt.Sprintf("%#x", mark))
	}
	args = append(args, target)
	probeTimeout := time.Duration(timeoutSeconds*count+2) * time.Second
	var output []byte
	var runErr error
	if timed, ok := runner.(timedCommandRunner); ok {
		output, runErr = timed.RunWithTimeout(ctx, probeTimeout, pingPath, args...)
	} else {
		probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		defer cancel()
		output, runErr = runner.Run(probeCtx, pingPath, args...)
	}
	latency, loss, parseErr := ParseFailoverProbe(string(output))
	if parseErr != nil {
		if runErr != nil { return false, 0, 100, runErr }
		return false, 0, 100, parseErr
	}
	if loss >= 100 {
		if runErr != nil { return false, latency, loss, runErr }
		return false, latency, loss, nil
	}
	return true, latency, loss, nil
}

func validateManagedFailoverGroup(group ManagedFailoverGroup,routes map[string]ManagedRoute)error {
	if !validManagedID(group.ID) { return fmt.Errorf("managed failover group ID %q is invalid",group.ID) }
	primary,ok:=routes[group.PrimaryRouteID];if !ok{return fmt.Errorf("failover group %q references missing primary route %q",group.ID,group.PrimaryRouteID)}
	backup,ok:=routes[group.BackupRouteID];if !ok{return fmt.Errorf("failover group %q references missing backup route %q",group.ID,group.BackupRouteID)}
	if group.PrimaryRouteID==group.BackupRouteID{return fmt.Errorf("failover group %q must use distinct routes",group.ID)}
	primaryPrefix,primaryErr:=netip.ParsePrefix(primary.Destination)
	backupPrefix,backupErr:=netip.ParsePrefix(backup.Destination)
	if primaryErr!=nil||backupErr!=nil||primary.Table!=backup.Table||primaryPrefix!=backupPrefix{return fmt.Errorf("failover group %q routes must have the same destination and routing table",group.ID)}
	if primary.Device==backup.Device{return fmt.Errorf("failover group %q requires distinct interfaces so ICMP probes can be bound to each path",group.ID)}
	target,err:=netip.ParseAddr(group.ProbeTarget)
	if err!=nil||target.IsUnspecified()||target.IsMulticast(){return fmt.Errorf("failover group %q probe_target must be a unicast IP address",group.ID)}
	if target.Is4()!=primaryPrefix.Addr().Is4(){return fmt.Errorf("failover group %q probe target family does not match the routes",group.ID)}
	if !primaryPrefix.Contains(target){return fmt.Errorf("failover group %q probe target must be inside the managed route destination",group.ID)}
	if group.IntervalSeconds<5||group.IntervalSeconds>300{return fmt.Errorf("failover group %q interval_seconds must be in range 5-300",group.ID)}
	if group.TimeoutSeconds<1||group.TimeoutSeconds>3{return fmt.Errorf("failover group %q timeout_seconds must be in range 1-3",group.ID)}
	if group.ProbeCount<1||group.ProbeCount>3{return fmt.Errorf("failover group %q probe_count must be in range 1-3",group.ID)}
	if group.MaxLossPercent<0||group.MaxLossPercent>100{return fmt.Errorf("failover group %q max_loss_percent must be in range 0-100",group.ID)}
	if group.MaxLatencyMillis<0||group.MaxLatencyMillis>60000{return fmt.Errorf("failover group %q max_latency_millis must be in range 0-60000",group.ID)}
	if group.FailureThreshold<1||group.FailureThreshold>20||group.RecoveryThreshold<1||group.RecoveryThreshold>20{return fmt.Errorf("failover group %q thresholds must be in range 1-20",group.ID)}
	if group.PreferredMetric<1||uint64(group.PreferredMetric)>uint64(^uint32(0))||group.StandbyMetric<1||uint64(group.StandbyMetric)>uint64(^uint32(0))||group.PreferredMetric>=group.StandbyMetric{return fmt.Errorf("failover group %q requires a positive preferred metric lower than its standby metric",group.ID)}
	active:=group.ActiveRouteID
	if active==""{active=group.PrimaryRouteID}
	if active!=group.PrimaryRouteID&&active!=group.BackupRouteID{return fmt.Errorf("failover group %q active_route_id must be primary or backup",group.ID)}
	primaryMetric,backupMetric:=group.PreferredMetric,group.StandbyMetric
	if active==group.BackupRouteID{primaryMetric,backupMetric=backupMetric,primaryMetric}
	if primary.Metric!=primaryMetric||backup.Metric!=backupMetric{return fmt.Errorf("failover group %q route metrics do not match active_route_id",group.ID)}
	return nil
}

func sameManagedFailoverConfig(a,b ManagedFailoverGroup)bool {
	a.ActiveRouteID=""
	b.ActiveRouteID=""
	return a==b
}

type failoverProbeResult struct {
	Available bool
	Latency float64
	Loss float64
	Err error
}

func evaluateFailoverSwitch(active string,group ManagedFailoverGroup,state failoverRuntimeState,primary,backup failoverProbeResult)string {
	if active==""{active=group.PrimaryRouteID}
	if active==group.PrimaryRouteID&&state.PrimaryFailures>=group.FailureThreshold&&backup.Available{return group.BackupRouteID}
	if active==group.BackupRouteID&&state.PrimaryRecoveries>=group.RecoveryThreshold&&primary.Available{return group.PrimaryRouteID}
	return active
}

type FailoverMonitorOptions struct {
	ProbeRunner FailoverProbeRunner
	Interval time.Duration
	OnUpdate func(FailoverStatus,error)
}

func (m *Manager) RunFailoverMonitor(ctx context.Context,options FailoverMonitorOptions) {
	if m==nil{return}
	if options.ProbeRunner==nil{options.ProbeRunner=ICMPFailoverProbeRunner{}}
	if options.Interval<=0{options.Interval=time.Second}
	states:=make(map[string]failoverRuntimeState)
	nextProbe:=make(map[string]time.Time)
	ticker:=time.NewTicker(options.Interval);defer ticker.Stop()
	type outcome struct{up bool;latency float64;loss float64;err error}
	for {
		select{
		case <-ctx.Done():return
		case now:=<-ticker.C:
			contract:=m.contractSnapshot()
			for _,group:=range contract.FailoverGroups {
				if next:=nextProbe[group.ID];!next.IsZero()&&now.Before(next){continue}
				nextProbe[group.ID]=now.Add(time.Duration(group.IntervalSeconds)*time.Second)
				primary,okPrimary:=findManagedRoute(contract.ManagedRoutes,group.PrimaryRouteID)
				backup,okBackup:=findManagedRoute(contract.ManagedRoutes,group.BackupRouteID)
				if !okPrimary||!okBackup{
					err:=fmt.Errorf("failover group %q routes are missing from the contract",group.ID)
					status:=FailoverStatus{GroupID:group.ID,LastChecked:now,LastError:err.Error()}
					m.publishFailoverStatus(status);if options.OnUpdate!=nil{options.OnUpdate(status,err)}
					continue
				}
				primaryResultCh:=make(chan outcome,1)
				backupResultCh:=make(chan outcome,1)
				probePath := func(device string) (bool,float64,float64,error) {
					if tableProbe, ok := options.ProbeRunner.(TableBoundFailoverProbeRunner); ok {
						return tableProbe.ProbeTable(ctx,device,group.ProbeTarget,primary.Table,group.TimeoutSeconds,group.ProbeCount)
					}
					return false,0,100,fmt.Errorf("configured failover probe runner does not support managed routing-table selection")
				}
				go func(){a,b,c,e:=probePath(primary.Device);primaryResultCh<-outcome{a,b,c,e}}()
				go func(){a,b,c,e:=probePath(backup.Device);backupResultCh<-outcome{a,b,c,e}}()
				var p,b outcome
				select{case p=<-primaryResultCh:case <-ctx.Done():return}
				select{case b=<-backupResultCh:case <-ctx.Done():return}
				primaryHealthy:=p.up&&p.loss<=float64(group.MaxLossPercent)&&(group.MaxLatencyMillis==0||p.latency<=float64(group.MaxLatencyMillis))
				backupHealthy:=b.up&&b.loss<=float64(group.MaxLossPercent)&&(group.MaxLatencyMillis==0||b.latency<=float64(group.MaxLatencyMillis))
				state:=states[group.ID]
				configKey:=failoverRuntimeConfigKey(group.ProbeTarget,primary,backup)
				if state.ConfigKey!=configKey{state=failoverRuntimeState{ConfigKey:configKey}}
				if primaryHealthy{state.PrimaryRecoveries++;state.PrimaryFailures=0}else{state.PrimaryFailures++;state.PrimaryRecoveries=0}
				active:=group.ActiveRouteID;if active==""{active=group.PrimaryRouteID}
				nextActive:=evaluateFailoverSwitch(active,group,state,failoverProbeResult{primaryHealthy,p.latency,p.loss,p.err},failoverProbeResult{backupHealthy,b.latency,b.loss,b.err})
				status:=FailoverStatus{GroupID:group.ID,ActiveRouteID:active,PrimaryAvailable:primaryHealthy,BackupAvailable:backupHealthy,PrimaryLatencyMillis:p.latency,BackupLatencyMillis:b.latency,PrimaryLossPercent:p.loss,BackupLossPercent:b.loss,ConsecutivePrimaryFailures:state.PrimaryFailures,ConsecutivePrimaryRecoveries:state.PrimaryRecoveries,LastChecked:now}
				if p.err!=nil{status.LastError=p.err.Error()}
				if b.err!=nil{if status.LastError!=""{status.LastError+="; "};status.LastError+="backup: "+b.err.Error()}
				var applyErr error
				if nextActive!=active{
					if applyErr=m.applyFailoverSwitch(ctx,contract,group,active,nextActive);applyErr!=nil{status.LastError=fmt.Sprintf("route failover to %s failed: %v",nextActive,applyErr)}else{status.ActiveRouteID=nextActive;status.Switched=true}
				}
				states[group.ID]=state;m.publishFailoverStatus(status)
				if options.OnUpdate!=nil{options.OnUpdate(status,applyErr)}
			}
		}
	}
}


// applyFailoverSwitch rebases a monitor decision onto the current contract while
// holding the same locks used by operator mutations. Unrelated operator changes
// are retained; changes to the probed group or either path make the decision stale.
func (m *Manager) applyFailoverSwitch(ctx context.Context, observed Contract, observedGroup ManagedFailoverGroup, expectedActive, nextActive string) error {
	unlockAllocations, err := LockAllocationMutationContext(ctx)
	if err != nil { return err }
	defer unlockAllocations()
	if err := waitForContextLock(ctx, m.mu.TryLock); err != nil { return err }
	defer m.mu.Unlock()
	current := cloneContract(m.contract)
	var currentGroup *ManagedFailoverGroup
	for i := range current.FailoverGroups {
		if current.FailoverGroups[i].ID == observedGroup.ID { currentGroup = &current.FailoverGroups[i]; break }
	}
	if currentGroup == nil || !sameManagedFailoverConfig(*currentGroup, observedGroup) {
		return fmt.Errorf("failover group %q changed while its paths were being probed", observedGroup.ID)
	}
	currentActive := currentGroup.ActiveRouteID
	if currentActive == "" { currentActive = currentGroup.PrimaryRouteID }
	if currentActive != expectedActive {
		return fmt.Errorf("failover group %q active route changed from %q to %q while probing", observedGroup.ID, expectedActive, currentActive)
	}
	for _, routeID := range []string{observedGroup.PrimaryRouteID, observedGroup.BackupRouteID} {
		liveRoute, liveOK := findManagedRoute(current.ManagedRoutes, routeID)
		observedRoute, observedOK := findManagedRoute(observed.ManagedRoutes, routeID)
		if !liveOK || !observedOK || !sameManagedRouteConfig(liveRoute, observedRoute) {
			return fmt.Errorf("failover route %q changed while its path was being probed", routeID)
		}
	}
	desired := cloneContract(current)
	for i := range desired.FailoverGroups {
		if desired.FailoverGroups[i].ID == observedGroup.ID { desired.FailoverGroups[i].ActiveRouteID = nextActive }
	}
	preferred, standby := observedGroup.PreferredMetric, observedGroup.StandbyMetric
	if nextActive == observedGroup.BackupRouteID { preferred, standby = standby, preferred }
	for i := range desired.ManagedRoutes {
		switch desired.ManagedRoutes[i].ID {
		case observedGroup.PrimaryRouteID: desired.ManagedRoutes[i].Metric = preferred
		case observedGroup.BackupRouteID: desired.ManagedRoutes[i].Metric = standby
		}
	}
	_, err = m.applyContractLocked(ctx, nil, desired, nil)
	return err
}

func (m *Manager) contractSnapshot()Contract{m.mu.RLock();defer m.mu.RUnlock();return cloneContract(m.contract)}
func (m *Manager) publishFailoverStatus(status FailoverStatus){m.failoverMu.Lock();defer m.failoverMu.Unlock();if m.failoverStatus==nil{m.failoverStatus=make(map[string]FailoverStatus)};m.failoverStatus[status.GroupID]=status}
func (m *Manager) FailoverStatuses()[]FailoverStatus{
	if m==nil{return nil}
	m.mu.RLock();active:=make(map[string]struct{},len(m.contract.FailoverGroups));for _,group:=range m.contract.FailoverGroups{active[group.ID]=struct{}{}};m.mu.RUnlock()
	m.failoverMu.RLock();out:=make([]FailoverStatus,0,len(active));for id,status:=range m.failoverStatus{if _,ok:=active[id];ok{out=append(out,status)}};m.failoverMu.RUnlock()
	sort.Slice(out,func(i,j int)bool{return out[i].GroupID<out[j].GroupID});return out
}
func findManagedRoute(routes []ManagedRoute,id string)(ManagedRoute,bool){for _,v:=range routes{if v.ID==id{return v,true}};return ManagedRoute{},false}

func ParseFailoverProbe(output string)(float64,float64,error){
	lossMatch:=pingLossPattern.FindStringSubmatch(output);if len(lossMatch)==0{return 0,100,fmt.Errorf("ICMP packet-loss statistics are missing")}
	loss,err:=strconv.ParseFloat(lossMatch[1],64);if err!=nil{return 0,100,err}
	latencyMatch:=pingAveragePattern.FindStringSubmatch(output);if len(latencyMatch)==0{latencyMatch=pingLatencyPattern.FindStringSubmatch(output)}
	if len(latencyMatch)==0&&loss<100{return 0,loss,fmt.Errorf("ICMP latency statistics are missing")}
	latency:=float64(0);if len(latencyMatch)>0{latency,err=strconv.ParseFloat(latencyMatch[1],64)}
	return latency,loss,err
}
