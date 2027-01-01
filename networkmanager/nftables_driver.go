package networkmanager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	networkManagerNFTFamily = "inet"
	networkManagerNFTTable = "featherwings_nm"
	networkManagerNFTMarker = "featherwings-network-manager:v2:"
	networkManagerNFTLegacyMarker = "featherwings-network-manager:v1:"
)

type InputCommandRunner interface {
	RunWithInput(context.Context, string, []byte, ...string) ([]byte, error)
}

type nftChainSnapshot struct {
	Name string
	Type string
	Hook string
	Priority int
	Policy string
}

type nftRuleSemantic struct {
	Chain string `json:"chain"`
	Position int `json:"position"`
	Expressions []json.RawMessage `json:"expressions"`
}
type nftTableSnapshot struct {
	Exists bool
	Comment string
	StoredSemanticFingerprint string
	RuleComments []string
	RuleSemantics []nftRuleSemantic
	Chains []nftChainSnapshot
}

type nftDriverPlan struct {
	Previous Contract
	Desired Contract
}
type nftRollbackToken struct {
	Previous Contract
	Desired Contract
}

// NFTablesDriver owns only the inet featherwings_nm table.
type NFTablesDriver struct {
	runner CommandRunner
}

func NewNFTablesDriver(runner CommandRunner) *NFTablesDriver {
	if runner == nil { runner = ExecCommandRunner() }
	return &NFTablesDriver{runner: runner}
}
func (d *NFTablesDriver) Name() string { return "nftables" }

func (d *NFTablesDriver) Plan(_ context.Context, previous, desired Contract) (DriverPlan, error) {
	changes := nftablesChanges(previous, desired)
	opaque, err := json.Marshal(nftDriverPlan{Previous: cloneContract(previous), Desired: cloneContract(desired)})
	if err != nil { return DriverPlan{}, fmt.Errorf("encode nftables plan: %w", err) }
	return DriverPlan{Driver: d.Name(), Changes: changes, Opaque: opaque}, nil
}

func (d *NFTablesDriver) Preflight(ctx context.Context, plan DriverPlan) error {
	payload, err := decodeNFTPlan(plan)
	if err != nil { return err }
	if len(plan.Changes) == 0 { return nil }
	path, err := d.runner.LookPath("nft")
	if err != nil { return fmt.Errorf("nftables is required for managed firewall/NAT rules: %w", err) }
	if err := d.verifyTable(ctx, path, payload.Previous); err != nil {
		return fmt.Errorf("nftables state drift: %w", err)
	}
	if err := d.ensureIPForwarding(ctx, payload.Desired); err != nil { return err }
	script, err := d.buildScript(ctx, path, payload.Previous, payload.Desired)
	if err != nil { return err }
	input, ok := d.runner.(InputCommandRunner)
	if !ok { return fmt.Errorf("command runner does not support stdin required for nftables batches") }
	if _, err := input.RunWithInput(ctx, path, script, "-c", "-f", "-"); err != nil {
		return fmt.Errorf("validate nftables batch: %w", err)
	}
	return nil
}

func (d *NFTablesDriver) Apply(ctx context.Context, plan DriverPlan) (RollbackToken, error) {
	payload, err := decodeNFTPlan(plan)
	if err != nil { return nil, err }
	if len(plan.Changes) == 0 { return nil, nil }
	path, err := d.runner.LookPath("nft")
	if err != nil { return nil, fmt.Errorf("locate nftables: %w", err) }
	if err := d.verifyTable(ctx, path, payload.Previous); err != nil {
		return nil, fmt.Errorf("nftables changed after preflight: %w", err)
	}
	token, err := json.Marshal(nftRollbackToken{Previous: cloneContract(payload.Previous), Desired: cloneContract(payload.Desired)})
	if err != nil { return nil, fmt.Errorf("encode nftables rollback token: %w", err) }
	script, err := d.buildScript(ctx, path, payload.Previous, payload.Desired)
	if err != nil { return nil, err }
	input, ok := d.runner.(InputCommandRunner)
	if !ok { return nil, fmt.Errorf("command runner does not support nftables stdin") }
	if _, applyErr := input.RunWithInput(ctx, path, script, "-f", "-"); applyErr != nil {
		verifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if sealErr := d.sealSemanticFingerprint(verifyCtx, path); sealErr == nil {
			if desiredErr := d.verifyTable(verifyCtx, path, payload.Desired); desiredErr == nil {
				return RollbackToken(token), fmt.Errorf("nftables batch reported an error after the desired state became live: %w", applyErr)
			}
		}
		if previousErr := d.verifyTable(verifyCtx, path, payload.Previous); previousErr == nil {
			return nil, fmt.Errorf("apply atomic nftables batch: %w", applyErr)
		}
		return RollbackToken(token), fmt.Errorf("nftables batch failed and live state could not be matched to either transaction side: %w", applyErr)
	}
	if err := d.sealSemanticFingerprint(ctx, path); err != nil {
		return RollbackToken(token), fmt.Errorf("seal applied nftables rule semantics: %w", err)
	}
	if err := d.verifyTable(ctx, path, payload.Desired); err != nil {
		return RollbackToken(token), fmt.Errorf("verify sealed nftables state: %w", err)
	}
	return RollbackToken(token), nil
}

func (d *NFTablesDriver) HealthCheck(ctx context.Context, desired Contract) error {
	path, err := d.runner.LookPath("nft")
	if err != nil {
		if len(desired.ManagedFirewallRules) == 0 && len(desired.ManagedNATRules) == 0 && len(desired.ManagedSNATRules) == 0 { return nil }
		return err
	}
	if err := d.ensureIPForwarding(ctx, desired); err != nil { return err }
	return d.verifyTable(ctx, path, desired)
}
func (d *NFTablesDriver) HealthCheckPlan(ctx context.Context, desired Contract, plan DriverPlan) error {
	if len(plan.Changes) == 0 { return nil }
	path, err := d.runner.LookPath("nft")
	if err != nil { return fmt.Errorf("nftables is unavailable; cannot verify a transaction that changed firewall/NAT state: %w", err) }
	if err := d.verifyTable(ctx, path, desired); err == nil { return nil }
	snapshot, structureErr := d.verifyTableStructure(ctx, path, desired)
	if structureErr != nil || snapshot.StoredSemanticFingerprint != "pending:"+mustNFTContractFingerprint(desired) { return d.verifyTable(ctx, path, desired) }
	if err := d.sealSemanticFingerprint(ctx, path); err != nil { return fmt.Errorf("complete interrupted nftables semantic seal: %w", err) }
	return d.verifyTable(ctx, path, desired)
}

// RepairRecoveryPlan is the explicit mutating counterpart to RecoveryCheckPlan.
// It seals a known pending baseline or rolls back a known interrupted desired batch.
func (d *NFTablesDriver) RepairRecoveryPlan(ctx context.Context,previous Contract,plan DriverPlan)error{
	if len(plan.Changes)==0{return d.HealthCheck(ctx,previous)}
	payload,err:=decodeNFTPlan(plan);if err!=nil{return err}
	path,err:=d.runner.LookPath("nft");if err!=nil{return fmt.Errorf("locate nftables for recovery repair: %w",err)}
	if err:=d.verifyTable(ctx,path,previous);err==nil{return nil}
	snapshot,structureErr:=d.verifyTableStructure(ctx,path,previous)
	if structureErr==nil&&snapshot.StoredSemanticFingerprint=="pending:"+mustNFTContractFingerprint(previous){
		if err:=d.sealTableFingerprint(ctx,path,previous);err!=nil{return fmt.Errorf("seal restored nftables baseline: %w",err)}
		return d.verifyTable(ctx,path,previous)
	}
	if err:=d.verifyTable(ctx,path,payload.Desired);err!=nil{
		snapshot,structureErr:=d.verifyTableStructure(ctx,path,payload.Desired)
		if structureErr!=nil||snapshot.StoredSemanticFingerprint!="pending:"+mustNFTContractFingerprint(payload.Desired){
			return fmt.Errorf("nftables is not at a recoverable previous or desired baseline: %w",err)
		}
		if err:=d.sealTableFingerprint(ctx,path,payload.Desired);err!=nil{return fmt.Errorf("seal interrupted nftables desired batch: %w",err)}
	}
	token,err:=json.Marshal(nftRollbackToken{Previous:payload.Previous,Desired:payload.Desired})
	if err!=nil{return fmt.Errorf("encode nftables recovery rollback token: %w",err)}
	if err:=d.Rollback(ctx,plan,RollbackToken(token));err!=nil{return fmt.Errorf("repair interrupted nftables batch: %w",err)}
	return d.verifyTable(ctx,path,previous)
}

func (d *NFTablesDriver) RecoveryCheckPlan(ctx context.Context, previous Contract, plan DriverPlan) error {
	path, err := d.runner.LookPath("nft")
	if err != nil { return fmt.Errorf("locate nftables for recovery: %w", err) }
	if err := d.verifyTable(ctx, path, previous); err == nil { return nil }
	snapshot, structureErr := d.verifyTableStructure(ctx, path, previous)
	if structureErr == nil && snapshot.StoredSemanticFingerprint == "pending:"+mustNFTContractFingerprint(previous) { return nil }
	return fmt.Errorf("nftables has not been verified against the previous contract; use the explicit recovery repair operation")
}

func (d *NFTablesDriver) Rollback(ctx context.Context, _ DriverPlan, token RollbackToken) error {
	if len(token) == 0 { return nil }
	var rollback nftRollbackToken
	if err := json.Unmarshal(token, &rollback); err != nil { return fmt.Errorf("decode nftables rollback token: %w", err) }
	path, err := d.runner.LookPath("nft")
	if err != nil { return fmt.Errorf("locate nftables for rollback: %w", err) }
	if err := d.verifyTable(ctx, path, rollback.Desired); err != nil {
		snapshot, structureErr := d.verifyTableStructure(ctx, path, rollback.Desired)
		if structureErr != nil || snapshot.StoredSemanticFingerprint != "pending:"+mustNFTContractFingerprint(rollback.Desired) {
			return fmt.Errorf("refusing nftables rollback because managed state drifted: %w", err)
		}
		if sealErr := d.sealSemanticFingerprint(ctx, path); sealErr != nil { return fmt.Errorf("seal interrupted nftables state before rollback: %w", sealErr) }
		if sealErr := d.verifyTable(ctx, path, rollback.Desired); sealErr != nil { return fmt.Errorf("refusing nftables rollback because semantic verification failed: %w", sealErr) }
	}
	script, err := d.buildScript(ctx, path, rollback.Desired, rollback.Previous)
	if err != nil { return err }
	input, ok := d.runner.(InputCommandRunner)
	if !ok { return fmt.Errorf("command runner does not support nftables rollback stdin") }
	if _, err := input.RunWithInput(ctx, path, script, "-f", "-"); err != nil {
		return fmt.Errorf("rollback nftables table: %w", err)
	}
	if err := d.sealSemanticFingerprint(ctx, path); err != nil { return fmt.Errorf("seal rolled-back nftables rule semantics: %w", err) }
	return d.verifyTable(ctx, path, rollback.Previous)
}

func decodeNFTPlan(plan DriverPlan) (nftDriverPlan, error) {
	var payload nftDriverPlan
	if len(plan.Opaque) == 0 { return payload, fmt.Errorf("nftables plan payload is missing") }
	if err := json.Unmarshal(plan.Opaque, &payload); err != nil { return payload, fmt.Errorf("decode nftables plan: %w", err) }
	if err := ValidateContract(Contract{ManagedFirewallRules: payload.Previous.ManagedFirewallRules, ManagedNATRules: payload.Previous.ManagedNATRules, ManagedSNATRules: payload.Previous.ManagedSNATRules}); err != nil {
		return payload, fmt.Errorf("invalid previous nftables state: %w", err)
	}
	if err := ValidateContract(Contract{ManagedFirewallRules: payload.Desired.ManagedFirewallRules, ManagedNATRules: payload.Desired.ManagedNATRules, ManagedSNATRules: payload.Desired.ManagedSNATRules}); err != nil {
		return payload, fmt.Errorf("invalid desired nftables state: %w", err)
	}
	return payload, nil
}

func nftablesChanges(previous, desired Contract) []Change {
	oldFW, newFW := managedFirewallRuleMap(previous.ManagedFirewallRules), managedFirewallRuleMap(desired.ManagedFirewallRules)
	ids := map[string]struct{}{}
	for id := range oldFW { ids[id] = struct{}{} }
	for id := range newFW { ids[id] = struct{}{} }
	out := make([]Change, 0)
	for _, id := range sortedNFTIDs(ids) {
		old, had := oldFW[id]
		next, has := newFW[id]
		switch {
		case !had && has: out = append(out, Change{Resource: "firewall:" + id, Action: "add", After: marshalNFTSummary(next), Risk: "medium"})
		case had && !has: out = append(out, Change{Resource: "firewall:" + id, Action: "remove", Before: marshalNFTSummary(old), Risk: "high"})
		case had && has && !sameManagedFirewallRule(old, next): out = append(out, Change{Resource: "firewall:" + id, Action: "update", Before: marshalNFTSummary(old), After: marshalNFTSummary(next), Risk: "high"})
		}
	}
	oldNAT, newNAT := managedNATRuleMap(previous.ManagedNATRules), managedNATRuleMap(desired.ManagedNATRules)
	natIDs := map[string]struct{}{}
	for id := range oldNAT { natIDs[id] = struct{}{} }
	for id := range newNAT { natIDs[id] = struct{}{} }
	for _, id := range sortedNFTIDs(natIDs) {
		old, had := oldNAT[id]
		next, has := newNAT[id]
		switch {
		case !had && has: out = append(out, Change{Resource: "nat:" + id, Action: "dnat-add", After: marshalNFTSummary(next), Risk: "medium"})
		case had && !has: out = append(out, Change{Resource: "nat:" + id, Action: "dnat-remove", Before: marshalNFTSummary(old), Risk: "high"})
		case had && has && !sameManagedNATRule(old, next): out = append(out, Change{Resource: "nat:" + id, Action: "dnat-update", Before: marshalNFTSummary(old), After: marshalNFTSummary(next), Risk: "high"})
		}
	}
	oldSNAT,newSNAT:=managedSNATRuleMap(previous.ManagedSNATRules),managedSNATRuleMap(desired.ManagedSNATRules)
	snatIDs:=map[string]struct{}{}
	for id:=range oldSNAT{snatIDs[id]=struct{}{}}
	for id:=range newSNAT{snatIDs[id]=struct{}{}}
	for _,id:=range sortedNFTIDs(snatIDs){
		old,had:=oldSNAT[id];next,has:=newSNAT[id]
		switch{
		case !had&&has:out=append(out,Change{Resource:"snat:"+id,Action:"snat-add",After:marshalNFTSummary(next),Risk:"medium"})
		case had&&!has:out=append(out,Change{Resource:"snat:"+id,Action:"snat-remove",Before:marshalNFTSummary(old),Risk:"high"})
		case had&&has&&!sameManagedSNATRule(old,next):out=append(out,Change{Resource:"snat:"+id,Action:"snat-update",Before:marshalNFTSummary(old),After:marshalNFTSummary(next),Risk:"high"})
		}
	}
	return out
}

func managedFirewallRuleMap(items []ManagedFirewallRule) map[string]ManagedFirewallRule { out:=make(map[string]ManagedFirewallRule,len(items)); for _,v:=range items { out[v.ID]=v }; return out }
func managedSNATRuleMap(items []ManagedSNATRule) map[string]ManagedSNATRule {
	out:=make(map[string]ManagedSNATRule,len(items))
	for _,item:=range items{out[item.ID]=item}
	return out
}
func managedNATRuleMap(items []ManagedNATRule) map[string]ManagedNATRule { out:=make(map[string]ManagedNATRule,len(items)); for _,v:=range items { out[v.ID]=v }; return out }
func sortedNFTIDs(items map[string]struct{}) []string { out:=make([]string,0,len(items)); for id:=range items { out=append(out,id) }; sort.Strings(out); return out }
func marshalNFTSummary(value any) string { data,_:=json.Marshal(value); return string(data) }

func sameManagedFirewallRule(a,b ManagedFirewallRule) bool {
	return a.ID==b.ID && a.Priority==b.Priority && a.Family==b.Family && a.Direction==b.Direction && a.Action==b.Action && a.Protocol==b.Protocol &&
		canonicalOptionalPrefix(a.Source)==canonicalOptionalPrefix(b.Source) && canonicalOptionalPrefix(a.Destination)==canonicalOptionalPrefix(b.Destination) &&
		a.SourcePort==b.SourcePort && a.DestinationPort==b.DestinationPort && a.InputInterface==b.InputInterface && a.OutputInterface==b.OutputInterface
}
func sameManagedSNATRule(a,b ManagedSNATRule)bool{
	return a.ID==b.ID&&canonicalOptionalPrefix(a.Source)==canonicalOptionalPrefix(b.Source)&&
		canonicalOptionalPrefix(a.Destination)==canonicalOptionalPrefix(b.Destination)&&
		a.OutputInterface==b.OutputInterface&&normalizeIPString(a.ToAddress)==normalizeIPString(b.ToAddress)
}
func sameManagedNATRule(a,b ManagedNATRule) bool {
	return a.ID==b.ID && a.Protocol==b.Protocol && normalizeIPString(a.PublicAddress)==normalizeIPString(b.PublicAddress) &&
		a.PublicPort==b.PublicPort && normalizeIPString(a.TargetAddress)==normalizeIPString(b.TargetAddress) &&
		a.TargetPort==b.TargetPort && a.InputInterface==b.InputInterface
}

func (d *NFTablesDriver) buildScript(ctx context.Context, path string, expected, target Contract) ([]byte, error) {
	// Re-verify the complete expected table immediately before constructing the
	// destructive atomic replacement batch. This prevents a host administrator,
	// UFW/firewalld, Docker, or another controller from adding objects to the
	// manager-owned table between the driver's first preflight and batch build.
	if err := d.verifyTable(ctx, path, expected); err != nil {
		return nil, fmt.Errorf("refusing to replace nftables table because it no longer matches the expected contract: %w", err)
	}
	current, err := d.readTable(ctx, path)
	if err != nil && !isMissingNFTTable(err) { return nil, err }
	if current.Exists && !isOwnedNFTTableComment(current.Comment) {
		return nil, fmt.Errorf("refusing to replace unowned nftables table")
	}
	// Re-read the full inventory after the snapshot used to decide whether the
	// table exists. If it changed during planning, do not produce a delete batch.
	if err := d.verifyTable(ctx, path, expected); err != nil {
		return nil, fmt.Errorf("nftables table changed while preparing replacement: %w", err)
	}
	var script strings.Builder
	if current.Exists { script.WriteString("delete table " + networkManagerNFTFamily + " " + networkManagerNFTTable + "\n") }
	if len(target.ManagedFirewallRules)==0 && len(target.ManagedNATRules)==0 && len(target.ManagedSNATRules)==0 { return []byte(script.String()), nil }
	fingerprint, err := nftContractFingerprint(target)
	if err != nil { return nil, err }
	script.WriteString("add table " + networkManagerNFTFamily + " " + networkManagerNFTTable + " { comment " + strconv.Quote(networkManagerNFTMarker+fingerprint) + "; }\n")
	pendingMarker := "pending:" + fingerprint
	script.WriteString("add set " + networkManagerNFTFamily + " " + networkManagerNFTTable + " fw_nm_semantics { type mark; comment " + strconv.Quote(pendingMarker) + "; }\n")
	script.WriteString("add chain " + networkManagerNFTFamily + " " + networkManagerNFTTable + " input { type filter hook input priority filter; policy accept; }\n")
	script.WriteString("add chain " + networkManagerNFTFamily + " " + networkManagerNFTTable + " forward { type filter hook forward priority filter; policy accept; }\n")
	script.WriteString("add chain " + networkManagerNFTFamily + " " + networkManagerNFTTable + " output { type filter hook output priority filter; policy accept; }\n")
	script.WriteString("add chain " + networkManagerNFTFamily + " " + networkManagerNFTTable + " prerouting { type nat hook prerouting priority dstnat; policy accept; }\n")
	for _, rule := range sortedFirewallRules(target.ManagedFirewallRules) {
		line, err := renderNFTFirewallRule(rule)
		if err != nil { return nil, err }
		script.WriteString("add rule " + networkManagerNFTFamily + " " + networkManagerNFTTable + " " + line + "\n")
	}
	for _, rule := range sortedNATRules(target.ManagedNATRules) {
		pre, forward, err := renderNFTNATRule(rule)
		if err != nil { return nil, err }
		script.WriteString("add rule " + networkManagerNFTFamily + " " + networkManagerNFTTable + " " + pre + "\n")
		script.WriteString("add rule " + networkManagerNFTFamily + " " + networkManagerNFTTable + " " + forward + "\n")
	}
	if len(target.ManagedSNATRules)>0 {
		script.WriteString("add chain " + networkManagerNFTFamily + " " + networkManagerNFTTable + " postrouting { type nat hook postrouting priority srcnat; policy accept; }\n")
	}
	for _,rule:=range sortedSNATRules(target.ManagedSNATRules){
		line,err:=renderNFTSNATRule(rule);if err!=nil{return nil,err}
		script.WriteString("add rule "+networkManagerNFTFamily+" "+networkManagerNFTTable+" "+line+"\n")
	}
	return []byte(script.String()), nil
}

func (d *NFTablesDriver) readTable(ctx context.Context, path string) (nftTableSnapshot, error) {
	raw, err := d.runner.Run(ctx, path, "-j", "list", "table", networkManagerNFTFamily, networkManagerNFTTable)
	if err != nil {
		if isMissingNFTTable(err) { return nftTableSnapshot{}, err }
		return nftTableSnapshot{}, fmt.Errorf("inspect nftables Network Manager table: %w", err)
	}
	var document struct { Nftables []map[string]json.RawMessage }
	if err := json.Unmarshal(raw, &document); err != nil { return nftTableSnapshot{}, fmt.Errorf("decode nftables table inventory: %w", err) }
	snapshot := nftTableSnapshot{Exists:true, RuleComments:[]string{}, RuleSemantics:[]nftRuleSemantic{}, Chains:[]nftChainSnapshot{}}
	rulePositions := make(map[string]int)
	for _, entry := range document.Nftables {
		if rawTable, ok := entry["table"]; ok {
			var value struct { Family string; Name string; Comment string }
			if err := json.Unmarshal(rawTable, &value); err != nil { return nftTableSnapshot{}, err }
			if value.Family!=networkManagerNFTFamily || value.Name!=networkManagerNFTTable { return nftTableSnapshot{}, fmt.Errorf("nftables returned an unexpected table") }
			snapshot.Comment=value.Comment
			continue
		}
		if rawChain, ok := entry["chain"]; ok {
			var value struct { Family string; Table string; Name string; Type string; Hook string; Policy string }
			if err := json.Unmarshal(rawChain, &value); err != nil { return nftTableSnapshot{}, err }
			if value.Family!=networkManagerNFTFamily || value.Table!=networkManagerNFTTable { return nftTableSnapshot{}, fmt.Errorf("nftables returned an unexpected chain") }
			var rawFields map[string]json.RawMessage
			if err:=json.Unmarshal(rawChain,&rawFields);err!=nil{return nftTableSnapshot{},err}
			priority,err:=parseNFTPriority(rawFields["prio"])
			if err!=nil{return nftTableSnapshot{},fmt.Errorf("decode nftables chain %q priority: %w",value.Name,err)}
			snapshot.Chains=append(snapshot.Chains,nftChainSnapshot{Name:value.Name,Type:value.Type,Hook:value.Hook,Priority:priority,Policy:value.Policy})
			continue
		}
		if rawSet, ok := entry["set"]; ok {
			var value struct {
				Family string `json:"family"`
				Table string `json:"table"`
				Name string `json:"name"`
				Comment string `json:"comment"`
				Elements []json.RawMessage `json:"elem"`
			}
			if err := json.Unmarshal(rawSet, &value); err != nil { return nftTableSnapshot{}, err }
			if value.Family != networkManagerNFTFamily || value.Table != networkManagerNFTTable || value.Name != "fw_nm_semantics" || len(value.Elements) != 0 || snapshot.StoredSemanticFingerprint != "" {
				return nftTableSnapshot{}, fmt.Errorf("nftables Network Manager table contains an unexpected set")
			}
			snapshot.StoredSemanticFingerprint = value.Comment
			continue
		}
		if rawRule, ok := entry["rule"]; ok {
			var value struct {
				Family string `json:"family"`
				Table string `json:"table"`
				Chain string `json:"chain"`
				Comment string `json:"comment"`
				Expr []json.RawMessage `json:"expr"`
			}
			if err := json.Unmarshal(rawRule, &value); err != nil { return nftTableSnapshot{}, err }
			comment := strings.TrimSpace(value.Comment)
			semanticExpressions := make([]json.RawMessage, 0, len(value.Expr))
			for _, rawExpression := range value.Expr {
				var expression map[string]json.RawMessage
				if err := json.Unmarshal(rawExpression, &expression); err != nil { return nftTableSnapshot{}, fmt.Errorf("decode nftables rule expression: %w", err) }
				if rawComment, ok := expression["comment"]; ok && len(expression) == 1 {
					if err := json.Unmarshal(rawComment, &comment); err != nil { return nftTableSnapshot{}, fmt.Errorf("decode nftables rule comment: %w", err) }
					continue
				}
				var decoded any
				if err := json.Unmarshal(rawExpression, &decoded); err != nil { return nftTableSnapshot{}, err }
				canonical, err := json.Marshal(decoded)
				if err != nil { return nftTableSnapshot{}, err }
				semanticExpressions = append(semanticExpressions, canonical)
			}
			if value.Family != networkManagerNFTFamily || value.Table != networkManagerNFTTable || value.Chain == "" || !strings.HasPrefix(comment, "fw-nm:") {
				return nftTableSnapshot{}, fmt.Errorf("nftables Network Manager table contains an unowned rule")
			}
			position := rulePositions[value.Chain]
			rulePositions[value.Chain] = position + 1
			snapshot.RuleComments = append(snapshot.RuleComments, comment)
			snapshot.RuleSemantics = append(snapshot.RuleSemantics, nftRuleSemantic{Chain:value.Chain, Position:position, Expressions:semanticExpressions})
			continue
		}
		if _,ok:=entry["metainfo"]; ok { continue }
		return nftTableSnapshot{}, fmt.Errorf("nftables Network Manager table contains an unsupported or unowned object")
	}
	return snapshot,nil
}

func parseNFTPriority(raw json.RawMessage)(int,error){
	if len(raw)==0{return 0,fmt.Errorf("priority is missing")}
	var numeric int
	if err:=json.Unmarshal(raw,&numeric);err==nil{return numeric,nil}
	var label string
	if err:=json.Unmarshal(raw,&label);err!=nil{return 0,err}
	switch strings.ToLower(label){
	case "filter":return 0,nil
	case "dstnat":return -100,nil
	case "raw":return -300,nil
	case "mangle":return -150,nil
	case "security":return 50,nil
	case "srcnat":return 100,nil
	default:return 0,fmt.Errorf("unsupported priority label %q",label)
	}
}

func (d *NFTablesDriver) verifyTableStructure(ctx context.Context, path string, expected Contract) (nftTableSnapshot, error) {
	snapshot, err := d.readTable(ctx, path)
	if err != nil {
		if isMissingNFTTable(err) {
			if len(expected.ManagedFirewallRules)==0 && len(expected.ManagedNATRules)==0 && len(expected.ManagedSNATRules)==0 { return nftTableSnapshot{}, nil }
			return nftTableSnapshot{}, fmt.Errorf("expected managed nftables table is missing")
		}
		return nftTableSnapshot{}, err
	}
	if !isOwnedNFTTableComment(snapshot.Comment) { return nftTableSnapshot{}, fmt.Errorf("nftables table exists but is not owned by FeatherWings Network Manager") }
	fingerprint, err := nftContractFingerprint(expected)
	if err != nil { return nftTableSnapshot{}, err }
	if snapshot.Comment != networkManagerNFTMarker+fingerprint && snapshot.Comment != networkManagerNFTLegacyMarker+fingerprint {
		return nftTableSnapshot{}, fmt.Errorf("nftables table fingerprint does not match the persisted contract")
	}
	expectedChains := []nftChainSnapshot{
		{Name:"forward",Type:"filter",Hook:"forward",Priority:0,Policy:"accept"},
		{Name:"input",Type:"filter",Hook:"input",Priority:0,Policy:"accept"},
		{Name:"output",Type:"filter",Hook:"output",Priority:0,Policy:"accept"},
		{Name:"prerouting",Type:"nat",Hook:"prerouting",Priority:-100,Policy:"accept"},
	}
	if len(expected.ManagedSNATRules)>0 { expectedChains=append(expectedChains,nftChainSnapshot{Name:"postrouting",Type:"nat",Hook:"postrouting",Priority:100,Policy:"accept"}) }
	sort.Slice(snapshot.Chains,func(i,j int)bool{return snapshot.Chains[i].Name<snapshot.Chains[j].Name})
	sort.Slice(expectedChains,func(i,j int)bool{return expectedChains[i].Name<expectedChains[j].Name})
	if len(snapshot.Chains)!=len(expectedChains) { return nftTableSnapshot{}, fmt.Errorf("nftables table has unexpected chain inventory") }
	for i:=range expectedChains {
		actual,want:=snapshot.Chains[i],expectedChains[i]
		if actual.Name!=want.Name||actual.Type!=want.Type||actual.Hook!=want.Hook||actual.Priority!=want.Priority||actual.Policy!=want.Policy {
			return nftTableSnapshot{}, fmt.Errorf("nftables chain %q configuration does not match the Network Manager contract",actual.Name)
		}
	}
	expectedComments:=expectedNFTComments(expected)
	sort.Strings(snapshot.RuleComments);sort.Strings(expectedComments)
	if len(snapshot.RuleComments)!=len(expectedComments) { return nftTableSnapshot{}, fmt.Errorf("nftables table has unexpected rule count") }
	for i:=range expectedComments { if snapshot.RuleComments[i]!=expectedComments[i] { return nftTableSnapshot{}, fmt.Errorf("nftables table rule inventory does not match the contract") } }
	return snapshot,nil
}

func (d *NFTablesDriver) verifyTable(ctx context.Context, path string, expected Contract) error {
	snapshot,err:=d.verifyTableStructure(ctx,path,expected)
	if err!=nil{return err}
	if !snapshot.Exists{return nil}
	semanticFingerprint:=nftRuleSemanticFingerprint(snapshot.RuleSemantics)
	if snapshot.StoredSemanticFingerprint=="" {
		if strings.HasPrefix(snapshot.Comment,networkManagerNFTLegacyMarker){return nil}
		return fmt.Errorf("nftables semantic seal is missing from a v2 Network Manager table")
	}
	if strings.HasPrefix(snapshot.StoredSemanticFingerprint,"pending:")||snapshot.StoredSemanticFingerprint!=semanticFingerprint {
		return fmt.Errorf("nftables rule expressions, chain membership, or evaluation order drifted from the sealed table snapshot")
	}
	return nil
}

func isOwnedNFTTableComment(comment string) bool {
	return strings.HasPrefix(comment, networkManagerNFTMarker) || strings.HasPrefix(comment, networkManagerNFTLegacyMarker)
}

func nftRuleSemanticFingerprint(rules []nftRuleSemantic) string {
	ordered := append([]nftRuleSemantic(nil), rules...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Chain != ordered[j].Chain { return ordered[i].Chain < ordered[j].Chain }
		return ordered[i].Position < ordered[j].Position
	})
	data, _ := json.Marshal(ordered)
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// sealSemanticFingerprint records the exact installed rule expressions, their
// chain membership, and their order in a dedicated owned set. Later health and
// preflight checks compare the live rules against this durable kernel-side seal.
func (d *NFTablesDriver) sealSemanticFingerprint(ctx context.Context, path string) error {
	snapshot, err := d.readTable(ctx, path)
	if err != nil {
		if isMissingNFTTable(err) { return nil }
		return err
	}
	fingerprint := nftRuleSemanticFingerprint(snapshot.RuleSemantics)
	script := "delete set " + networkManagerNFTFamily + " " + networkManagerNFTTable + " fw_nm_semantics\n" +
		"add set " + networkManagerNFTFamily + " " + networkManagerNFTTable + " fw_nm_semantics { type mark; comment " + strconv.Quote(fingerprint) + "; }\n"
	input, ok := d.runner.(InputCommandRunner)
	if !ok { return fmt.Errorf("command runner does not support nftables semantic snapshot updates") }
	if _, err := input.RunWithInput(ctx, path, []byte(script), "-f", "-"); err != nil {
		return fmt.Errorf("persist nftables semantic snapshot: %w", err)
	}
	return nil
}

func mustNFTContractFingerprint(contract Contract) string {
	fingerprint, _ := nftContractFingerprint(contract)
	return fingerprint
}

func nftContractFingerprint(contract Contract)(string,error){
	canonical:=cloneContract(contract)
	for i:=range canonical.ManagedFirewallRules{if canonical.ManagedFirewallRules[i].Source!=""{canonical.ManagedFirewallRules[i].Source=canonicalPrefix(canonical.ManagedFirewallRules[i].Source)};if canonical.ManagedFirewallRules[i].Destination!=""{canonical.ManagedFirewallRules[i].Destination=canonicalPrefix(canonical.ManagedFirewallRules[i].Destination)}}
	for i:=range canonical.ManagedNATRules{canonical.ManagedNATRules[i].PublicAddress=normalizeIPString(canonical.ManagedNATRules[i].PublicAddress);canonical.ManagedNATRules[i].TargetAddress=normalizeIPString(canonical.ManagedNATRules[i].TargetAddress)}
	for i:=range canonical.ManagedSNATRules{if canonical.ManagedSNATRules[i].Source!=""{canonical.ManagedSNATRules[i].Source=canonicalPrefix(canonical.ManagedSNATRules[i].Source)};if canonical.ManagedSNATRules[i].Destination!=""{canonical.ManagedSNATRules[i].Destination=canonicalPrefix(canonical.ManagedSNATRules[i].Destination)};canonical.ManagedSNATRules[i].ToAddress=normalizeIPString(canonical.ManagedSNATRules[i].ToAddress)}
	data,err:=json.Marshal(struct{Firewall []ManagedFirewallRule; NAT []ManagedNATRule; SNAT []ManagedSNATRule}{
		sortedFirewallRules(canonical.ManagedFirewallRules),sortedNATRules(canonical.ManagedNATRules),sortedSNATRules(canonical.ManagedSNATRules),
	})
	if err!=nil{return "",err}
	hash:=sha256.Sum256(data);return hex.EncodeToString(hash[:]),nil
}
func expectedNFTComments(contract Contract)[]string{
	out:=make([]string,0,len(contract.ManagedFirewallRules)+2*len(contract.ManagedNATRules)+len(contract.ManagedSNATRules))
	for _,rule:=range contract.ManagedFirewallRules{out=append(out,"fw-nm:firewall:"+rule.ID)}
	for _,rule:=range contract.ManagedNATRules{out=append(out,"fw-nm:nat:"+rule.ID,"fw-nm:nat-forward:"+rule.ID)}
	for _,rule:=range contract.ManagedSNATRules{out=append(out,"fw-nm:snat:"+rule.ID)}
	return out
}
func sortedFirewallRules(items []ManagedFirewallRule)[]ManagedFirewallRule{
	out:=append([]ManagedFirewallRule(nil),items...)
	sort.Slice(out,func(i,j int)bool{
		if out[i].Priority!=out[j].Priority{return out[i].Priority<out[j].Priority}
		return out[i].ID<out[j].ID
	})
	return out
}
func sortedNATRules(items []ManagedNATRule)[]ManagedNATRule{out:=append([]ManagedNATRule(nil),items...);sort.Slice(out,func(i,j int)bool{return out[i].ID<out[j].ID});return out}

func renderNFTFirewallRule(rule ManagedFirewallRule)(string,error){
	parts:=make([]string,0,12)
	if rule.Family==4{parts=append(parts,"meta nfproto ipv4")}else if rule.Family==6{parts=append(parts,"meta nfproto ipv6")}
	if rule.Source!=""{p,_:=netip.ParsePrefix(rule.Source);parts=append(parts,nftAddressKeyword(p.Addr().Is4(),"saddr"),p.Masked().String())}
	if rule.Destination!=""{p,_:=netip.ParsePrefix(rule.Destination);parts=append(parts,nftAddressKeyword(p.Addr().Is4(),"daddr"),p.Masked().String())}
	if rule.SourcePort>0{parts=append(parts,string(rule.Protocol),"sport",strconv.Itoa(rule.SourcePort))}
	if rule.DestinationPort>0{parts=append(parts,string(rule.Protocol),"dport",strconv.Itoa(rule.DestinationPort))}
	if rule.Protocol!=""&&rule.SourcePort==0&&rule.DestinationPort==0{parts=append(parts,"meta","l4proto",string(rule.Protocol))}
	if rule.InputInterface!=""{parts=append(parts,"iifname",strconv.Quote(rule.InputInterface))}
	if rule.OutputInterface!=""{parts=append(parts,"oifname",strconv.Quote(rule.OutputInterface))}
	parts=append(parts,rule.Action,"comment",strconv.Quote("fw-nm:firewall:"+rule.ID))
	return rule.Direction+" "+strings.Join(parts," "),nil
}

func renderNFTNATRule(rule ManagedNATRule)(string,string,error){
	public,_:=netip.ParseAddr(rule.PublicAddress);target,_:=netip.ParseAddr(rule.TargetAddress)
	pre:="prerouting "+nftAddressKeyword(public.Is4(),"daddr")+" "+public.String()+" "+string(rule.Protocol)+" dport "+strconv.Itoa(rule.PublicPort)
	if rule.InputInterface!=""{pre+=" iifname "+strconv.Quote(rule.InputInterface)}
	targetText:=target.String();if target.Is6(){targetText="["+targetText+"]"}
	pre+=" dnat to "+targetText+":"+strconv.Itoa(rule.TargetPort)+" comment "+strconv.Quote("fw-nm:nat:"+rule.ID)
	forward:="forward ct status dnat "+nftAddressKeyword(target.Is4(),"daddr")+" "+target.String()+" "+string(rule.Protocol)+" dport "+strconv.Itoa(rule.TargetPort)+" accept comment "+strconv.Quote("fw-nm:nat-forward:"+rule.ID)
	return pre,forward,nil
}
func nftAddressKeyword(isIPv4 bool,direction string)string{if isIPv4{return "ip "+direction};return "ip6 "+direction}

func validateManagedFirewallRule(rule ManagedFirewallRule)error{
	if !validManagedID(rule.ID){return fmt.Errorf("managed firewall rule ID %q is invalid",rule.ID)}
	if rule.Priority<0||rule.Priority>1000000{return fmt.Errorf("managed firewall rule %q priority must be in range 0-1000000",rule.ID)}
	if rule.Family!=0&&rule.Family!=4&&rule.Family!=6{return fmt.Errorf("managed firewall rule %q family must be 0, 4, or 6",rule.ID)}
	if rule.Direction!="input"&&rule.Direction!="forward"&&rule.Direction!="output"{return fmt.Errorf("managed firewall rule %q direction is invalid",rule.ID)}
	if rule.Action!="accept"&&rule.Action!="drop"&&rule.Action!="reject"{return fmt.Errorf("managed firewall rule %q action is invalid",rule.ID)}
	if rule.Protocol!=""&&rule.Protocol!=ProtocolTCP&&rule.Protocol!=ProtocolUDP{return fmt.Errorf("managed firewall rule %q protocol must be tcp or udp",rule.ID)}
	if (rule.SourcePort>0||rule.DestinationPort>0)&&rule.Protocol==""{return fmt.Errorf("managed firewall rule %q needs tcp or udp when matching ports",rule.ID)}
	hasSelector:=rule.Source!=""||rule.Destination!=""||rule.Protocol!=""||rule.SourcePort!=0||rule.DestinationPort!=0||rule.InputInterface!=""||rule.OutputInterface!=""
	selectorFamily:=0
	for label,value:=range map[string]string{"source":rule.Source,"destination":rule.Destination}{
		if value==""{continue};prefix,err:=netip.ParsePrefix(value)
		if err!=nil||prefix!=prefix.Masked(){return fmt.Errorf("managed firewall rule %q %s must be a canonical CIDR",rule.ID,label)}
		family:=familyForAddr(prefix.Addr())
		if rule.Family!=0&&family!=rule.Family{return fmt.Errorf("managed firewall rule %q %s family does not match",rule.ID,label)}
		if selectorFamily!=0&&selectorFamily!=family{return fmt.Errorf("managed firewall rule %q source and destination address families differ",rule.ID)}
		selectorFamily=family
	}
	for label,port:=range map[string]int{"source":rule.SourcePort,"destination":rule.DestinationPort}{if port<0||port>65535{return fmt.Errorf("managed firewall rule %q %s port is invalid",rule.ID,label)}}
	if !validOptionalInterfaceName(rule.InputInterface)||!validOptionalInterfaceName(rule.OutputInterface){return fmt.Errorf("managed firewall rule %q has an invalid interface selector",rule.ID)}
	if !hasSelector{return fmt.Errorf("managed firewall rule %q must have at least one match selector",rule.ID)}
	return nil
}

func validateManagedNATRule(rule ManagedNATRule)error{
	if !validManagedID(rule.ID){return fmt.Errorf("managed NAT rule ID %q is invalid",rule.ID)}
	if err:=validateProtocol(rule.Protocol);err!=nil{return fmt.Errorf("managed NAT rule %q: %w",rule.ID,err)}
	public,err:=netip.ParseAddr(rule.PublicAddress);if err!=nil||public.IsUnspecified()||public.IsMulticast(){return fmt.Errorf("managed NAT rule %q public address must be a unicast IP address",rule.ID)}
	target,err:=netip.ParseAddr(rule.TargetAddress);if err!=nil||target.IsUnspecified()||target.IsMulticast(){return fmt.Errorf("managed NAT rule %q target address must be a unicast IP address",rule.ID)}
	if public.Is4()!=target.Is4(){return fmt.Errorf("managed NAT rule %q public and target address families differ",rule.ID)}
	if err:=validatePort(rule.PublicPort);err!=nil{return fmt.Errorf("managed NAT rule %q public port: %w",rule.ID,err)}
	if err:=validatePort(rule.TargetPort);err!=nil{return fmt.Errorf("managed NAT rule %q target port: %w",rule.ID,err)}
	if !validOptionalInterfaceName(rule.InputInterface){return fmt.Errorf("managed NAT rule %q input interface is invalid",rule.ID)}
	return nil
}

func isMissingNFTTable(err error)bool{
	if err==nil{return false};message:=strings.ToLower(err.Error())
	return strings.Contains(message,"no such file or directory")||strings.Contains(message,"does not exist")||strings.Contains(message,"no such table")
}

func (d *NFTablesDriver) ensureIPForwarding(ctx context.Context, contract Contract) error {
	requireFamily := func(ruleID, key string, configured *bool) error {
		if configured != nil {
			if !*configured {
				return fmt.Errorf("NAT rule %q requires %s=true in managed_forwarding", ruleID, key)
			}
			return nil
		}
		path, err := d.runner.LookPath("sysctl")
		if err != nil {
			return fmt.Errorf("NAT rule %q requires %s=1; sysctl is unavailable", ruleID, key)
		}
		output, err := d.runner.Run(ctx, path, "-n", key)
		if err != nil {
			return fmt.Errorf("read %s required by NAT rule %q: %w", key, ruleID, err)
		}
		value := strings.TrimSpace(string(output))
		if value != "1" && value != "true" {
			return fmt.Errorf("NAT rule %q requires %s=1 or an explicit managed_forwarding policy", ruleID, key)
		}
		return nil
	}

	for _, rule := range contract.ManagedNATRules {
		address, err := netip.ParseAddr(rule.TargetAddress)
		if err != nil {
			return fmt.Errorf("invalid DNAT target address in rule %q", rule.ID)
		}
		key := ipv4ForwardingSysctl
		var configured *bool
		if address.Is6() {
			key = ipv6ForwardingSysctl
			if contract.ManagedForwarding != nil { configured = contract.ManagedForwarding.IPv6 }
		} else if contract.ManagedForwarding != nil {
			configured = contract.ManagedForwarding.IPv4
		}
		if err := requireFamily(rule.ID, key, configured); err != nil { return err }
	}

	for _, rule := range contract.ManagedSNATRules {
		family := 0
		for _, selector := range []string{rule.Source, rule.Destination} {
			if selector == "" { continue }
			prefix, err := netip.ParsePrefix(selector)
			if err != nil { return fmt.Errorf("invalid SNAT selector in rule %q", rule.ID) }
			family = familyForAddr(prefix.Addr())
			break
		}
		if family == 0 { return fmt.Errorf("SNAT rule %q has no address-family selector", rule.ID) }
		key := ipv4ForwardingSysctl
		var configured *bool
		if family == 6 {
			key = ipv6ForwardingSysctl
			if contract.ManagedForwarding != nil { configured = contract.ManagedForwarding.IPv6 }
		} else if contract.ManagedForwarding != nil {
			configured = contract.ManagedForwarding.IPv4
		}
		if err := requireFamily(rule.ID, key, configured); err != nil { return err }
	}
	return nil
}

func sortedSNATRules(items []ManagedSNATRule) []ManagedSNATRule {
	out := append([]ManagedSNATRule(nil), items...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func renderNFTSNATRule(rule ManagedSNATRule) (string, error) {
	parts := make([]string, 0, 6)
	if rule.Source != "" {
		prefix, err := netip.ParsePrefix(rule.Source)
		if err != nil { return "", err }
		parts = append(parts, nftAddressKeyword(prefix.Addr().Is4(), "saddr"), prefix.Masked().String())
	}
	if rule.Destination != "" {
		prefix, err := netip.ParsePrefix(rule.Destination)
		if err != nil { return "", err }
		parts = append(parts, nftAddressKeyword(prefix.Addr().Is4(), "daddr"), prefix.Masked().String())
	}
	parts = append(parts, "oifname", strconv.Quote(rule.OutputInterface))
	if rule.ToAddress == "" {
		parts = append(parts, "masquerade")
	} else {
		address, err := netip.ParseAddr(rule.ToAddress)
		if err != nil { return "", err }
		parts = append(parts, "snat", "to", address.String())
	}
	parts = append(parts, "comment", strconv.Quote("fw-nm:snat:"+rule.ID))
	return "postrouting " + strings.Join(parts, " "), nil
}

func validateManagedSNATRule(rule ManagedSNATRule) error {
	if !validManagedID(rule.ID) { return fmt.Errorf("managed SNAT rule ID %q is invalid", rule.ID) }
	if rule.Source == "" && rule.Destination == "" {
		return fmt.Errorf("managed SNAT rule %q must specify a source or destination CIDR", rule.ID)
	}
	if !validInterfaceName(rule.OutputInterface) {
		return fmt.Errorf("managed SNAT rule %q requires a valid output interface", rule.ID)
	}
	family := 0
	for label, value := range map[string]string{"source": rule.Source, "destination": rule.Destination} {
		if value == "" { continue }
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix != prefix.Masked() {
			return fmt.Errorf("managed SNAT rule %q %s must be a canonical CIDR", rule.ID, label)
		}
		currentFamily := familyForAddr(prefix.Addr())
		if family != 0 && family != currentFamily {
			return fmt.Errorf("managed SNAT rule %q source and destination families differ", rule.ID)
		}
		family = currentFamily
	}
	if rule.ToAddress != "" {
		address, err := netip.ParseAddr(rule.ToAddress)
		if err != nil || address.IsUnspecified() || address.IsMulticast() ||
			(address.Is4() && address == netip.MustParseAddr("255.255.255.255")) {
			return fmt.Errorf("managed SNAT rule %q translation address must be unicast", rule.ID)
		}
		if family != 0 && familyForAddr(address) != family {
			return fmt.Errorf("managed SNAT rule %q translation address family does not match selectors", rule.ID)
		}
	}
	return nil
}
