package networkmanager

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestManagedFirewallRuleValidation(t *testing.T) {
	rule := ManagedFirewallRule{ID:"ssh-admin",Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:22,Source:"192.0.2.0/24"}
	if err:=validateManagedFirewallRule(rule);err!=nil{t.Fatalf("valid firewall rule rejected: %v",err)}
	rule.Action="flush"
	if err:=validateManagedFirewallRule(rule);err==nil{t.Fatal("expected invalid action rejection")}
	rule.Action="accept";rule.Source="192.0.2.1/24"
	if err:=validateManagedFirewallRule(rule);err==nil{t.Fatal("expected non-canonical CIDR rejection")}
}

func TestManagedNATRuleValidation(t *testing.T) {
	rule:=ManagedNATRule{ID:"game-forward",Protocol:ProtocolUDP,PublicAddress:"203.0.113.10",PublicPort:27015,TargetAddress:"10.80.0.10",TargetPort:27015}
	if err:=validateManagedNATRule(rule);err!=nil{t.Fatalf("valid NAT rule rejected: %v",err)}
	rule.TargetAddress="2001:db8::10"
	if err:=validateManagedNATRule(rule);err==nil{t.Fatal("expected mixed address family rejection")}
}

func TestFirewallAndNATRemovalRequireApproval(t *testing.T) {
	previous:=Contract{
		ManagedFirewallRules:[]ManagedFirewallRule{{ID:"ssh",Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:22}},
		ManagedNATRules:[]ManagedNATRule{{ID:"game",Protocol:ProtocolUDP,PublicAddress:"203.0.113.10",PublicPort:27015,TargetAddress:"10.80.0.10",TargetPort:27015}},
	}
	if err:=ValidateTransition(previous,Contract{},nil);err==nil||!strings.Contains(err.Error(),"firewall:ssh"){t.Fatalf("expected firewall approval, got %v",err)}
	if err:=ValidateTransition(previous,Contract{},[]string{"firewall:ssh","nat:game"});err!=nil{t.Fatalf("approved firewall/NAT removal rejected: %v",err)}
}

func TestNFTablesRenderingUsesDedicatedTableAndOwnedRuleIDs(t *testing.T) {
	rule:=ManagedFirewallRule{ID:"ssh-admin",Family:4,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:22,Source:"192.0.2.0/24"}
	line,err:=renderNFTFirewallRule(rule);if err!=nil{t.Fatal(err)}
	if !strings.Contains(line,"input meta nfproto ipv4 ip saddr 192.0.2.0/24 tcp dport 22 accept")||!strings.Contains(line,"fw-nm:firewall:ssh-admin"){t.Fatalf("unexpected rendered rule: %s",line)}
	nat:=ManagedNATRule{ID:"game",Protocol:ProtocolUDP,PublicAddress:"203.0.113.10",PublicPort:27015,TargetAddress:"10.80.0.10",TargetPort:27015}
	pre,forward,err:=renderNFTNATRule(nat);if err!=nil{t.Fatal(err)}
	if !strings.Contains(pre,"prerouting ip daddr 203.0.113.10 udp dport 27015 dnat to 10.80.0.10:27015"){t.Fatalf("unexpected NAT rule: %s",pre)}
	if !strings.Contains(forward,"forward ct status dnat ip daddr 10.80.0.10 udp dport 27015 accept"){t.Fatalf("unexpected forward rule: %s",forward)}
}

func TestManagedFirewallRuleRejectsMixedAddressFamilies(t *testing.T) {
	rule := ManagedFirewallRule{
		ID:"mixed-family", Direction:"input", Action:"accept",
		Source:"192.0.2.0/24", Destination:"2001:db8::/32",
	}
	if err:=validateManagedFirewallRule(rule);err==nil||!strings.Contains(err.Error(),"families differ") {
		t.Fatalf("expected mixed address family rejection, got %v",err)
	}
}

func TestFirewallRulesAreOrderedByPriorityThenID(t *testing.T) {
	rules:=sortedFirewallRules([]ManagedFirewallRule{
		{ID:"last",Priority:20,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:443},
		{ID:"tie-b",Priority:10,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:80},
		{ID:"tie-a",Priority:10,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:22},
	})
	if rules[0].ID!="tie-a"||rules[1].ID!="tie-b"||rules[2].ID!="last" {
		t.Fatalf("firewall rules are not deterministically ordered: %#v",rules)
	}
}

func TestManagedFirewallCannotDropProtectedListener(t *testing.T) {
	contract:=Contract{
		Reservations:[]Reservation{{Name:"wings-api",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP,Owner:"featherwings"}},
		ManagedFirewallRules:[]ManagedFirewallRule{{ID:"drop-wings",Direction:"input",Action:"drop",Protocol:ProtocolTCP,DestinationPort:8080}},
	}
	if err:=ValidateContract(contract);err==nil||!strings.Contains(err.Error(),"could block protected listener") {
		t.Fatalf("expected protected firewall listener rejection, got %v",err)
	}
}

func TestManagedNATCannotTargetProtectedListener(t *testing.T) {
	contract:=Contract{
		Reservations:[]Reservation{{Name:"wings-api",Address:"127.0.0.1",Port:8080,Protocol:ProtocolTCP,Owner:"featherwings"}},
		ManagedNATRules:[]ManagedNATRule{{ID:"unsafe-api-forward",Protocol:ProtocolTCP,PublicAddress:"203.0.113.10",PublicPort:18080,TargetAddress:"127.0.0.1",TargetPort:8080}},
	}
	if err:=ValidateContract(contract);err==nil||!strings.Contains(err.Error(),"target conflicts with protected port") {
		t.Fatalf("expected protected NAT target rejection, got %v",err)
	}
}

func TestManagedNATCannotCollideWithPublicEndpoint(t *testing.T) {
	contract:=Contract{
		Endpoints:[]Endpoint{{ID:"game-public",Public:EndpointIdentity{Address:"203.0.113.10",Port:27015,Protocol:ProtocolUDP},TargetAddress:"10.80.0.10",TargetPort:27015}},
		ManagedNATRules:[]ManagedNATRule{{ID:"game-forward",Protocol:ProtocolUDP,PublicAddress:"203.0.113.10",PublicPort:27015,TargetAddress:"10.80.0.20",TargetPort:27015}},
	}
	if err:=ValidateContract(contract);err==nil||!strings.Contains(err.Error(),"public listener conflicts with protected port") {
		t.Fatalf("expected public endpoint collision rejection, got %v",err)
	}
}

func TestManagedFirewallFamilyGuardIsFamilySpecific(t *testing.T) {
	reservation:=Reservation{Name:"wings-api",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP,Owner:"featherwings"}
	if firewallFamilyMayMatchReservation(6,reservation){t.Fatal("IPv4 wildcard reservation must not be matched by an IPv6-only rule")}
	if !firewallFamilyMayMatchReservation(4,reservation){t.Fatal("IPv4 wildcard reservation should be matched by IPv4 rules")}
}

func TestIPv6WildcardProtectedListenerIsConservativelyDualStack(t *testing.T) {
	reservation:=Reservation{Name:"dual-stack-service",Address:"::",Port:8443,Protocol:ProtocolTCP,Owner:"host-service"}
	if !firewallFamilyMayMatchReservation(4,reservation){t.Fatal("IPv6 wildcard may accept IPv4 traffic on a dual-stack socket")}
	if !firewallDestinationMayMatchReservation("192.0.2.0/24",reservation){t.Fatal("IPv4 source rule may affect a dual-stack wildcard listener")}
}

type nftTestRunner struct {
	exists bool
	tableJSON []byte
	checkScripts int
	applyScripts int
	lastScript string
	scripts []string
}

var nftTestCommentPattern=regexp.MustCompile(`comment "([^"]+)"`)

func (r *nftTestRunner) LookPath(name string)(string,error){
	switch name {
	case "nft": return "/usr/sbin/nft",nil
	case "sysctl": return "/sbin/sysctl",nil
	default: return "",errors.New("not found")
	}
}

func (r *nftTestRunner) Run(_ context.Context,path string,args ...string)([]byte,error){
	if path=="/sbin/sysctl" && len(args)==2 && args[0]=="-n" && args[1]==ipv4ForwardingSysctl { return []byte("1"),nil }
	if len(args)==5&&args[0]=="-j"&&args[1]=="list"&&args[2]=="table"&&args[3]==networkManagerNFTFamily&&args[4]==networkManagerNFTTable{
		if !r.exists{return nil,errors.New("No such file or directory")}
		return append([]byte(nil),r.tableJSON...),nil
	}
	return nil,errors.New("unexpected nft command")
}

func (r *nftTestRunner) RunWithInput(_ context.Context,_ string,input []byte,args ...string)([]byte,error){
	r.lastScript=string(input)
	r.scripts=append(r.scripts,string(input))
	if len(args)>0&&args[0]=="-c"{
		r.checkScripts++
		return []byte("validated"),nil
	}
	r.applyScripts++
	if strings.Contains(r.lastScript,"delete table "+networkManagerNFTFamily+" "+networkManagerNFTTable){
		r.exists=false
		r.tableJSON=nil
	}
	if strings.Contains(r.lastScript,"add table "+networkManagerNFTFamily+" "+networkManagerNFTTable){ r.exists=true }
	if !r.exists { return []byte("applied"),nil }
	var objects []any
	if r.tableJSON!=nil && !strings.Contains(r.lastScript,"add table "+networkManagerNFTFamily+" "+networkManagerNFTTable){
		var existing struct{Nftables []map[string]json.RawMessage}
		if err:=json.Unmarshal(r.tableJSON,&existing);err==nil{for _,entry:=range existing.Nftables{objects=append(objects,entry)}}
	}
	for _,line:=range strings.Split(r.lastScript,"\n"){
		line=strings.TrimSpace(line)
		if strings.HasPrefix(line,"add table "){
			match:=nftTestCommentPattern.FindStringSubmatch(line)
			if len(match)!=2{return nil,errors.New("missing table comment")}
			objects=append(objects,map[string]any{"table":map[string]string{"family":networkManagerNFTFamily,"name":networkManagerNFTTable,"comment":match[1]}})
		}
		if strings.HasPrefix(line,"add chain "){
			fields:=strings.Fields(line)
			if len(fields)<5{return nil,errors.New("invalid chain")}
			chain:=map[string]any{"family":networkManagerNFTFamily,"table":networkManagerNFTTable,"name":fields[4]}
			for index:=0;index<len(fields);index++{
				value:="";if index+1<len(fields){value=strings.TrimSuffix(fields[index+1],";")}
				switch fields[index]{case "type":chain["type"]=value;case "hook":chain["hook"]=value;case "priority":switch value{case "filter":chain["prio"]=0;case "dstnat":chain["prio"]=-100;case "srcnat":chain["prio"]=100;default:return nil,errors.New("unsupported fake priority")};case "policy":chain["policy"]=value}
			}
			objects=append(objects,map[string]any{"chain":chain})
		}
		if strings.HasPrefix(line,"add rule "){
			match:=nftTestCommentPattern.FindStringSubmatch(line);if len(match)!=2{return nil,errors.New("missing rule comment")}
			fields:=strings.Fields(line);chain:="";if len(fields)>4{chain=fields[4]}
			objects=append(objects,map[string]any{"rule":map[string]any{"family":networkManagerNFTFamily,"table":networkManagerNFTTable,"chain":chain,"expr":[]map[string]string{{"comment":match[1]}}}})
		}
		if strings.HasPrefix(line,"delete set "){
			fields:=strings.Fields(line);name:=fields[4]
			filtered:=make([]any,0,len(objects))
			for _,object:=range objects{entry,ok:=object.(map[string]json.RawMessage);if ok{raw,exists:=entry["set"];if exists{var set map[string]any;_ = json.Unmarshal(raw,&set);if set["name"]==name{continue}}};filtered=append(filtered,object)}
			objects=filtered
		}
		if strings.HasPrefix(line,"add set "){
			fields:=strings.Fields(line);name:=fields[4];match:=nftTestCommentPattern.FindStringSubmatch(line);if len(match)!=2{return nil,errors.New("missing set comment")}
			objects=append(objects,map[string]any{"set":map[string]any{"family":networkManagerNFTFamily,"table":networkManagerNFTTable,"name":name,"type":"mark","comment":match[1],"elem":[]any{}}})
		}
	}
	r.tableJSON,_=json.Marshal(map[string]any{"nftables":objects})
	return []byte("applied"),nil
}
func TestNFTablesDriverPreflightApplyHealthAndRollback(t *testing.T){
	runner:=&nftTestRunner{}
	driver:=NewNFTablesDriver(runner)
	desired:=Contract{ManagedFirewallRules:[]ManagedFirewallRule{{
		ID:"allow-web",Priority:10,Family:4,Direction:"input",Action:"accept",
		Protocol:ProtocolTCP,DestinationPort:443,
	}}}
	plan,err:=driver.Plan(context.Background(),Contract{},desired)
	if err!=nil{t.Fatal(err)}
	if err:=driver.Preflight(context.Background(),plan);err!=nil{t.Fatal(err)}
	if runner.checkScripts!=1{t.Fatalf("expected one nftables check-only batch, got %d",runner.checkScripts)}
	token,err:=driver.Apply(context.Background(),plan)
	if err!=nil{t.Fatal(err)}
	if runner.applyScripts!=2||!runner.exists{t.Fatalf("nftables table was not atomically applied: %#v",runner)}
	if strings.Contains(runner.lastScript,"flush ruleset"){t.Fatal("driver must not flush the global ruleset")}
	if err:=driver.HealthCheck(context.Background(),desired);err!=nil{t.Fatal(err)}
	if err:=driver.Rollback(context.Background(),plan,token);err!=nil{t.Fatal(err)}
	if runner.exists{t.Fatal("rollback did not remove the manager-owned nftables table")}
}



func TestNFTablesDriverHealthCheckSealsInterruptedDesiredBatch(t *testing.T) {
	runner := &nftTestRunner{}
	driver := NewNFTablesDriver(runner)
	previous := Contract{}
	desired := Contract{ManagedFirewallRules: []ManagedFirewallRule{{ID:"allow-web",Family:4,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:443}}}
	plan, err := driver.Plan(context.Background(),previous,desired); if err != nil { t.Fatal(err) }
	if err := driver.Preflight(context.Background(),plan); err != nil { t.Fatal(err) }
	payload, err := decodeNFTPlan(plan); if err != nil { t.Fatal(err) }
	path, err := runner.LookPath("nft"); if err != nil { t.Fatal(err) }
	script, err := driver.buildScript(context.Background(),path,payload.Previous,payload.Desired); if err != nil { t.Fatal(err) }
	if _, err := runner.RunWithInput(context.Background(),path,script,"-f","-"); err != nil { t.Fatal(err) }
	if err := driver.HealthCheckPlan(context.Background(),desired,plan); err != nil { t.Fatalf("interrupted desired batch should be sealed and verified: %v",err) }
	if err := driver.HealthCheck(context.Background(),desired); err != nil { t.Fatal(err) }
}


func TestNFTablesDriverRecoverySealsInterruptedRollbackBaseline(t *testing.T) {
	runner := &nftTestRunner{}
	driver := NewNFTablesDriver(runner)
	empty := Contract{}
	previous := Contract{ManagedFirewallRules: []ManagedFirewallRule{{ID:"allow-web",Family:4,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:443}}}
	desired := Contract{ManagedFirewallRules: []ManagedFirewallRule{{ID:"allow-web",Family:4,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:8443}}}
	basePlan, err := driver.Plan(context.Background(),empty,previous); if err != nil { t.Fatal(err) }
	if err := driver.Preflight(context.Background(),basePlan); err != nil { t.Fatal(err) }
	if _, err := driver.Apply(context.Background(),basePlan); err != nil { t.Fatal(err) }
	plan, err := driver.Plan(context.Background(),previous,desired); if err != nil { t.Fatal(err) }
	if err := driver.Preflight(context.Background(),plan); err != nil { t.Fatal(err) }
	payload, err := decodeNFTPlan(plan); if err != nil { t.Fatal(err) }
	path, err := runner.LookPath("nft"); if err != nil { t.Fatal(err) }
	forward, err := driver.buildScript(context.Background(),path,payload.Previous,payload.Desired); if err != nil { t.Fatal(err) }
	if _, err := runner.RunWithInput(context.Background(),path,forward,"-f","-"); err != nil { t.Fatal(err) }
	if err := driver.sealSemanticFingerprint(context.Background(),path); err != nil { t.Fatal(err) }
	reverse, err := driver.buildScript(context.Background(),path,payload.Desired,payload.Previous); if err != nil { t.Fatal(err) }
	if _, err := runner.RunWithInput(context.Background(),path,reverse,"-f","-"); err != nil { t.Fatal(err) }
	if err := driver.RecoveryCheckPlan(context.Background(),previous,plan); err != nil { t.Fatalf("read-only recovery verification should accept the captured pending baseline: %v",err) }
	if err := driver.HealthCheck(context.Background(),previous); err == nil { t.Fatal("pending semantic fingerprint must not be silently sealed by verification") }
	if err:=driver.RepairRecoveryPlan(context.Background(),previous,plan);err!=nil{t.Fatalf("explicit repair should seal the confirmed previous baseline: %v",err)}
	if err:=driver.HealthCheck(context.Background(),previous);err!=nil{t.Fatalf("repaired previous baseline should pass health check: %v",err)}
}

func TestNFTablesDriverRecoveryRollsBackInterruptedPendingBatch(t *testing.T) {
	runner := &nftTestRunner{}
	driver := NewNFTablesDriver(runner)
	previous := Contract{}
	desired := Contract{ManagedFirewallRules: []ManagedFirewallRule{{ID:"allow-web",Family:4,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:443}}}
	plan, err := driver.Plan(context.Background(),previous,desired); if err != nil { t.Fatal(err) }
	if err := driver.Preflight(context.Background(),plan); err != nil { t.Fatal(err) }
	payload, err := decodeNFTPlan(plan); if err != nil { t.Fatal(err) }
	path, err := runner.LookPath("nft"); if err != nil { t.Fatal(err) }
	script, err := driver.buildScript(context.Background(),path,payload.Previous,payload.Desired); if err != nil { t.Fatal(err) }
	if _, err := runner.RunWithInput(context.Background(),path,script,"-f","-"); err != nil { t.Fatal(err) }
	if err := driver.RecoveryCheckPlan(context.Background(),previous,plan); err == nil { t.Fatal("read-only verification must not roll back an interrupted desired nftables batch") }
	if !runner.exists { t.Fatal("verification must not remove or otherwise mutate the interrupted nftables table") }
	if err:=driver.RepairRecoveryPlan(context.Background(),previous,plan);err!=nil{t.Fatalf("explicit repair should roll back the interrupted desired batch: %v",err)}
	if runner.exists { t.Fatal("explicit repair should remove the interrupted nftables table for an empty previous contract") }
	if err:=driver.HealthCheck(context.Background(),previous);err!=nil{t.Fatalf("repaired previous baseline should pass health check: %v",err)}
}

func TestNFTablesDriverDetectsRuleExpressionDriftWithRetainedComment(t *testing.T) {
	runner := &nftTestRunner{}
	driver := NewNFTablesDriver(runner)
	contract := Contract{ManagedFirewallRules: []ManagedFirewallRule{{
		ID:"allow-web", Family:4, Direction:"input", Action:"accept", Protocol:ProtocolTCP, DestinationPort:443,
	}}}
	plan, err := driver.Plan(context.Background(), Contract{}, contract)
	if err != nil { t.Fatal(err) }
	if err := driver.Preflight(context.Background(), plan); err != nil { t.Fatal(err) }
	if _, err := driver.Apply(context.Background(), plan); err != nil { t.Fatal(err) }
	var document struct { Nftables []map[string]json.RawMessage }
	if err := json.Unmarshal(runner.tableJSON, &document); err != nil { t.Fatal(err) }
	for index, entry := range document.Nftables {
		raw, ok := entry["rule"]; if !ok { continue }
		var rule map[string]any
		if err := json.Unmarshal(raw, &rule); err != nil { t.Fatal(err) }
		rule["expr"] = []any{map[string]any{"drop":nil}, map[string]any{"comment":"fw-nm:firewall:allow-web"}}
		document.Nftables[index]["rule"], _ = json.Marshal(rule)
	}
	runner.tableJSON, _ = json.Marshal(document)
	if err := driver.HealthCheck(context.Background(), contract); err == nil || !strings.Contains(err.Error(), "expressions") {
		t.Fatalf("expected changed verdict to be detected despite retaining the rule comment, got %v", err)
	}
}

func TestNFTablesDriverDetectsModifiedChainHookOrPolicy(t *testing.T) {
	runner:=&nftTestRunner{}
	driver:=NewNFTablesDriver(runner)
	contract:=Contract{ManagedFirewallRules:[]ManagedFirewallRule{{
		ID:"allow-web",Family:4,Direction:"input",Action:"accept",Protocol:ProtocolTCP,DestinationPort:443,
	}}}
	plan,err:=driver.Plan(context.Background(),Contract{},contract)
	if err!=nil{t.Fatal(err)}
	if err:=driver.Preflight(context.Background(),plan);err!=nil{t.Fatal(err)}
	if _,err:=driver.Apply(context.Background(),plan);err!=nil{t.Fatal(err)}
	if err:=driver.HealthCheck(context.Background(),contract);err!=nil{t.Fatal(err)}

	var document struct{Nftables []map[string]json.RawMessage}
	if err:=json.Unmarshal(runner.tableJSON,&document);err!=nil{t.Fatal(err)}
	for index,entry:=range document.Nftables{
		raw,ok:=entry["chain"];if !ok{continue}
		var chain map[string]any
		if err:=json.Unmarshal(raw,&chain);err!=nil{t.Fatal(err)}
		if chain["name"]=="input"{chain["hook"]="forward";document.Nftables[index]["chain"],_=json.Marshal(chain)}
	}
	runner.tableJSON,_=json.Marshal(document)
	if err:=driver.HealthCheck(context.Background(),contract);err==nil||!strings.Contains(err.Error(),"configuration"){
		t.Fatalf("expected modified nftables chain to be reported as drift, got %v",err)
	}
}

func TestProtectedListenerChecksAllResolvedAddressFamilies(t *testing.T) {
	reservation:=Reservation{
		Name:"dual-stack-hostname",Address:"192.0.2.10",Port:8443,Protocol:ProtocolTCP,
		ResolvedAddresses:[]string{"192.0.2.10","2001:db8::10"},
	}
	if !firewallFamilyMayMatchReservation(6,reservation){
		t.Fatal("IPv6 rule must be checked against the listener's resolved IPv6 address")
	}
	if !firewallDestinationMayMatchReservation("2001:db8::/32",reservation){
		t.Fatal("IPv6 destination prefix overlaps a resolved protected listener")
	}
	if firewallDestinationMayMatchReservation("198.51.100.0/24",reservation){
		t.Fatal("unrelated IPv4 prefix must not match the protected listener")
	}
}

func TestManagedSNATValidationAndRendering(t *testing.T) {
	rule:=ManagedSNATRule{ID:"private-egress",Source:"10.80.0.0/16",OutputInterface:"wan0"}
	if err:=validateManagedSNATRule(rule);err!=nil{t.Fatalf("valid masquerade rule rejected: %v",err)}
	line,err:=renderNFTSNATRule(rule);if err!=nil{t.Fatal(err)}
	if !strings.Contains(line,"postrouting ip saddr 10.80.0.0/16 oifname \"wan0\" masquerade")||
		!strings.Contains(line,"fw-nm:snat:private-egress"){
		t.Fatalf("unexpected masquerade rule: %s",line)
	}
	rule.ToAddress="203.0.113.10"
	line,err=renderNFTSNATRule(rule);if err!=nil{t.Fatal(err)}
	if !strings.Contains(line,"snat to 203.0.113.10"){t.Fatalf("unexpected fixed SNAT rule: %s",line)}
	rule.ToAddress="2001:db8::10"
	if err:=validateManagedSNATRule(rule);err==nil{t.Fatal("expected mixed address family rejection")}
}

func TestManagedSNATRemovalRequiresApproval(t *testing.T) {
	previous:=Contract{ManagedSNATRules:[]ManagedSNATRule{{
		ID:"egress",Source:"10.80.0.0/16",OutputInterface:"wan0",
	}}}
	if err:=ValidateTransition(previous,Contract{},nil);err==nil||!strings.Contains(err.Error(),"snat:egress"){
		t.Fatalf("expected explicit SNAT removal approval, got %v",err)
	}
	if err:=ValidateTransition(previous,Contract{},[]string{"snat:egress"});err!=nil{
		t.Fatalf("approved SNAT removal rejected: %v",err)
	}
}

func TestNFTablesDriverPlansAndAppliesSNATPostroutingChain(t *testing.T) {
	runner:=&nftTestRunner{}
	driver:=NewNFTablesDriver(runner)
	desired:=Contract{ManagedSNATRules:[]ManagedSNATRule{{
		ID:"private-egress",Source:"10.80.0.0/16",OutputInterface:"wan0",
	}}}
	plan,err:=driver.Plan(context.Background(),Contract{},desired)
	if err!=nil{t.Fatal(err)}
	if len(plan.Changes)!=1||plan.Changes[0].Resource!="snat:private-egress"{
		t.Fatalf("unexpected SNAT plan: %#v",plan.Changes)
	}
	if err:=driver.Preflight(context.Background(),plan);err!=nil{t.Fatal(err)}
	token,err:=driver.Apply(context.Background(),plan)
	if err!=nil{t.Fatal(err)}
	postroutingCreated:=false
	for _,script:=range runner.scripts{if strings.Contains(script,"postrouting { type nat hook postrouting priority srcnat; policy accept; }"){postroutingCreated=true;break}}
	if !postroutingCreated{
		t.Fatalf("postrouting SNAT chain was not created in any nftables batch: %#v",runner.scripts)
	}
	if err:=driver.HealthCheck(context.Background(),desired);err!=nil{t.Fatal(err)}
	if err:=driver.Rollback(context.Background(),plan,token);err!=nil{t.Fatal(err)}
	if runner.exists{t.Fatal("SNAT rollback did not remove the manager-owned table")}
}

func TestManagedSNATRejectsDuplicateSelectorsWithoutPriority(t *testing.T) {
	contract:=Contract{ManagedSNATRules:[]ManagedSNATRule{
		{ID:"first",Source:"10.80.0.0/16",OutputInterface:"wan0",ToAddress:"203.0.113.10"},
		{ID:"second",Source:"10.80.0.0/16",OutputInterface:"wan0",ToAddress:"203.0.113.11"},
	}}
	if err:=ValidateContract(contract);err==nil||!strings.Contains(err.Error(),"identical selectors"){
		t.Fatalf("expected duplicate SNAT selectors to be rejected, got %v",err)
	}
}
