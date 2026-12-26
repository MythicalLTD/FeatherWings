package networkmanager

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	ipv4ForwardingSysctl = "net.ipv4.ip_forward"
	ipv6ForwardingSysctl = "net.ipv6.conf.all.forwarding"
)

const forwardingConfigMarker = "# Managed by FeatherWings Network Manager. Do not edit."
// DefaultForwardingConfigPath is the owned sysctl.d drop-in used by Wings.
const DefaultForwardingConfigPath = "/etc/sysctl.d/90-featherwings-network-manager.conf"

type forwardingState struct {
	Baseline map[string]bool
	Target map[string]bool
	ConfigPath string
	ConfigBaseline []byte
	ConfigExisted bool
	ConfigTarget []byte
	ConfigTargetExists bool
}

type IPForwardingDriver struct {
	runner CommandRunner
	configPath string
}

func NewIPForwardingDriver(runner CommandRunner) *IPForwardingDriver {
	if runner == nil {
		runner = ExecCommandRunner()
		return &IPForwardingDriver{runner: runner, configPath: DefaultForwardingConfigPath}
	}
	return &IPForwardingDriver{runner: runner}
}

// NewPersistentIPForwardingDriver enables persistent sysctl.d management at an
// explicit absolute path. Existing unowned files are never adopted.
func NewPersistentIPForwardingDriver(runner CommandRunner, configPath string) (*IPForwardingDriver, error) {
	if runner == nil { runner = ExecCommandRunner() }
	configPath = filepath.Clean(strings.TrimSpace(configPath))
	if configPath == "." || configPath == "" || !filepath.IsAbs(configPath) {
		return nil, fmt.Errorf("persistent forwarding configuration path must be absolute")
	}
	return &IPForwardingDriver{runner: runner, configPath: configPath}, nil
}
func (d *IPForwardingDriver) Name()string{return "linux-forwarding"}

func (d *IPForwardingDriver) Plan(ctx context.Context,previous,desired Contract)(DriverPlan,error){
	target:=forwardingTargets(desired.ManagedForwarding)
	changes:=make([]Change,0,len(target)+2)
	state:=forwardingState{Baseline:make(map[string]bool,len(target)),Target:target}
	if runtime.GOOS!="linux" {
		if len(target)>0{return DriverPlan{},fmt.Errorf("managed IP forwarding is supported only on Linux")}
		if previous.ManagedForwarding!=nil {
			changes=append(changes,Change{Resource:"forwarding:policy",Action:"release",Risk:"low"})
		}
	}else{
		if len(target)>0 {
			path,err:=d.runner.LookPath("sysctl");if err!=nil{return DriverPlan{},fmt.Errorf("sysctl is required for managed IP forwarding: %w",err)}
			previousTargets:=forwardingTargets(previous.ManagedForwarding)
			keys:=make([]string,0,len(target))
			for key:=range target{keys=append(keys,key)}
			sort.Strings(keys)
			for _,key:=range keys{
				value,err:=d.readValue(ctx,path,key);if err!=nil{return DriverPlan{},err}
				state.Baseline[key]=value
				if previousValue,wasManaged:=previousTargets[key];wasManaged&&value!=previousValue {
					changes=append(changes,Change{Resource:"forwarding:"+key,Action:"repair",Before:strconv.FormatBool(value),After:strconv.FormatBool(target[key]),Risk:"high"})
				}else if !wasManaged||value!=target[key] {
					changes=append(changes,Change{Resource:"forwarding:"+key,Action:"set",Before:strconv.FormatBool(value),After:strconv.FormatBool(target[key]),Risk:"high"})
				}
			}
		}
		if len(target)==0&&previous.ManagedForwarding!=nil {
			changes=append(changes,Change{Resource:"forwarding:policy",Action:"release",Risk:"low"})
		}
	}
	if d.configPath != "" && runtime.GOOS == "linux" {
		state.ConfigPath = d.configPath
		baseline, existed, err := readForwardingConfig(d.configPath)
		if err != nil { return DriverPlan{}, err }
		expectedPrevious := renderForwardingConfig(forwardingTargets(previous.ManagedForwarding))
		if existed && !bytes.Equal(baseline, expectedPrevious) {
			return DriverPlan{}, fmt.Errorf("persistent forwarding file %s is not the exact configuration owned by the previous contract; refusing to overwrite it", d.configPath)
		}
		state.ConfigBaseline = baseline
		state.ConfigExisted = existed
		state.ConfigTarget = renderForwardingConfig(target)
		state.ConfigTargetExists = len(state.ConfigTarget) > 0
		if existed != state.ConfigTargetExists || !bytes.Equal(baseline, state.ConfigTarget) {
			changes = append(changes, Change{Resource:"forwarding:persistence", Action:"persist", Risk:"high"})
		}
	}
	opaque,err:=json.Marshal(state);if err!=nil{return DriverPlan{},fmt.Errorf("encode forwarding plan: %w",err)}
	return DriverPlan{Driver:d.Name(),Changes:changes,Opaque:opaque},nil
}

func (d *IPForwardingDriver) Preflight(ctx context.Context,plan DriverPlan)error{
	if len(plan.Changes)==0{return nil}
	var state forwardingState
	if err:=json.Unmarshal(plan.Opaque,&state);err!=nil{return fmt.Errorf("decode forwarding plan: %w",err)}
	if runtime.GOOS != "linux" && (len(state.Target) > 0 || state.ConfigPath != "") { return fmt.Errorf("managed IP forwarding is supported only on Linux") }
	if len(state.Target) > 0 {
		path,err:=d.runner.LookPath("sysctl");if err!=nil{return fmt.Errorf("locate sysctl: %w",err)}
		for key,baseline:=range state.Baseline{
			current,err:=d.readValue(ctx,path,key);if err!=nil{return err}
			if current!=baseline{return fmt.Errorf("%s changed after the network plan was prepared",key)}
		}
	}
	if state.ConfigPath != "" { return verifyForwardingConfigValue(state.ConfigPath, state.ConfigBaseline, state.ConfigExisted) }
	return nil
}

func (d *IPForwardingDriver) Apply(ctx context.Context,plan DriverPlan)(RollbackToken,error){
	if len(plan.Changes)==0{return nil,nil}
	var state forwardingState
	if err:=json.Unmarshal(plan.Opaque,&state);err!=nil{return nil,fmt.Errorf("decode forwarding plan: %w",err)}
	if len(state.Target) == 0 && state.ConfigPath == "" { return nil, nil }
	if runtime.GOOS != "linux" { return nil, fmt.Errorf("managed IP forwarding is supported only on Linux") }
	token,err:=json.Marshal(state);if err!=nil{return nil,fmt.Errorf("encode forwarding rollback token: %w",err)}
	if len(state.Target) > 0 {
		path,err:=d.runner.LookPath("sysctl");if err!=nil{return nil,fmt.Errorf("locate sysctl: %w",err)}
		keys:=make([]string,0,len(state.Target));for key:=range state.Target{keys=append(keys,key)};sort.Strings(keys)
		for key,baseline:=range state.Baseline{
			current,readErr:=d.readValue(ctx,path,key);if readErr!=nil{return nil,readErr}
			if current!=baseline{return nil,fmt.Errorf("%s changed after preflight; refusing to apply forwarding policy",key)}
		}
		for _,key:=range keys{
			target:=state.Target[key]
			if state.Baseline[key]==target{continue}
			if _,err:=d.runner.Run(ctx,path,"-w",key+"="+boolToSysctl(target));err!=nil{return RollbackToken(token),fmt.Errorf("set %s: %w",key,err)}
		}
	}
	if state.ConfigPath != "" {
		if err := verifyForwardingConfigBaseline(state); err != nil { return RollbackToken(token), err }
		var persistErr error
		if state.ConfigTargetExists {
			persistErr = writeForwardingConfig(state.ConfigPath, state.ConfigTarget, state.ConfigBaseline, state.ConfigExisted)
		} else {
			persistErr = removeForwardingConfig(state.ConfigPath, state.ConfigBaseline, state.ConfigExisted)
		}
		if persistErr != nil { return RollbackToken(token), fmt.Errorf("persist forwarding sysctls: %w", persistErr) }
	}
	return RollbackToken(token),nil
}

func (d *IPForwardingDriver) HealthCheckPlan(ctx context.Context, desired Contract, plan DriverPlan) error {
	if err := d.HealthCheck(ctx, desired); err != nil { return err }
	if len(plan.Opaque) == 0 { return nil }
	var state forwardingState
	if err := json.Unmarshal(plan.Opaque, &state); err != nil { return fmt.Errorf("decode forwarding health-check plan: %w", err) }
	if state.ConfigPath != "" {
		target := renderForwardingConfig(forwardingTargets(desired.ManagedForwarding))
		return verifyForwardingConfigValue(state.ConfigPath, target, len(target) > 0)
	}
	return nil
}

// RecoveryCheckPlan verifies the sysctl values and persistence file against
// the baseline captured before an interrupted transaction began.
func (d *IPForwardingDriver) RecoveryCheckPlan(ctx context.Context, previous Contract, plan DriverPlan) error {
	var state forwardingState
	if len(plan.Opaque) > 0 {
		if err := json.Unmarshal(plan.Opaque, &state); err != nil { return fmt.Errorf("decode forwarding recovery plan: %w", err) }
	}
	target := forwardingTargets(previous.ManagedForwarding)
	if len(target) > 0 {
		if runtime.GOOS != "linux" { return fmt.Errorf("managed IP forwarding is supported only on Linux") }
		path, err := d.runner.LookPath("sysctl")
		if err != nil { return fmt.Errorf("locate sysctl for forwarding recovery: %w", err) }
		for key, want := range target {
			got, err := d.readValue(ctx, path, key)
			if err != nil { return err }
			if got != want { return fmt.Errorf("%s is %t after interrupted transaction; expected previous contract value %t", key, got, want) }
		}
	}
	if state.ConfigPath != "" { return verifyForwardingConfigValue(state.ConfigPath, state.ConfigBaseline, state.ConfigExisted) }
	return nil
}

func (d *IPForwardingDriver) HealthCheck(ctx context.Context,desired Contract)error{
	target:=forwardingTargets(desired.ManagedForwarding)
	if len(target)>0 {
		if runtime.GOOS!="linux"{return fmt.Errorf("managed IP forwarding is supported only on Linux")}
		path,err:=d.runner.LookPath("sysctl");if err!=nil{return fmt.Errorf("locate sysctl for forwarding health check: %w",err)}
		for key,want:=range target{
			got,err:=d.readValue(ctx,path,key);if err!=nil{return err}
			if got!=want{return fmt.Errorf("%s is %t; the managed contract requires %t",key,got,want)}
		}
	}
	if d.configPath != "" && runtime.GOOS == "linux" {
		want := renderForwardingConfig(target)
		return verifyForwardingConfigValue(d.configPath, want, len(want) > 0)
	}
	return nil
}

func (d *IPForwardingDriver) Rollback(ctx context.Context,_ DriverPlan,token RollbackToken)error{
	if len(token)==0{return nil}
	var state forwardingState
	if err:=json.Unmarshal(token,&state);err!=nil{return fmt.Errorf("decode forwarding rollback token: %w",err)}
	if len(state.Target) > 0 {
		if runtime.GOOS!="linux"{return fmt.Errorf("managed IP forwarding is supported only on Linux")}
		path,err:=d.runner.LookPath("sysctl");if err!=nil{return fmt.Errorf("locate sysctl for forwarding rollback: %w",err)}
		for key,baseline:=range state.Baseline{
			current,err:=d.readValue(ctx,path,key);if err!=nil{return err}
			target,managed:=state.Target[key]
			if !managed||current==baseline{continue}
			if current!=target{return fmt.Errorf("refusing to roll back %s because its live value drifted from the transaction",key)}
			if _,err:=d.runner.Run(ctx,path,"-w",key+"="+boolToSysctl(baseline));err!=nil{return fmt.Errorf("restore %s: %w",key,err)}
		}
	}
	if state.ConfigPath != "" { return restoreForwardingConfig(state) }
	return nil
}

func forwardingTargets(policy *ManagedForwardingPolicy)map[string]bool{
	out:=make(map[string]bool,2)
	if policy==nil{return out}
	if policy.IPv4!=nil{out[ipv4ForwardingSysctl]=*policy.IPv4}
	if policy.IPv6!=nil{out[ipv6ForwardingSysctl]=*policy.IPv6}
	return out
}
func (d *IPForwardingDriver) readValue(ctx context.Context,path,key string)(bool,error){
	output,err:=d.runner.Run(ctx,path,"-n",key);if err!=nil{return false,fmt.Errorf("read %s: %w",key,err)}
	value:=strings.TrimSpace(string(output))
	switch value{case "1","true":return true,nil;case "0","false":return false,nil;default:return false,fmt.Errorf("sysctl returned invalid value %q for %s",value,key)}
}
func boolToSysctl(value bool)string{if value{return "1"};return "0"}
func renderForwardingConfig(target map[string]bool) []byte {
	if len(target) == 0 { return nil }
	keys := make([]string, 0, len(target))
	for key := range target { keys = append(keys, key) }
	sort.Strings(keys)
	var builder strings.Builder
	builder.WriteString(forwardingConfigMarker + "\n")
	for _, key := range keys { builder.WriteString(key + " = " + boolToSysctl(target[key]) + "\n") }
	return []byte(builder.String())
}

func readForwardingConfig(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) { return nil, false, nil }
	if err != nil { return nil, false, fmt.Errorf("inspect persistent forwarding file %s: %w", path, err) }
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() { return nil, false, fmt.Errorf("persistent forwarding path %s must be a regular, non-symlink file", path) }
	if info.Size() > 4096 { return nil, false, fmt.Errorf("persistent forwarding file %s exceeds size limit", path) }
	content, err := os.ReadFile(path)
	if err != nil { return nil, false, fmt.Errorf("read persistent forwarding file %s: %w", path, err) }
	return content, true, nil
}

func verifyForwardingConfigValue(path string, expected []byte, expectedExists bool) error {
	current, exists, err := readForwardingConfig(path)
	if err != nil { return err }
	if exists != expectedExists || !bytes.Equal(current, expected) { return fmt.Errorf("persistent forwarding file %s changed outside the current transaction", path) }
	return nil
}

func verifyForwardingConfigBaseline(state forwardingState) error {
	if state.ConfigPath == "" { return nil }
	return verifyForwardingConfigValue(state.ConfigPath, state.ConfigBaseline, state.ConfigExisted)
}

func writeForwardingConfig(path string, content, expected []byte, expectedExists bool) error {
	if err := verifyForwardingConfigValue(path, expected, expectedExists); err != nil { return err }
	if len(content) == 0 || !bytes.HasPrefix(content, []byte(forwardingConfigMarker+"\n")) { return fmt.Errorf("refusing to write an invalid or unowned persistent forwarding configuration") }
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil { return fmt.Errorf("create sysctl configuration directory: %w", err) }
	tmp, err := os.CreateTemp(filepath.Dir(path), ".featherwings-forwarding-*.tmp")
	if err != nil { return fmt.Errorf("create temporary forwarding configuration: %w", err) }
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0644); err != nil { tmp.Close(); return err }
	if _, err := tmp.Write(content); err != nil { tmp.Close(); return err }
	if err := tmp.Sync(); err != nil { tmp.Close(); return err }
	if err := tmp.Close(); err != nil { return err }
	if err := os.Rename(tmpPath, path); err != nil { return fmt.Errorf("publish persistent forwarding configuration: %w", err) }
	return syncForwardingDirectory(filepath.Dir(path))
}

func removeForwardingConfig(path string, expected []byte, expectedExists bool) error {
	if !expectedExists { return verifyForwardingConfigValue(path, nil, false) }
	if err := verifyForwardingConfigValue(path, expected, true); err != nil { return err }
	if !bytes.HasPrefix(expected, []byte(forwardingConfigMarker+"\n")) { return fmt.Errorf("refusing to remove unowned persistent forwarding file %s", path) }
	if err := os.Remove(path); err != nil { return fmt.Errorf("remove persistent forwarding configuration: %w", err) }
	return syncForwardingDirectory(filepath.Dir(path))
}

func restoreForwardingConfig(state forwardingState) error {
	current, exists, err := readForwardingConfig(state.ConfigPath)
	if err != nil { return err }
	if exists == state.ConfigExisted && bytes.Equal(current, state.ConfigBaseline) { return nil }
	if exists != state.ConfigTargetExists || !bytes.Equal(current, state.ConfigTarget) { return fmt.Errorf("refusing to restore persistent forwarding file %s because it drifted from the transaction", state.ConfigPath) }
	if state.ConfigExisted { return writeForwardingConfig(state.ConfigPath, state.ConfigBaseline, state.ConfigTarget, state.ConfigTargetExists) }
	return removeForwardingConfig(state.ConfigPath, state.ConfigTarget, state.ConfigTargetExists)
}

func syncForwardingDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil { return err }
	defer dir.Close()
	if err := dir.Sync(); err != nil { return fmt.Errorf("sync sysctl configuration directory: %w", err) }
	return nil
}
