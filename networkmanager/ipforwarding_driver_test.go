package networkmanager

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
)

type forwardingFakeRunner struct {
	values   map[string]bool
	commands []string
}

func newForwardingFakeRunner() *forwardingFakeRunner {
	return &forwardingFakeRunner{values: map[string]bool{ipv4ForwardingSysctl: false, ipv6ForwardingSysctl: false}}
}
func (f *forwardingFakeRunner) LookPath(name string) (string, error) {
	if name != "sysctl" {
		return "", fmt.Errorf("not found: %s", name)
	}
	return "/sbin/sysctl", nil
}
func (f *forwardingFakeRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	f.commands = append(f.commands, strings.Join(args, " "))
	if len(args) == 2 && args[0] == "-n" {
		value, ok := f.values[args[1]]
		if !ok {
			return nil, fmt.Errorf("unknown sysctl %s", args[1])
		}
		return []byte(boolToSysctl(value)), nil
	}
	if len(args) == 2 && args[0] == "-w" {
		pair := strings.SplitN(args[1], "=", 2)
		if len(pair) != 2 {
			return nil, fmt.Errorf("invalid assignment")
		}
		f.values[pair[0]] = pair[1] == "1"
		return []byte(args[1]), nil
	}
	return nil, fmt.Errorf("unexpected sysctl arguments: %v", args)
}
func boolPointer(value bool) *bool { return &value }

func TestIPForwardingDriverApplyHealthAndRollback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("kernel sysctl driver tests are Linux-only")
	}
	runner := newForwardingFakeRunner()
	driver := NewIPForwardingDriver(runner)
	desired := Contract{ManagedForwarding: &ManagedForwardingPolicy{IPv4: boolPointer(true), IPv6: boolPointer(true)}}
	plan, err := driver.Plan(context.Background(), Contract{}, desired)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Changes) != 2 {
		t.Fatalf("expected two forwarding changes, got %#v", plan.Changes)
	}
	if err := driver.Preflight(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	token, err := driver.Apply(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	if !runner.values[ipv4ForwardingSysctl] || !runner.values[ipv6ForwardingSysctl] {
		t.Fatal("forwarding sysctls were not enabled")
	}
	if err := driver.HealthCheck(context.Background(), desired); err != nil {
		t.Fatal(err)
	}
	if err := driver.Rollback(context.Background(), plan, token); err != nil {
		t.Fatal(err)
	}
	if runner.values[ipv4ForwardingSysctl] || runner.values[ipv6ForwardingSysctl] {
		t.Fatal("forwarding sysctls were not restored")
	}
}

func TestIPForwardingDriverFailsClosedOnDrift(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("kernel sysctl driver tests are Linux-only")
	}
	runner := newForwardingFakeRunner()
	driver := NewIPForwardingDriver(runner)
	desired := Contract{ManagedForwarding: &ManagedForwardingPolicy{IPv4: boolPointer(true)}}
	plan, err := driver.Plan(context.Background(), Contract{}, desired)
	if err != nil {
		t.Fatal(err)
	}
	runner.values[ipv4ForwardingSysctl] = true
	if err := driver.Preflight(context.Background(), plan); err == nil || !strings.Contains(err.Error(), "changed after") {
		t.Fatalf("expected preflight drift error, got %v", err)
	}
}

func TestForwardingPolicyMustSpecifyAtLeastOneFamily(t *testing.T) {
	if err := ValidateContract(Contract{ManagedForwarding: &ManagedForwardingPolicy{}}); err == nil {
		t.Fatal("expected empty forwarding policy rejection")
	}
	if err := ValidateContract(Contract{ManagedForwarding: &ManagedForwardingPolicy{IPv4: boolPointer(false)}}); err != nil {
		t.Fatalf("valid forwarding policy rejected: %v", err)
	}
}

func TestForwardingPolicyRemovalRequiresApproval(t *testing.T) {
	previous := Contract{ManagedForwarding: &ManagedForwardingPolicy{IPv4: boolPointer(true)}}
	if err := ValidateTransition(previous, Contract{}, nil); err == nil || !strings.Contains(err.Error(), "forwarding:policy") {
		t.Fatalf("expected forwarding policy removal approval, got %v", err)
	}
	if err := ValidateTransition(previous, Contract{}, []string{"forwarding:policy"}); err != nil {
		t.Fatalf("approved forwarding policy removal rejected: %v", err)
	}
}

func TestPersistentIPForwardingDriverPersistsAndRollsBack(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("sysctl persistence is Linux-only")
	}
	runner := newForwardingFakeRunner()
	configPath := t.TempDir() + "/90-featherwings-network-manager.conf"
	driver, err := NewPersistentIPForwardingDriver(runner, configPath)
	if err != nil {
		t.Fatal(err)
	}
	desired := Contract{ManagedForwarding: &ManagedForwardingPolicy{IPv4: boolPointer(true)}}
	plan, err := driver.Plan(context.Background(), Contract{}, desired)
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.Preflight(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	token, err := driver.Apply(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	expected := forwardingConfigMarker + "\n" + ipv4ForwardingSysctl + " = 1\n"
	if string(content) != expected {
		t.Fatalf("unexpected persistent forwarding config: %q", content)
	}
	if err := driver.HealthCheck(context.Background(), desired); err != nil {
		t.Fatal(err)
	}
	if err := driver.Rollback(context.Background(), plan, token); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("expected rollback to remove owned drop-in, stat error: %v", err)
	}
	if runner.values[ipv4ForwardingSysctl] {
		t.Fatal("expected runtime forwarding value to be rolled back")
	}
}

func TestPersistentIPForwardingDriverRefusesUnownedFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("sysctl persistence is Linux-only")
	}
	runner := newForwardingFakeRunner()
	configPath := t.TempDir() + "/90-featherwings-network-manager.conf"
	if err := os.WriteFile(configPath, []byte("# administrator managed\nnet.ipv4.ip_forward = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	driver, err := NewPersistentIPForwardingDriver(runner, configPath)
	if err != nil {
		t.Fatal(err)
	}
	desired := Contract{ManagedForwarding: &ManagedForwardingPolicy{IPv4: boolPointer(true)}}
	if _, err := driver.Plan(context.Background(), Contract{}, desired); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("expected unowned file rejection, got %v", err)
	}
}

func TestPersistentIPForwardingDriverDetectsFileDrift(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("sysctl persistence is Linux-only")
	}
	runner := newForwardingFakeRunner()
	configPath := t.TempDir() + "/90-featherwings-network-manager.conf"
	driver, err := NewPersistentIPForwardingDriver(runner, configPath)
	if err != nil {
		t.Fatal(err)
	}
	desired := Contract{ManagedForwarding: &ManagedForwardingPolicy{IPv4: boolPointer(true)}}
	plan, err := driver.Plan(context.Background(), Contract{}, desired)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(forwardingConfigMarker+"\nnet.ipv4.ip_forward = 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := driver.Preflight(context.Background(), plan); err == nil || !strings.Contains(err.Error(), "changed outside") {
		t.Fatalf("expected persistent file drift rejection, got %v", err)
	}
}