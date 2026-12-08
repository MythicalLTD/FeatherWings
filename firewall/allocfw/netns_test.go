//go:build allocfw_netns

package allocfw

// These tests run real iptables and ip6tables commands. They are only built
// with the allocfw_netns tag and must run as root inside a throwaway network
// namespace, for example:
//
//	sudo unshare -n go test -tags allocfw_netns ./firewall/allocfw/ -run Netns
//
// They refuse to run when the namespace has interfaces other than loopback,
// so they never touch the firewall of a real host.

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mythicalltd/featherwings/environment"
)

func requireNetns(t *testing.T) Runner {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root in a separate network namespace")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifaces {
		if i.Name != "lo" {
			t.Fatalf("refusing to run: interface %s exists, this does not look like an empty network namespace", i.Name)
		}
	}
	return ExecRunner()
}

func sh(t *testing.T, r Runner, bin string, args ...string) string {
	t.Helper()
	out, err := r.Run(context.Background(), nil, bin, args...)
	if err != nil {
		t.Fatalf("%s %v: %v", bin, args, err)
	}
	return string(out)
}

func save(t *testing.T, r Runner, bin string) string {
	t.Helper()
	var b strings.Builder
	for _, c := range []string{"INPUT", "FORWARD", "OUTPUT", ParentChain} {
		b.WriteString(sh(t, r, bin, "-S", c))
	}
	if out, err := r.Run(context.Background(), nil, bin, "-S", specForBin(bin).Chain); err == nil {
		b.Write(out)
	}
	return b.String()
}

func specForBin(bin string) familySpec {
	if bin == "ip6tables" {
		return specFor(IPv6)
	}
	return specFor(IPv4)
}

func TestNetnsReconcile(t *testing.T) {
	r := requireNetns(t)

	// A fake Docker setup with an admin policy that drops published ports.
	for _, bin := range []string{"iptables", "ip6tables"} {
		sh(t, r, bin, "-N", ParentChain)
		sh(t, r, bin, "-A", "FORWARD", "-j", ParentChain)
		sh(t, r, bin, "-A", ParentChain, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN")
		sh(t, r, bin, "-A", ParentChain, "-i", "eth0", "-j", "DROP")
		sh(t, r, bin, "-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT")
	}
	foreign4 := sh(t, r, "iptables", "-S", "INPUT")

	allocs := []environment.Allocations{{Mappings: map[string][]int{
		"0.0.0.0":     {25565, 25566},
		"203.0.113.5": {19132},
		"::":          {25565},
	}}}
	enabled := true
	rec := New(Options{
		Runner:      r,
		Allocations: func() []environment.Allocations { return allocs },
		Settings:    func() Settings { return Settings{Enabled: enabled, Backend: "auto"} },
		StatePath:   filepath.Join(t.TempDir(), "state.json"),
	})
	ctx := context.Background()

	p, err := rec.Reconcile(ctx, false)
	if err != nil || !p.Changed {
		t.Fatalf("first reconcile: %v %+v", err, p)
	}
	parent := sh(t, r, "iptables", "-S", ParentChain)
	t.Logf("DOCKER-USER after reconcile:\n%s", parent)
	t.Logf("FEATHER-ALLOC:\n%s", sh(t, r, "iptables", "-S", "FEATHER-ALLOC"))
	t.Logf("FEATHER-ALLOC6:\n%s", sh(t, r, "ip6tables", "-S", "FEATHER-ALLOC6"))
	// The jump goes before the first rule that ends DOCKER-USER (here the
	// RETURN for established traffic), so it is always reached before the DROP.
	lines := strings.Split(strings.TrimSpace(parent), "\n")
	if len(lines) != 4 || !strings.Contains(lines[1], "-j FEATHER-ALLOC") || !strings.Contains(lines[3], "-j DROP") {
		t.Fatalf("jump not placed before the DROP rule:\n%s", parent)
	}
	chain := sh(t, r, "iptables", "-S", "FEATHER-ALLOC")
	for _, want := range []string{"-p tcp", "-p udp", "25565:25566", "203.0.113.5", "19132", "featherwings-alloc", "-j ACCEPT"} {
		if !strings.Contains(chain, want) {
			t.Errorf("FEATHER-ALLOC misses %q:\n%s", want, chain)
		}
	}
	if !strings.Contains(sh(t, r, "ip6tables", "-S", "FEATHER-ALLOC6"), "--ctorigdstport 25565") {
		t.Error("FEATHER-ALLOC6 misses port 25565")
	}

	// Idempotent: a second run changes nothing.
	before4, before6 := save(t, r, "iptables"), save(t, r, "ip6tables")
	if p, err := rec.Reconcile(ctx, false); err != nil || p.Changed || !p.InSync {
		t.Fatalf("second reconcile: %v %+v", err, p)
	}
	if save(t, r, "iptables") != before4 || save(t, r, "ip6tables") != before6 {
		t.Fatal("rules changed on the second reconcile")
	}

	// Drift: jump deleted, a duplicate jump and a foreign rule in our chain.
	sh(t, r, "iptables", "-D", ParentChain, "-m", "comment", "--comment", Comment, "-j", "FEATHER-ALLOC")
	sh(t, r, "ip6tables", "-I", ParentChain, "1", "-m", "comment", "--comment", Comment, "-j", "FEATHER-ALLOC6")
	sh(t, r, "iptables", "-A", "FEATHER-ALLOC", "-p", "tcp", "--dport", "3306", "-j", "ACCEPT")
	if p, err := rec.Reconcile(ctx, false); err != nil || !p.Changed {
		t.Fatalf("heal: %v %+v", err, p)
	}
	if save(t, r, "iptables") != before4 {
		t.Fatalf("ipv4 not healed:\n%s\nwant:\n%s", save(t, r, "iptables"), before4)
	}
	if n := strings.Count(sh(t, r, "ip6tables", "-S", ParentChain), "-j FEATHER-ALLOC6"); n != 1 {
		t.Fatalf("ipv6 jumps after heal: %d", n)
	}

	// Allocation change.
	allocs = []environment.Allocations{{Mappings: map[string][]int{"0.0.0.0": {30000}}}}
	if _, err := rec.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	chain = sh(t, r, "iptables", "-S", "FEATHER-ALLOC")
	if strings.Contains(chain, "25565") || !strings.Contains(chain, "30000") {
		t.Fatalf("chain not updated:\n%s", chain)
	}

	// Toggle off removes everything we created and nothing else.
	enabled = false
	if p, err := rec.Reconcile(ctx, false); err != nil || !p.Changed {
		t.Fatalf("disable: %v %+v", err, p)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		spec := specForBin(bin)
		if _, err := r.Run(ctx, nil, bin, "-S", spec.Chain); err == nil {
			t.Errorf("%s: chain %s still exists", bin, spec.Chain)
		}
		parent := sh(t, r, bin, "-S", ParentChain)
		if strings.Contains(parent, "FEATHER-ALLOC") || !strings.Contains(parent, "-j DROP") || !strings.Contains(parent, "RELATED,ESTABLISHED") {
			t.Errorf("%s: DOCKER-USER after disable:\n%s", bin, parent)
		}
	}
	if sh(t, r, "iptables", "-S", "INPUT") != foreign4 {
		t.Error("INPUT changed")
	}
}
