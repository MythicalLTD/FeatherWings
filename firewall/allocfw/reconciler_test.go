package allocfw

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mythicalltd/featherwings/environment"
)

type testEnv struct {
	fake    *fakeTables
	r       *Reconciler
	allocs  []environment.Allocations
	enabled bool
	backend string
	state   string
}

func newTestEnv(t *testing.T) *testEnv {
	e := &testEnv{fake: newFakeTables(t), enabled: true, backend: "auto"}
	e.state = filepath.Join(t.TempDir(), "allocation-firewall.json")
	e.allocs = []environment.Allocations{{Mappings: map[string][]int{
		"0.0.0.0":     {25565, 25566},
		"2001:db8::5": {27015},
	}}}
	e.r = New(Options{
		Runner:      e.fake,
		Allocations: func() []environment.Allocations { return e.allocs },
		Settings:    func() Settings { return Settings{Enabled: e.enabled, Backend: e.backend} },
		StatePath:   e.state,
	})
	return e
}

func (e *testEnv) reconcile(t *testing.T, dryRun bool) Plan {
	t.Helper()
	p, err := e.r.Reconcile(context.Background(), dryRun)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return p
}

func TestReconcileCreatesChainAndJump(t *testing.T) {
	e := newTestEnv(t)
	// An existing admin rule that must stay where it is.
	v4 := e.fake.families["iptables"]
	v4.chains[ParentChain] = []string{"-s 198.51.100.0/24 -j ACCEPT", "-i eth0 -j DROP"}

	p := e.reconcile(t, false)
	if !p.Changed || p.Desired != 6 {
		t.Fatalf("unexpected plan %+v", p)
	}
	wantParent := []string{
		"-s 198.51.100.0/24 -j ACCEPT",
		"-m comment --comment featherwings-alloc -j FEATHER-ALLOC",
		"-i eth0 -j DROP",
	}
	if !reflect.DeepEqual(v4.chains[ParentChain], wantParent) {
		t.Fatalf("DOCKER-USER = %v", v4.chains[ParentChain])
	}
	wantChain := []string{
		"-p tcp -m conntrack --ctstate DNAT --ctorigdstport 25565:25566 -m comment --comment featherwings-alloc -j ACCEPT",
		"-p udp -m conntrack --ctstate DNAT --ctorigdstport 25565:25566 -m comment --comment featherwings-alloc -j ACCEPT",
	}
	if !reflect.DeepEqual(v4.chains["FEATHER-ALLOC"], wantChain) {
		t.Fatalf("FEATHER-ALLOC = %v", v4.chains["FEATHER-ALLOC"])
	}
	v6 := e.fake.families["ip6tables"]
	if len(v6.chains["FEATHER-ALLOC6"]) != 2 || !strings.Contains(v6.chains["FEATHER-ALLOC6"][0], "--ctorigdst 2001:db8::5 --ctorigdstport 27015") {
		t.Fatalf("FEATHER-ALLOC6 = %v", v6.chains["FEATHER-ALLOC6"])
	}
	if _, err := os.Stat(e.state); err != nil {
		t.Fatalf("state file not written: %v", err)
	}
}

func TestReconcileIsIdempotent(t *testing.T) {
	e := newTestEnv(t)
	e.reconcile(t, false)
	writes := e.fake.writes
	before := snapshot(e.fake)

	p := e.reconcile(t, false)
	if p.Changed || !p.InSync {
		t.Fatalf("second reconcile changed something: %+v", p)
	}
	if e.fake.writes != writes {
		t.Fatalf("second reconcile rewrote the chain")
	}
	if !reflect.DeepEqual(before, snapshot(e.fake)) {
		t.Fatalf("rules changed on the second run")
	}
}

func TestReconcileFollowsAllocations(t *testing.T) {
	e := newTestEnv(t)
	e.reconcile(t, false)

	e.allocs = []environment.Allocations{{Mappings: map[string][]int{"0.0.0.0": {30000}}}}
	dry := e.reconcile(t, true)
	if dry.Changed || dry.InSync {
		t.Fatalf("dry run should report drift without changing: %+v", dry)
	}
	fp := dry.Families[0]
	if !reflect.DeepEqual(fp.Add, []string{"tcp 30000", "udp 30000"}) || len(fp.Remove) != 4 {
		t.Fatalf("dry run diff add=%v remove=%v", fp.Add, fp.Remove)
	}
	if got := e.fake.families["iptables"].chains["FEATHER-ALLOC"]; len(got) != 2 || !strings.Contains(got[0], "25565:25566") {
		t.Fatalf("dry run changed the chain: %v", got)
	}

	e.reconcile(t, false)
	got := e.fake.families["iptables"].chains["FEATHER-ALLOC"]
	if len(got) != 2 || !strings.Contains(got[0], "--ctorigdstport 30000 ") {
		t.Fatalf("chain not updated: %v", got)
	}
	if n := len(e.fake.families["ip6tables"].chains["FEATHER-ALLOC6"]); n != 0 {
		t.Fatalf("ipv6 rules left for a removed allocation: %d", n)
	}
}

func TestReconcileHealsDrift(t *testing.T) {
	e := newTestEnv(t)
	e.reconcile(t, false)
	v4 := e.fake.families["iptables"]

	// Someone removed the jump, added a duplicate in ip6tables and edited our chain.
	v4.chains[ParentChain] = nil
	v4.chains["FEATHER-ALLOC"] = append(v4.chains["FEATHER-ALLOC"][:1:1], "-p tcp --dport 22 -j ACCEPT")
	v6 := e.fake.families["ip6tables"]
	v6.chains[ParentChain] = append(v6.chains[ParentChain], v6.chains[ParentChain][0])

	p := e.reconcile(t, false)
	if !p.Changed {
		t.Fatal("drift was not healed")
	}
	if len(v4.chains[ParentChain]) != 1 || len(v4.chains["FEATHER-ALLOC"]) != 2 || strings.Contains(strings.Join(v4.chains["FEATHER-ALLOC"], "\n"), "--dport 22") {
		t.Fatalf("ipv4 not healed: parent=%v chain=%v", v4.chains[ParentChain], v4.chains["FEATHER-ALLOC"])
	}
	if len(v6.chains[ParentChain]) != 1 {
		t.Fatalf("duplicate ipv6 jump left: %v", v6.chains[ParentChain])
	}
	if p := e.reconcile(t, false); p.Changed {
		t.Fatal("not idempotent after healing")
	}
}

func TestDisableRemovesOnlyOurRules(t *testing.T) {
	e := newTestEnv(t)
	v4 := e.fake.families["iptables"]
	v4.chains[ParentChain] = []string{"-i eth0 -j DROP"}
	v4.chains["INPUT"] = []string{"-p tcp --dport 22 -j ACCEPT"}
	e.reconcile(t, false)

	e.enabled = false
	dry := e.reconcile(t, true)
	if dry.InSync || dry.Changed {
		t.Fatalf("dry run of disable: %+v", dry)
	}
	if _, ok := v4.chains["FEATHER-ALLOC"]; !ok {
		t.Fatal("dry run removed the chain")
	}

	p := e.reconcile(t, false)
	if !p.Changed {
		t.Fatal("disable did not change anything")
	}
	for bin, fam := range e.fake.families {
		for chain := range fam.chains {
			if strings.HasPrefix(chain, "FEATHER-ALLOC") {
				t.Errorf("%s: chain %s left", bin, chain)
			}
		}
		for _, r := range fam.chains[ParentChain] {
			if strings.Contains(r, "FEATHER-ALLOC") {
				t.Errorf("%s: jump left: %s", bin, r)
			}
		}
	}
	if !reflect.DeepEqual(v4.chains[ParentChain], []string{"-i eth0 -j DROP"}) || !reflect.DeepEqual(v4.chains["INPUT"], []string{"-p tcp --dport 22 -j ACCEPT"}) {
		t.Fatalf("foreign rules changed: parent=%v input=%v", v4.chains[ParentChain], v4.chains["INPUT"])
	}
	if _, err := os.Stat(e.state); !os.IsNotExist(err) {
		t.Fatalf("state file should be removed, stat err=%v", err)
	}

	// Once cleaned up, a disabled node runs no firewall command at all.
	e.fake.commands = nil
	e.reconcile(t, false)
	e.r.Status(context.Background())
	if len(e.fake.commands) != 0 {
		t.Fatalf("commands run while disabled: %v", e.fake.commands)
	}
}

func TestUnavailableFamilies(t *testing.T) {
	e := newTestEnv(t)
	delete(e.fake.families["ip6tables"].chains, ParentChain) // Docker without ip6tables
	p := e.reconcile(t, false)
	if !p.Families[0].Available || p.Families[1].Available {
		t.Fatalf("availability: %+v", p.Families)
	}
	if !strings.Contains(p.Families[1].Reason, ParentChain) {
		t.Fatalf("reason: %q", p.Families[1].Reason)
	}
	if p.InSync {
		t.Fatal("a family with desired rules but no DOCKER-USER chain is not in sync")
	}

	e2 := newTestEnv(t)
	e2.fake.missing["iptables"] = true
	e2.fake.missing["ip6tables"] = true
	p2 := e2.reconcile(t, false)
	if p2.Changed || p2.Families[0].Available {
		t.Fatalf("missing binaries: %+v", p2)
	}
}

func TestUnsupportedBackendRemovesRules(t *testing.T) {
	e := newTestEnv(t)
	e.reconcile(t, false)
	e.backend = "ufw"
	p := e.reconcile(t, false)
	if p.EffectiveBackend != "" || !strings.Contains(p.Reason, "ufw") {
		t.Fatalf("plan: %+v", p)
	}
	if _, ok := e.fake.families["iptables"].chains["FEATHER-ALLOC"]; ok {
		t.Fatal("rules kept for an unsupported backend")
	}
}

func snapshot(f *fakeTables) map[string]map[string][]string {
	out := map[string]map[string][]string{}
	for bin, fam := range f.families {
		out[bin] = map[string][]string{}
		for c, r := range fam.chains {
			out[bin][c] = append([]string{}, r...)
		}
	}
	return out
}
