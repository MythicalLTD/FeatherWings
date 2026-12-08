package firewall

import (
	"reflect"
	"strings"
	"testing"

	"github.com/mythicalltd/featherwings/internal/models"
)

// fakeChain models one iptables chain well enough to replay the commands the
// manager builds: -C succeeds when an identical rule exists, -A/-I add one and
// -D removes one.
type fakeChain struct {
	table, chain string
	rules        []string
}

func (f *fakeChain) run(t *testing.T, args []string) bool {
	t.Helper()
	if len(args) < 4 || args[0] != "-t" {
		t.Fatalf("unexpected command %v", args)
	}
	table, action, chain := args[1], args[2], args[3]
	rest := args[4:]
	if action == "-I" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		rest = rest[1:] // position
	}
	if table != f.table || chain != f.chain {
		// A command aimed at another chain never sees these rules.
		return action != "-C"
	}
	spec := strings.Join(rest, " ")
	switch action {
	case "-C":
		for _, r := range f.rules {
			if r == spec {
				return true
			}
		}
		return false
	case "-A", "-I":
		f.rules = append(f.rules, spec)
		return true
	case "-D":
		for i, r := range f.rules {
			if r == spec {
				f.rules = append(f.rules[:i], f.rules[i+1:]...)
				return true
			}
		}
		return false
	}
	t.Fatalf("unexpected action %q", action)
	return false
}

func testRule() *models.FirewallRule {
	return &models.FirewallRule{
		ID:         7,
		ServerUUID: "0d5e7c2c-5f0b-4c4e-9c1e-1a2b3c4d5e6f",
		RemoteIP:   "203.0.113.7/32",
		ServerPort: 25565,
		Priority:   100,
		Type:       models.FirewallRuleTypeBlock,
		Protocol:   "tcp",
	}
}

// TestRuleCheckMatchesInsertedRule replays the check-then-insert sequence used
// by sync and rebuild twice and expects a single rule, which only holds when
// the check looks at the table and chain the rule is inserted into.
func TestRuleCheckMatchesInsertedRule(t *testing.T) {
	for _, position := range []int{0, 1, 3} {
		chain := &fakeChain{table: ruleTable, chain: ruleChain}
		rule := testRule()
		match, err := ruleMatchArgs(rule)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			check, err := ruleCheckArgs(rule)
			if err != nil {
				t.Fatal(err)
			}
			if chain.run(t, check) {
				continue
			}
			chain.run(t, ruleCommandArgs("-I", position, match))
		}
		if len(chain.rules) != 1 {
			t.Fatalf("position %d: got %d rules after applying twice, want 1: %v", position, len(chain.rules), chain.rules)
		}

		del, err := ruleDeleteArgs(rule)
		if err != nil {
			t.Fatal(err)
		}
		if !chain.run(t, del) || len(chain.rules) != 0 {
			t.Fatalf("position %d: delete did not remove the inserted rule: %v", position, chain.rules)
		}
	}
}

func TestRuleCommandArgsPositions(t *testing.T) {
	match := []string{"-p", "udp", "-s", "198.51.100.0/24", "--dport", "19132", "-j", "ACCEPT"}
	cases := map[int][]string{
		0: {"-t", "raw", "-A", "PREROUTING"},
		1: {"-t", "raw", "-I", "PREROUTING"},
		4: {"-t", "raw", "-I", "PREROUTING", "4"},
	}
	for position, prefix := range cases {
		got := ruleCommandArgs("-I", position, match)
		want := append(append([]string{}, prefix...), match...)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("position %d: got %v, want %v", position, got, want)
		}
	}
}

func TestRuleMatchArgsRejectsInvalidInput(t *testing.T) {
	for name, mutate := range map[string]func(r *models.FirewallRule){
		"ip":       func(r *models.FirewallRule) { r.RemoteIP = "not-an-ip" },
		"protocol": func(r *models.FirewallRule) { r.Protocol = "icmp" },
		"port":     func(r *models.FirewallRule) { r.ServerPort = 70000 },
		"type":     func(r *models.FirewallRule) { r.Type = "reject" },
	} {
		rule := testRule()
		mutate(rule)
		if _, err := ruleMatchArgs(rule); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestRuleMatchArgsDefaultsToTCP(t *testing.T) {
	rule := testRule()
	rule.Protocol = ""
	rule.Type = models.FirewallRuleTypeAllow
	got, err := ruleMatchArgs(rule)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-p", "tcp", "-s", "203.0.113.7/32", "--dport", "25565", "-j", "ACCEPT"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
