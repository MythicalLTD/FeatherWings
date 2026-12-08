package allocfw

import (
	"reflect"
	"strings"
	"testing"

	"github.com/mythicalltd/featherwings/environment"
)

func TestDeriveDesired(t *testing.T) {
	allocs := []environment.Allocations{
		{Mappings: map[string][]int{
			"0.0.0.0":     {25565, 25566, 25567, 25570},
			"203.0.113.5": {19132},
			"127.0.0.1":   {8080},  // local only
			"172.18.0.1":  {8081},  // Docker interface
			"not-an-ip":   {1000},  // ignored
			"::":          {25565}, // every IPv6 address
		}},
		{Mappings: map[string][]int{
			"0.0.0.0":     {25566, 0, 70000}, // duplicate and invalid ports
			"2001:db8::5": {27015},
			"::1":         {9000},
		}},
	}
	got := DeriveDesired(allocs, Skip{DockerInterface: "172.18.0.1"})

	want4 := []PortRange{
		{Proto: "tcp", From: 25565, To: 25567},
		{Proto: "tcp", From: 25570, To: 25570},
		{Proto: "tcp", Dest: "203.0.113.5", From: 19132, To: 19132},
		{Proto: "udp", From: 25565, To: 25567},
		{Proto: "udp", From: 25570, To: 25570},
		{Proto: "udp", Dest: "203.0.113.5", From: 19132, To: 19132},
	}
	want6 := []PortRange{
		{Proto: "tcp", From: 25565, To: 25565},
		{Proto: "tcp", Dest: "2001:db8::5", From: 27015, To: 27015},
		{Proto: "udp", From: 25565, To: 25565},
		{Proto: "udp", Dest: "2001:db8::5", From: 27015, To: 27015},
	}
	if !reflect.DeepEqual(got[IPv4], want4) {
		t.Errorf("ipv4:\n got %+v\nwant %+v", got[IPv4], want4)
	}
	if !reflect.DeepEqual(got[IPv6], want6) {
		t.Errorf("ipv6:\n got %+v\nwant %+v", got[IPv6], want6)
	}
	if n := got.Count(); n != 2*(4+1)+2*(1+1) {
		t.Errorf("Count() = %d", n)
	}
}

func TestDeriveDesiredEmpty(t *testing.T) {
	got := DeriveDesired(nil, Skip{})
	if len(got[IPv4]) != 0 || len(got[IPv6]) != 0 || got.Count() != 0 {
		t.Fatalf("expected no rules, got %+v", got)
	}
}

func TestRestorePayload(t *testing.T) {
	got := string(RestorePayload("FEATHER-ALLOC", []PortRange{
		{Proto: "tcp", From: 25565, To: 25567},
		{Proto: "udp", Dest: "203.0.113.5", From: 19132, To: 19132},
	}))
	want := strings.Join([]string{
		"*filter",
		":FEATHER-ALLOC - [0:0]",
		"-A FEATHER-ALLOC -p tcp -m conntrack --ctstate DNAT --ctorigdstport 25565:25567 -m comment --comment featherwings-alloc -j ACCEPT",
		"-A FEATHER-ALLOC -p udp -m conntrack --ctstate DNAT --ctorigdst 203.0.113.5 --ctorigdstport 19132 -m comment --comment featherwings-alloc -j ACCEPT",
		"COMMIT",
		"",
	}, "\n")
	if got != want {
		t.Fatalf("payload:\n%s\nwant:\n%s", got, want)
	}
	// Only ACCEPT rules, never anything that drops or changes a policy.
	for _, bad := range []string{"DROP", "REJECT", "-P ", "-F", "-X"} {
		if strings.Contains(got, bad) {
			t.Errorf("payload contains %q", bad)
		}
	}
}

func TestRestorePayloadEmptyChain(t *testing.T) {
	got := string(RestorePayload("FEATHER-ALLOC6", nil))
	if got != "*filter\n:FEATHER-ALLOC6 - [0:0]\nCOMMIT\n" {
		t.Fatalf("unexpected payload %q", got)
	}
}

func TestRuleKeysRoundTrip(t *testing.T) {
	for _, r := range []PortRange{
		{Proto: "tcp", From: 1, To: 1},
		{Proto: "udp", Dest: "203.0.113.5", From: 100, To: 105},
		{Proto: "tcp", Dest: "2001:db8::5", From: 27015, To: 27015},
	} {
		line := "-A C " + strings.Join(ruleArgs(r), " ")
		rules := parseListing([]byte(line+"\n"), "C")
		if len(rules) != 1 {
			t.Fatalf("parse %q", line)
		}
		keys, ok := ruleKeys(rules[0])
		if !ok || !reflect.DeepEqual(keys, expand([]PortRange{r})) {
			t.Errorf("round trip %+v: ok=%v keys=%v", r, ok, keys)
		}
	}
	// The listing of iptables-legacy adds a prefix length and quotes comments.
	rules := parseListing([]byte(`-A C -p tcp -m conntrack --ctstate DNAT --ctorigdst 203.0.113.5/32 --ctorigdstport 80 -m comment --comment "featherwings-alloc" -j ACCEPT`), "C")
	keys, ok := ruleKeys(rules[0])
	if !ok || len(keys) != 1 {
		t.Fatalf("legacy listing: ok=%v keys=%v", ok, keys)
	}
	if _, ok := keys[portKey{Proto: "tcp", Dest: "203.0.113.5", Port: 80}]; !ok {
		t.Fatalf("legacy listing keys %v", keys)
	}
	if _, ok := ruleKeys(parseListing([]byte("-A C -p tcp --dport 22 -j DROP"), "C")[0]); ok {
		t.Fatal("a foreign rule must not be accepted as ours")
	}
}

func TestJumpPosition(t *testing.T) {
	parse := func(s string) []listedRule { return parseListing([]byte(s), ParentChain) }
	cases := map[string]int{
		"":                         0,
		"-A DOCKER-USER -j RETURN": 1,
		"-A DOCKER-USER -j ufw-user-forward\n-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n-A DOCKER-USER -j DROP": 2,
		"-A DOCKER-USER -s 10.0.0.0/8 -j ACCEPT\n-A DOCKER-USER -i eth0 -j DROP":                                                          2,
		"-A DOCKER-USER -s 10.0.0.0/8 -j ACCEPT": 0,
	}
	for listing, want := range cases {
		if got := jumpPosition(parse(listing)); got != want {
			t.Errorf("jumpPosition(%q) = %d, want %d", listing, got, want)
		}
	}
}
