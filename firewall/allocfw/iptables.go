package allocfw

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"

	"emperror.dev/errors"
)

const (
	// ParentChain is the chain Docker provides for user rules. It is evaluated
	// in FORWARD before Docker's own chains.
	ParentChain = "DOCKER-USER"
	// Comment tags every rule and jump created by this package.
	Comment = "featherwings-alloc"
	// waitSeconds is passed to -w so commands wait for the xtables lock.
	waitSeconds = "5"
)

// familySpec describes the commands and chain used for one IP family.
type familySpec struct {
	Family  Family
	Binary  string
	Restore string
	Chain   string
}

var families = []familySpec{
	{Family: IPv4, Binary: "iptables", Restore: "iptables-restore", Chain: "FEATHER-ALLOC"},
	{Family: IPv6, Binary: "ip6tables", Restore: "ip6tables-restore", Chain: "FEATHER-ALLOC6"},
}

func specFor(f Family) familySpec {
	for _, s := range families {
		if s.Family == f {
			return s
		}
	}
	return families[0]
}

// ruleArgs returns the rule body (without "-A CHAIN") for one range. The
// conntrack original destination is used because DOCKER-USER sees packets after
// Docker rewrote them to the container address, and --ctstate DNAT limits the
// rule to traffic that reached a container through a published port.
func ruleArgs(r PortRange) []string {
	ports := strconv.Itoa(r.From)
	if r.To != r.From {
		ports += ":" + strconv.Itoa(r.To)
	}
	args := []string{"-p", r.Proto, "-m", "conntrack", "--ctstate", "DNAT"}
	if r.Dest != "" {
		args = append(args, "--ctorigdst", r.Dest)
	}
	args = append(args, "--ctorigdstport", ports, "-m", "comment", "--comment", Comment, "-j", "ACCEPT")
	return args
}

// RestorePayload returns the iptables-restore input that replaces the content
// of the family chain with the given ranges. With --noflush only the declared
// chain is flushed, so no other rule on the host is touched, and the whole
// chain is swapped in one transaction.
func RestorePayload(chain string, ranges []PortRange) []byte {
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":" + chain + " - [0:0]\n")
	for _, r := range ranges {
		b.WriteString("-A " + chain + " " + strings.Join(ruleArgs(r), " ") + "\n")
	}
	b.WriteString("COMMIT\n")
	return []byte(b.String())
}

// listedRule is one "-A" line of iptables -S output, split into fields.
type listedRule struct {
	Chain  string
	Fields []string
}

func (r listedRule) target() string {
	for i := 0; i < len(r.Fields)-1; i++ {
		if r.Fields[i] == "-j" || r.Fields[i] == "-g" {
			return r.Fields[i+1]
		}
	}
	return ""
}

// parseListing parses iptables -S output for one chain.
func parseListing(out []byte, chain string) []listedRule {
	var rules []listedRule
	for _, line := range strings.Split(string(out), "\n") {
		fields := splitFields(strings.TrimSpace(line))
		if len(fields) < 2 || fields[0] != "-A" || fields[1] != chain {
			continue
		}
		rules = append(rules, listedRule{Chain: chain, Fields: fields[2:]})
	}
	return rules
}

// splitFields splits a rule line on spaces, keeping quoted values together and
// removing the quotes.
func splitFields(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	has := false
	for _, ch := range line {
		switch {
		case ch == '"':
			inQuote = !inQuote
			has = true
		case ch == ' ' && !inQuote:
			if has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(ch)
			has = true
		}
	}
	if has {
		out = append(out, cur.String())
	}
	return out
}

// ruleKeys parses the entries of our own chain. ok is false for a rule this
// package would not have written, which forces the chain to be rewritten.
func ruleKeys(r listedRule) (map[portKey]struct{}, bool) {
	var proto, dest, ports, target string
	for i := 0; i < len(r.Fields)-1; i++ {
		switch r.Fields[i] {
		case "-p":
			proto = r.Fields[i+1]
		case "--ctorigdst":
			dest = r.Fields[i+1]
		case "--ctorigdstport":
			ports = r.Fields[i+1]
		case "-j":
			target = r.Fields[i+1]
		}
	}
	if (proto != "tcp" && proto != "udp") || target != "ACCEPT" || ports == "" {
		return nil, false
	}
	if dest != "" {
		if i := strings.IndexByte(dest, '/'); i >= 0 {
			dest = dest[:i]
		}
		ip := net.ParseIP(dest)
		if ip == nil {
			return nil, false
		}
		if v4 := ip.To4(); v4 != nil {
			dest = v4.String()
		} else {
			dest = ip.String()
		}
	}
	from, to, ok := parsePorts(ports)
	if !ok {
		return nil, false
	}
	keys := make(map[portKey]struct{}, to-from+1)
	for p := from; p <= to; p++ {
		keys[portKey{Proto: proto, Dest: dest, Port: p}] = struct{}{}
	}
	return keys, true
}

func parsePorts(s string) (int, int, bool) {
	a, b, isRange := strings.Cut(s, ":")
	from, err := strconv.Atoi(a)
	if err != nil {
		return 0, 0, false
	}
	to := from
	if isRange {
		if to, err = strconv.Atoi(b); err != nil {
			return 0, 0, false
		}
	}
	if from < 1 || to > 65535 || from > to {
		return 0, 0, false
	}
	return from, to, true
}

// FamilyPlan describes what a reconcile does, or would do, for one family.
type FamilyPlan struct {
	Family    Family   `json:"family"`
	Available bool     `json:"available"`
	Reason    string   `json:"reason,omitempty"`
	Chain     string   `json:"chain"`
	ChainOK   bool     `json:"chain_present"`
	JumpCount int      `json:"jump_count"`
	Applied   int      `json:"applied_rules"`
	Desired   int      `json:"desired_rules"`
	InSync    bool     `json:"in_sync"`
	Add       []string `json:"add,omitempty"`
	Remove    []string `json:"remove,omitempty"`
	Actions   []string `json:"actions,omitempty"`

	// internal
	rewrite      bool
	insertAt     int // 0 appends
	extraJumps   []listedRule
	removeChain  bool
	unknownRules int
}

// iptablesBackend manages the FEATHER-ALLOC chains through iptables.
type iptablesBackend struct {
	runner Runner
}

func (b iptablesBackend) run(ctx context.Context, spec familySpec, args ...string) ([]byte, error) {
	return b.runner.Run(ctx, nil, spec.Binary, append([]string{"-w", waitSeconds}, args...)...)
}

// available checks the binaries and Docker's DOCKER-USER chain.
func (b iptablesBackend) available(ctx context.Context, spec familySpec) (string, bool) {
	if _, err := b.runner.LookPath(spec.Binary); err != nil {
		return spec.Binary + " is not installed", false
	}
	if _, err := b.runner.LookPath(spec.Restore); err != nil {
		return spec.Restore + " is not installed", false
	}
	if _, err := b.run(ctx, spec, "-S", ParentChain); err != nil {
		return "the " + ParentChain + " chain does not exist (Docker is not running or manages no " + string(spec.Family) + " rules)", false
	}
	return "", true
}

// chainExists reports whether our chain exists, without needing DOCKER-USER.
func (b iptablesBackend) chainExists(ctx context.Context, spec familySpec) bool {
	if _, err := b.runner.LookPath(spec.Binary); err != nil {
		return false
	}
	_, err := b.run(ctx, spec, "-S", spec.Chain)
	return err == nil
}

// plan inspects the current rules and works out the changes needed to reach
// the desired ranges.
func (b iptablesBackend) plan(ctx context.Context, spec familySpec, ranges []PortRange) (FamilyPlan, error) {
	p := FamilyPlan{Family: spec.Family, Chain: spec.Chain}
	desired := expand(ranges)
	p.Desired = len(desired)

	reason, ok := b.available(ctx, spec)
	if !ok {
		p.Reason = reason
		return p, nil
	}
	p.Available = true

	current := map[portKey]struct{}{}
	if out, err := b.run(ctx, spec, "-S", spec.Chain); err == nil {
		p.ChainOK = true
		for _, r := range parseListing(out, spec.Chain) {
			keys, ok := ruleKeys(r)
			if !ok {
				p.unknownRules++
				continue
			}
			for k := range keys {
				current[k] = struct{}{}
			}
		}
	}
	p.Applied = len(current)

	for k := range desired {
		if _, ok := current[k]; !ok {
			p.Add = append(p.Add, PortRange{Proto: k.Proto, Dest: k.Dest, From: k.Port, To: k.Port}.String())
		}
	}
	for k := range current {
		if _, ok := desired[k]; !ok {
			p.Remove = append(p.Remove, PortRange{Proto: k.Proto, Dest: k.Dest, From: k.Port, To: k.Port}.String())
		}
	}
	sort.Strings(p.Add)
	sort.Strings(p.Remove)

	if !p.ChainOK {
		p.rewrite = true
		p.Actions = append(p.Actions, "create chain "+spec.Chain)
	} else if len(p.Add) > 0 || len(p.Remove) > 0 || p.unknownRules > 0 {
		p.rewrite = true
		p.Actions = append(p.Actions, "replace the rules in "+spec.Chain)
	}

	parentOut, err := b.run(ctx, spec, "-S", ParentChain)
	if err != nil {
		return p, errors.Wrap(err, "list "+ParentChain)
	}
	parent := parseListing(parentOut, ParentChain)
	var jumps []listedRule
	for _, r := range parent {
		if r.target() == spec.Chain {
			jumps = append(jumps, r)
		}
	}
	p.JumpCount = len(jumps)
	switch {
	case len(jumps) == 0:
		p.insertAt = jumpPosition(parent)
		if p.insertAt > 0 {
			p.Actions = append(p.Actions, "insert jump to "+spec.Chain+" at position "+strconv.Itoa(p.insertAt)+" of "+ParentChain)
		} else {
			p.Actions = append(p.Actions, "append jump to "+spec.Chain+" to "+ParentChain)
		}
	case len(jumps) > 1:
		p.extraJumps = jumps[1:]
		p.Actions = append(p.Actions, "remove "+strconv.Itoa(len(jumps)-1)+" duplicate jump(s) from "+ParentChain)
	}

	p.InSync = len(p.Actions) == 0
	return p, nil
}

// jumpPosition returns where the jump goes: before the first rule that ends
// processing of DOCKER-USER (DROP, REJECT or RETURN), so the accept rules are
// reached. 0 means append.
func jumpPosition(parent []listedRule) int {
	for i, r := range parent {
		switch r.target() {
		case "DROP", "REJECT", "RETURN":
			return i + 1
		}
	}
	return 0
}

func jumpArgs(spec familySpec) []string {
	return []string{"-m", "comment", "--comment", Comment, "-j", spec.Chain}
}

// apply carries out a plan made by plan.
func (b iptablesBackend) apply(ctx context.Context, spec familySpec, p FamilyPlan, ranges []PortRange) error {
	if !p.Available {
		return nil
	}
	if p.rewrite {
		payload := RestorePayload(spec.Chain, ranges)
		if _, err := b.runner.Run(ctx, payload, spec.Restore, "-w", waitSeconds, "--noflush"); err != nil {
			return errors.Wrap(err, "write "+spec.Chain)
		}
	}
	if p.JumpCount == 0 {
		args := []string{"-A", ParentChain}
		if p.insertAt > 0 {
			args = []string{"-I", ParentChain, strconv.Itoa(p.insertAt)}
		}
		if _, err := b.run(ctx, spec, append(args, jumpArgs(spec)...)...); err != nil {
			return errors.Wrap(err, "add jump to "+spec.Chain)
		}
	}
	for _, j := range p.extraJumps {
		if _, err := b.run(ctx, spec, append([]string{"-D", ParentChain}, j.Fields...)...); err != nil {
			return errors.Wrap(err, "remove duplicate jump")
		}
	}
	return nil
}

// planRemove works out how to remove everything this package created.
func (b iptablesBackend) planRemove(ctx context.Context, spec familySpec) (FamilyPlan, error) {
	p := FamilyPlan{Family: spec.Family, Chain: spec.Chain, InSync: true}
	if _, err := b.runner.LookPath(spec.Binary); err != nil {
		p.Reason = spec.Binary + " is not installed"
		return p, nil
	}
	p.Available = true
	if parentOut, err := b.run(ctx, spec, "-S", ParentChain); err == nil {
		for _, r := range parseListing(parentOut, ParentChain) {
			if r.target() == spec.Chain {
				p.extraJumps = append(p.extraJumps, r)
			}
		}
	}
	p.JumpCount = len(p.extraJumps)
	if out, err := b.run(ctx, spec, "-S", spec.Chain); err == nil {
		p.ChainOK = true
		p.removeChain = true
		for _, r := range parseListing(out, spec.Chain) {
			if keys, ok := ruleKeys(r); ok {
				p.Applied += len(keys)
			}
		}
	}
	if p.JumpCount > 0 {
		p.Actions = append(p.Actions, "remove "+strconv.Itoa(p.JumpCount)+" jump(s) to "+spec.Chain+" from "+ParentChain)
	}
	if p.removeChain {
		p.Actions = append(p.Actions, "delete chain "+spec.Chain)
	}
	p.InSync = len(p.Actions) == 0
	return p, nil
}

func (b iptablesBackend) remove(ctx context.Context, spec familySpec, p FamilyPlan) error {
	for _, j := range p.extraJumps {
		if _, err := b.run(ctx, spec, append([]string{"-D", ParentChain}, j.Fields...)...); err != nil {
			return errors.Wrap(err, "remove jump to "+spec.Chain)
		}
	}
	if p.removeChain {
		if _, err := b.run(ctx, spec, "-F", spec.Chain); err != nil {
			return errors.Wrap(err, "flush "+spec.Chain)
		}
		if _, err := b.run(ctx, spec, "-X", spec.Chain); err != nil {
			return errors.Wrap(err, "delete "+spec.Chain)
		}
	}
	return nil
}
