package allocfw

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"emperror.dev/errors"
)

// fakeTables is a small in-memory model of the filter table of iptables and
// ip6tables, enough to replay the commands this package runs.
type fakeTables struct {
	t        *testing.T
	families map[string]*fakeFamily // keyed by binary name
	missing  map[string]bool        // binaries that are not installed
	commands []string
	writes   int
}

type fakeFamily struct {
	chains map[string][]string // chain -> rule bodies
	order  []string
}

func newFakeTables(t *testing.T) *fakeTables {
	f := &fakeTables{t: t, families: map[string]*fakeFamily{}, missing: map[string]bool{}}
	for _, bin := range []string{"iptables", "ip6tables"} {
		fam := &fakeFamily{chains: map[string][]string{}}
		for _, c := range []string{"INPUT", "FORWARD", "OUTPUT", ParentChain} {
			fam.chains[c] = nil
			fam.order = append(fam.order, c)
		}
		f.families[bin] = fam
	}
	return f
}

func (f *fakeTables) family(bin string) *fakeFamily {
	return f.families[strings.TrimSuffix(bin, "-restore")]
}

func (f *fakeTables) LookPath(name string) (string, error) {
	base := strings.TrimSuffix(name, "-restore")
	if f.missing[name] || f.missing[base] {
		return "", exec.ErrNotFound
	}
	switch base {
	case "iptables", "ip6tables":
		return "/usr/sbin/" + name, nil
	}
	return "", exec.ErrNotFound
}

func (f *fakeTables) Run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	f.commands = append(f.commands, name+" "+strings.Join(args, " "))
	fam := f.family(name)
	if fam == nil {
		return nil, errors.New("unknown command " + name)
	}
	if len(args) >= 2 && args[0] == "-w" {
		args = args[2:]
	}
	if strings.HasSuffix(name, "-restore") {
		f.writes++
		return nil, fam.restore(string(stdin), args)
	}
	return fam.exec(args)
}

func (fam *fakeFamily) restore(payload string, args []string) error {
	if len(args) != 1 || args[0] != "--noflush" {
		return errors.Errorf("restore without --noflush: %v", args)
	}
	for _, line := range strings.Split(payload, "\n") {
		switch {
		case line == "" || line == "*filter" || line == "COMMIT":
		case strings.HasPrefix(line, ":"):
			name := strings.Fields(line[1:])[0]
			if _, ok := fam.chains[name]; !ok {
				fam.order = append(fam.order, name)
			}
			fam.chains[name] = nil // a declared chain is flushed
		case strings.HasPrefix(line, "-A "):
			fields := strings.SplitN(line, " ", 3)
			if _, ok := fam.chains[fields[1]]; !ok {
				return errors.New("no chain " + fields[1])
			}
			fam.chains[fields[1]] = append(fam.chains[fields[1]], fields[2])
		default:
			return errors.New("unexpected restore line " + line)
		}
	}
	return nil
}

func (fam *fakeFamily) exec(args []string) ([]byte, error) {
	if len(args) < 2 {
		return nil, errors.Errorf("bad args %v", args)
	}
	action, chain := args[0], args[1]
	rules, ok := fam.chains[chain]
	if !ok {
		return nil, errors.New("No chain/target/match by that name.")
	}
	rest := args[2:]
	switch action {
	case "-S":
		var b strings.Builder
		b.WriteString("-N " + chain + "\n")
		for _, r := range rules {
			b.WriteString("-A " + chain + " " + r + "\n")
		}
		return []byte(b.String()), nil
	case "-A":
		fam.chains[chain] = append(rules, strings.Join(rest, " "))
	case "-I":
		pos := 1
		if len(rest) > 0 {
			if n, err := strconv.Atoi(rest[0]); err == nil {
				pos = n
				rest = rest[1:]
			}
		}
		if pos < 1 || pos > len(rules)+1 {
			return nil, errors.New("index of insertion too big")
		}
		body := strings.Join(rest, " ")
		out := append([]string{}, rules[:pos-1]...)
		out = append(out, body)
		fam.chains[chain] = append(out, rules[pos-1:]...)
	case "-D":
		body := strings.Join(rest, " ")
		for i, r := range rules {
			if r == body {
				fam.chains[chain] = append(rules[:i:i], rules[i+1:]...)
				return nil, nil
			}
		}
		return nil, errors.New("Bad rule (does a matching rule exist in that chain?).")
	case "-F":
		fam.chains[chain] = nil
	case "-X":
		if len(rules) > 0 {
			return nil, errors.New("Directory not empty")
		}
		for _, other := range fam.chains {
			for _, r := range other {
				if strings.HasSuffix(r, "-j "+chain) {
					return nil, errors.New("Too many links")
				}
			}
		}
		delete(fam.chains, chain)
	default:
		return nil, errors.Errorf("unsupported action %s", action)
	}
	return nil, nil
}
