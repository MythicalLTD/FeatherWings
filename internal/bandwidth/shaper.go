package bandwidth

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"emperror.dev/errors"
)

// ErrShapingUnsupported is returned when the host cannot apply speed limits.
var ErrShapingUnsupported = errors.New("bandwidth: speed limits need Linux with the tc (iproute2) and nsenter (util-linux) commands")

// Runner runs a command and returns its combined output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Shaper applies a speed limit to every interface inside a container's network
// namespace with tc: a token bucket for traffic the server sends and an ingress
// policer for traffic it receives. The rules live in the container's own
// namespace, so they disappear with the container and the host is never touched.
type Shaper struct {
	run      Runner
	lookPath func(string) (string, error)
	goos     string
}

// NewShaper returns a shaper that runs the host's tc and nsenter commands.
func NewShaper() *Shaper {
	return &Shaper{run: execRunner, lookPath: exec.LookPath, goos: runtime.GOOS}
}

// Supported returns ErrShapingUnsupported when speed limits cannot be applied on this host.
func (s *Shaper) Supported() error {
	if s.goos != "linux" {
		return ErrShapingUnsupported
	}
	for _, bin := range []string{"tc", "nsenter", "ip"} {
		if _, err := s.lookPath(bin); err != nil {
			return ErrShapingUnsupported
		}
	}
	return nil
}

// Apply sets the speed limit per direction in Mbit/s for every interface in the
// network namespace at nsPath. A direction with 0 has its limit removed.
func (s *Shaper) Apply(ctx context.Context, nsPath string, rates Rates) error {
	if err := s.Supported(); err != nil {
		return err
	}
	if nsPath == "" {
		return errors.New("bandwidth: the container has no network namespace")
	}
	out, err := s.run(ctx, "nsenter", "--net="+nsPath, "ip", "-o", "link", "show")
	if err != nil {
		return errors.Wrapf(err, "bandwidth: could not list container interfaces: %s", strings.TrimSpace(string(out)))
	}
	ifaces := parseInterfaces(out)
	if len(ifaces) == 0 {
		return nil
	}
	for _, iface := range ifaces {
		for _, c := range shapeCommands(iface, rates) {
			out, err := s.run(ctx, "nsenter", append([]string{"--net=" + nsPath, "tc"}, c.args...)...)
			if err == nil || (c.mayFail && ctx.Err() == nil && ruleAbsent(out)) {
				continue
			}
			return errors.Wrapf(err, "bandwidth: tc %s failed: %s", strings.Join(c.args, " "), strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Limited reports whether an interface in the network namespace at nsPath
// carries a speed limit of the kind Apply sets: a root tbf qdisc or an ingress
// qdisc. It only reads, so a container that was never limited is left as it is.
func (s *Shaper) Limited(ctx context.Context, nsPath string) (bool, error) {
	if err := s.Supported(); err != nil {
		return false, err
	}
	if nsPath == "" {
		return false, errors.New("bandwidth: the container has no network namespace")
	}
	out, err := s.run(ctx, "nsenter", "--net="+nsPath, "ip", "-o", "link", "show")
	if err != nil {
		return false, errors.Wrapf(err, "bandwidth: could not list container interfaces: %s", strings.TrimSpace(string(out)))
	}
	for _, iface := range parseInterfaces(out) {
		out, err := s.run(ctx, "nsenter", "--net="+nsPath, "tc", "qdisc", "show", "dev", iface)
		if err != nil {
			return false, errors.Wrapf(err, "bandwidth: could not read the speed limit of %s: %s", iface, strings.TrimSpace(string(out)))
		}
		if hasLimitQdisc(out) {
			return true, nil
		}
	}
	return false, nil
}

// hasLimitQdisc reads `tc qdisc show` output and reports whether it lists a
// root tbf qdisc or an ingress qdisc, the two that Apply adds.
func hasLimitQdisc(out []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "qdisc" {
			continue
		}
		switch f[1] {
		case "ingress":
			return true
		case "tbf":
			for _, w := range f[2:] {
				if w == "root" {
					return true
				}
			}
		}
	}
	return false
}

// tcCommand is one tc invocation. mayFail marks deletes of rules that may not
// exist, where an error that says the rule is not there is the wanted state.
type tcCommand struct {
	args    []string
	mayFail bool
}

// absentRuleMessages are the tc and kernel messages for a delete of a rule that
// is not there. Any other failure, such as a missing permission, is reported.
var absentRuleMessages = []string{
	"no such file or directory",
	"cannot find",
	"invalid handle",
	"handle of zero",
	"doesn't exist",
	"does not exist",
	"not found",
}

// ruleAbsent reports whether tc's output says that the rule to delete is not there.
// An error from nsenter itself, such as a namespace that cannot be opened, never
// counts, even when its message reads the same.
func ruleAbsent(out []byte) bool {
	msg := strings.ToLower(string(out))
	if strings.Contains(msg, "nsenter:") {
		return false
	}
	for _, m := range absentRuleMessages {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}

// parseInterfaces reads `ip -o link show` output and returns every interface
// except loopback. Veth names come as "eth0@if12"; the part after @ is dropped.
func parseInterfaces(out []byte) []string {
	var names []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), ":", 3)
		if len(parts) < 3 {
			continue
		}
		name := strings.TrimSpace(parts[1])
		if i := strings.IndexByte(name, '@'); i >= 0 {
			name = name[:i]
		}
		if name == "" || name == "lo" {
			continue
		}
		names = append(names, name)
	}
	return names
}

// burstBytes is the bucket size for a rate: 20ms of traffic, at least 32 KiB,
// which keeps tbf and the policer accurate at low and high speeds.
func burstBytes(mbit int) int {
	b := mbit * 125000 / 50
	if b < 32768 {
		b = 32768
	}
	return b
}

// shapeCommands returns the tc commands that set the limit of each direction on
// iface, or remove it where the rate is 0.
func shapeCommands(iface string, rates Rates) []tcCommand {
	var cmds []tcCommand
	if rates.Out > 0 {
		// Traffic the server sends.
		cmds = append(cmds, tcCommand{args: []string{"qdisc", "replace", "dev", iface, "root", "tbf",
			"rate", fmt.Sprintf("%dmbit", rates.Out), "burst", fmt.Sprintf("%d", burstBytes(rates.Out)), "latency", "50ms"}})
	} else {
		cmds = append(cmds, tcCommand{args: []string{"qdisc", "del", "dev", iface, "root"}, mayFail: true})
	}
	if rates.In > 0 {
		// Traffic the server receives: drop what goes over the rate.
		rate := fmt.Sprintf("%dmbit", rates.In)
		burst := fmt.Sprintf("%d", burstBytes(rates.In))
		cmds = append(cmds,
			tcCommand{args: []string{"qdisc", "replace", "dev", iface, "handle", "ffff:", "ingress"}},
			tcCommand{args: []string{"filter", "del", "dev", iface, "parent", "ffff:"}, mayFail: true},
			tcCommand{args: []string{"filter", "add", "dev", iface, "parent", "ffff:", "protocol", "all", "prio", "1", "u32",
				"match", "u32", "0", "0", "police", "rate", rate, "burst", burst, "drop", "flowid", ":1"}},
		)
	} else {
		cmds = append(cmds, tcCommand{args: []string{"qdisc", "del", "dev", iface, "ingress"}, mayFail: true})
	}
	return cmds
}
