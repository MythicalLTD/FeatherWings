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

// Apply sets the speed limit in Mbit/s for every interface in the network
// namespace at nsPath. A limit of 0 removes any limit.
func (s *Shaper) Apply(ctx context.Context, nsPath string, mbit int) error {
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
		cmds := clearCommands(iface)
		if mbit > 0 {
			cmds = shapeCommands(iface, mbit)
		}
		for _, c := range cmds {
			out, err := s.run(ctx, "nsenter", append([]string{"--net=" + nsPath, "tc"}, c.args...)...)
			if err != nil && !c.mayFail {
				return errors.Wrapf(err, "bandwidth: tc %s failed: %s", strings.Join(c.args, " "), strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

// tcCommand is one tc invocation. mayFail marks deletes of rules that may not
// exist, where an error is the wanted state.
type tcCommand struct {
	args    []string
	mayFail bool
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

func shapeCommands(iface string, mbit int) []tcCommand {
	rate := fmt.Sprintf("%dmbit", mbit)
	burst := fmt.Sprintf("%d", burstBytes(mbit))
	return []tcCommand{
		// Traffic the server sends.
		{args: []string{"qdisc", "replace", "dev", iface, "root", "tbf", "rate", rate, "burst", burst, "latency", "50ms"}},
		// Traffic the server receives: drop what goes over the rate.
		{args: []string{"qdisc", "replace", "dev", iface, "handle", "ffff:", "ingress"}},
		{args: []string{"filter", "del", "dev", iface, "parent", "ffff:"}, mayFail: true},
		{args: []string{"filter", "add", "dev", iface, "parent", "ffff:", "protocol", "all", "prio", "1", "u32",
			"match", "u32", "0", "0", "police", "rate", rate, "burst", burst, "drop", "flowid", ":1"}},
	}
}

func clearCommands(iface string) []tcCommand {
	return []tcCommand{
		{args: []string{"qdisc", "del", "dev", iface, "root"}, mayFail: true},
		{args: []string{"qdisc", "del", "dev", iface, "ingress"}, mayFail: true},
	}
}
