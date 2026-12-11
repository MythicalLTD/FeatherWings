package bandwidth

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const linkOutput = `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
14: eth0@if15: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default \    link/ether 02:42:ac:11:00:02 brd ff:ff:ff:ff:ff:ff link-netnsid 0
`

type fakeRunner struct {
	calls  []string
	fail   map[string]bool
	qdiscs string // output of tc qdisc show
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if strings.Contains(line, " ip -o link show") {
		return []byte(linkOutput), nil
	}
	if strings.Contains(line, " tc qdisc show ") && !f.fail["tc qdisc show"] {
		return []byte(f.qdiscs), nil
	}
	for k := range f.fail {
		if strings.Contains(line, k) {
			return []byte("RTNETLINK answers: No such file or directory"), errors.New("exit status 2")
		}
	}
	return nil, nil
}

func newTestShaper(f *fakeRunner) *Shaper {
	return &Shaper{run: f.run, lookPath: func(s string) (string, error) { return "/usr/sbin/" + s, nil }, goos: "linux"}
}

func TestParseInterfaces(t *testing.T) {
	assert.Equal(t, []string{"eth0"}, parseInterfaces([]byte(linkOutput)))
	assert.Empty(t, parseInterfaces([]byte("garbage\n")))
}

func TestShaperApplyLimit(t *testing.T) {
	f := &fakeRunner{fail: map[string]bool{"filter del": true}}
	s := newTestShaper(f)
	require.NoError(t, s.Apply(context.Background(), "/var/run/docker/netns/abc", Rates{In: 50, Out: 50}))

	require.Len(t, f.calls, 5)
	for _, c := range f.calls {
		assert.True(t, strings.HasPrefix(c, "nsenter --net=/var/run/docker/netns/abc "), c)
	}
	assert.Contains(t, f.calls[1], "tc qdisc replace dev eth0 root tbf rate 50mbit burst 125000 latency 50ms")
	assert.Contains(t, f.calls[2], "tc qdisc replace dev eth0 handle ffff: ingress")
	assert.Contains(t, f.calls[4], "police rate 50mbit burst 125000 drop")
}

func TestShaperSeparateDirections(t *testing.T) {
	f := &fakeRunner{fail: map[string]bool{"qdisc del": true}}
	s := newTestShaper(f)
	require.NoError(t, s.Apply(context.Background(), "/ns", Rates{In: 0, Out: 20}))
	require.Len(t, f.calls, 3)
	assert.Contains(t, f.calls[1], "root tbf rate 20mbit")
	assert.Contains(t, f.calls[2], "tc qdisc del dev eth0 ingress")

	f = &fakeRunner{fail: map[string]bool{"del": true}}
	s = newTestShaper(f)
	require.NoError(t, s.Apply(context.Background(), "/ns", Rates{In: 80, Out: 0}))
	require.Len(t, f.calls, 5)
	assert.Contains(t, f.calls[1], "tc qdisc del dev eth0 root")
	assert.Contains(t, f.calls[4], "police rate 80mbit")
}

func TestShaperClearIgnoresMissingRules(t *testing.T) {
	f := &fakeRunner{fail: map[string]bool{"qdisc del": true}}
	s := newTestShaper(f)
	require.NoError(t, s.Apply(context.Background(), "/ns", Rates{}))
	assert.Len(t, f.calls, 3)
}

func TestShaperReportsFailures(t *testing.T) {
	f := &fakeRunner{fail: map[string]bool{"root tbf": true}}
	s := newTestShaper(f)
	err := s.Apply(context.Background(), "/ns", Rates{In: 10, Out: 10})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "RTNETLINK")
}

func TestShaperUnsupported(t *testing.T) {
	s := &Shaper{run: (&fakeRunner{}).run, lookPath: func(string) (string, error) { return "", errors.New("missing") }, goos: "linux"}
	assert.ErrorIs(t, s.Apply(context.Background(), "/ns", Rates{In: 10, Out: 10}), ErrShapingUnsupported)

	s = &Shaper{goos: "darwin"}
	assert.ErrorIs(t, s.Supported(), ErrShapingUnsupported)
}

func TestBurstBytes(t *testing.T) {
	assert.Equal(t, 32768, burstBytes(1))
	assert.Equal(t, 2500000, burstBytes(1000))
}

func TestShaperReportsFailedDeletes(t *testing.T) {
	f := &fakeRunner{}
	s := newTestShaper(f)
	s.run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if strings.Contains(line, " ip -o link show") {
			return []byte(linkOutput), nil
		}
		if strings.Contains(line, "qdisc del") {
			return []byte("RTNETLINK answers: Operation not permitted"), errors.New("exit status 2")
		}
		return nil, nil
	}
	err := s.Apply(context.Background(), "/ns", Rates{})
	require.Error(t, err, "a delete that fails for another reason than a missing rule is reported")
	assert.Contains(t, err.Error(), "Operation not permitted")
}

func TestRuleAbsent(t *testing.T) {
	assert.True(t, ruleAbsent([]byte("Error: Cannot delete qdisc with handle of zero.")))
	assert.True(t, ruleAbsent([]byte("Error: Cannot find specified qdisc on specified device.")))
	assert.True(t, ruleAbsent([]byte("RTNETLINK answers: No such file or directory")))
	assert.False(t, ruleAbsent([]byte("RTNETLINK answers: Operation not permitted")))
	assert.False(t, ruleAbsent([]byte("nsenter: cannot open /var/run/docker/netns/abc: No such file or directory")))
	assert.False(t, ruleAbsent([]byte("nsenter: reassociate to namespace 'ns/net' failed: No such file or directory")))
	assert.False(t, ruleAbsent(nil))
}

func TestShaperLimited(t *testing.T) {
	cases := map[string]struct {
		qdiscs string
		want   bool
	}{
		"docker default": {"qdisc noqueue 0: root refcnt 2 \n", false},
		"egress limit":   {"qdisc tbf 8001: root refcnt 2 rate 50Mbit burst 312500b lat 50.0ms \n", true},
		"ingress limit": {"qdisc noqueue 0: root refcnt 2 \n" +
			"qdisc ingress ffff: parent ffff:fff1 ---------------- \n", true},
		"tbf below another root": {"qdisc htb 1: root refcnt 2 r2q 10 default 0\n" +
			"qdisc tbf 10: parent 1:1 rate 1Mbit burst 32Kb lat 50.0ms\n", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeRunner{qdiscs: tc.qdiscs}
			got, err := newTestShaper(f).Limited(context.Background(), "/var/run/docker/netns/abc")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			for _, c := range f.calls {
				assert.NotContains(t, c, " replace ", "Limited must only read")
				assert.NotContains(t, c, " del ", "Limited must only read")
			}
		})
	}
}

func TestShaperLimitedReportsReadErrors(t *testing.T) {
	f := &fakeRunner{fail: map[string]bool{"tc qdisc show": true}}
	_, err := newTestShaper(f).Limited(context.Background(), "/var/run/docker/netns/abc")
	require.Error(t, err)
}
