// Package allocfw keeps host firewall rules in step with the allocations of the
// servers on this node: every port assigned to a server is accepted for TCP and
// UDP, and the rules go away again when the allocation is removed.
//
// The rules only ever accept traffic. They never drop or reject anything and do
// not change any chain policy, so they can only make an allocated port
// reachable on hosts that otherwise filter published container ports.
package allocfw

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/mythicalltd/featherwings/environment"
)

// Family identifies the IP version a rule applies to.
type Family string

const (
	IPv4 Family = "ipv4"
	IPv6 Family = "ipv6"
)

// PortRange is an inclusive range of ports for one protocol and destination.
// Dest is empty when the allocation is bound to every address (0.0.0.0 or ::).
type PortRange struct {
	Proto string `json:"proto"`
	Dest  string `json:"dest,omitempty"`
	From  int    `json:"from"`
	To    int    `json:"to"`
}

// String returns a short human readable form, for example "tcp 25565" or
// "udp 203.0.113.5:19132-19133".
func (p PortRange) String() string {
	ports := strconv.Itoa(p.From)
	if p.To != p.From {
		ports += "-" + strconv.Itoa(p.To)
	}
	if p.Dest != "" {
		if strings.Contains(p.Dest, ":") {
			return p.Proto + " [" + p.Dest + "]:" + ports
		}
		return p.Proto + " " + p.Dest + ":" + ports
	}
	return p.Proto + " " + ports
}

// portKey is a single (proto, dest, port) entry, used to compare rule sets.
type portKey struct {
	Proto string
	Dest  string
	Port  int
}

// Desired is the set of ports that should be accepted, per family.
type Desired map[Family][]PortRange

// Count returns the number of individual port/protocol entries.
func (d Desired) Count() int {
	n := 0
	for _, ranges := range d {
		for _, r := range ranges {
			n += r.To - r.From + 1
		}
	}
	return n
}

// Skip reports addresses that never get a rule: loopback addresses and the
// address of the Docker network interface, which Wings uses for allocations
// that are meant to stay local to the node.
type Skip struct {
	// DockerInterface is the gateway address of the Wings Docker network.
	DockerInterface string
}

// DeriveDesired builds the rule set for the given server allocations. Every
// mapped port is accepted for both TCP and UDP because Wings publishes both.
func DeriveDesired(allocations []environment.Allocations, skip Skip) Desired {
	seen := map[Family]map[portKey]struct{}{IPv4: {}, IPv6: {}}
	dockerIP := net.ParseIP(strings.TrimSpace(skip.DockerInterface))

	for _, a := range allocations {
		for rawIP, ports := range a.Mappings {
			family, dest, ok := classify(rawIP, dockerIP)
			if !ok {
				continue
			}
			for _, port := range ports {
				if port < 1 || port > 65535 {
					continue
				}
				for _, proto := range []string{"tcp", "udp"} {
					seen[family][portKey{Proto: proto, Dest: dest, Port: port}] = struct{}{}
				}
			}
		}
	}

	out := Desired{}
	for family, keys := range seen {
		out[family] = compress(keys)
	}
	return out
}

// classify returns the family and destination match for an allocation address.
func classify(raw string, dockerIP net.IP) (Family, string, bool) {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil || ip.IsLoopback() {
		return "", "", false
	}
	if dockerIP != nil && ip.Equal(dockerIP) {
		return "", "", false
	}
	family := IPv6
	if ip.To4() != nil {
		family = IPv4
		ip = ip.To4()
	}
	if ip.IsUnspecified() {
		return family, "", true
	}
	if family == IPv4 {
		return family, ip.String(), true
	}
	return family, ip.To16().String(), true
}

// compress turns individual ports into sorted, merged ranges.
func compress(keys map[portKey]struct{}) []PortRange {
	list := make([]portKey, 0, len(keys))
	for k := range keys {
		list = append(list, k)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Proto != list[j].Proto {
			return list[i].Proto < list[j].Proto
		}
		if list[i].Dest != list[j].Dest {
			return list[i].Dest < list[j].Dest
		}
		return list[i].Port < list[j].Port
	})

	out := make([]PortRange, 0)
	for _, k := range list {
		if n := len(out); n > 0 {
			last := &out[n-1]
			if last.Proto == k.Proto && last.Dest == k.Dest && last.To+1 == k.Port {
				last.To = k.Port
				continue
			}
		}
		out = append(out, PortRange{Proto: k.Proto, Dest: k.Dest, From: k.Port, To: k.Port})
	}
	return out
}

// expand turns ranges back into individual entries.
func expand(ranges []PortRange) map[portKey]struct{} {
	out := make(map[portKey]struct{})
	for _, r := range ranges {
		for p := r.From; p <= r.To; p++ {
			out[portKey{Proto: r.Proto, Dest: r.Dest, Port: p}] = struct{}{}
		}
	}
	return out
}
