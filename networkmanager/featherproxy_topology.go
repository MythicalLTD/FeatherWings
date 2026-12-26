package networkmanager

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const maxFeatherProxyTopologySize = 8 << 20
const maxFeatherProxyPeers = 4096
const maxFeatherProxyNetworks = 4096
const maxFeatherProxyMembersPerNetwork = 65536
const maxFeatherProxyProxies = 16384
const maxFeatherProxyRules = 100

// featherProxyTopology is immutable after decode; its private indexes are derived from the exact raw document digest.
type featherProxyTopology struct {
	Revision uint64 `json:"revision"`
	Mesh struct { Subnet string `json:"subnet"` } `json:"mesh"`
	Peers []featherProxyPeer `json:"peers"`
	Networks []featherProxyNetwork `json:"networks"`
	Proxies []featherProxyProxy `json:"proxies"`

	// Validation indexes are private, immutable after decode, and excluded from JSON.
	rawDigest [32]byte
	peersByID map[string]featherProxyPeer
	networksByID map[string]featherProxyNetwork
	proxiesByID map[string]featherProxyProxy
	listenersByNodeProtocolPort map[featherProxyListenerKey]map[string]parsedFeatherProxyListener
	listenersByProxyID map[string]parsedFeatherProxyListener
}

type featherProxyListenerKey struct {
	nodeID string
	protocol string
	port int
}

type parsedFeatherProxyListener struct {
	proxy featherProxyProxy
	host string
	port int
}

type featherProxyPeer struct {
	ID string `json:"id"`
	PublicKey string `json:"public_key"`
	MeshIP string `json:"mesh_ip"`
	Endpoint string `json:"endpoint,omitempty"`
	Relay bool `json:"relay,omitempty"`
	Via string `json:"via,omitempty"`
	Keepalive int `json:"keepalive,omitempty"`
}

type featherProxyNetwork struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Subnet string `json:"subnet"`
	Slices map[string]string `json:"slices"`
	Policy string `json:"policy"`
	Members []featherProxyMember `json:"members"`
	Rules []featherProxyRule `json:"rules,omitempty"`
}

type featherProxyRule struct {
	From string `json:"from"`
	To string `json:"to"`
	Protocol string `json:"protocol"`
	Ports string `json:"ports,omitempty"`
}

type featherProxyMember struct {
	ServerUUID string `json:"server_uuid"`
	NodeID string `json:"node_id"`
	IP string `json:"ip"`
	Alias string `json:"alias,omitempty"`
}

type featherProxyProxy struct {
	ID string `json:"id"`
	NodeID string `json:"node_id"`
	Protocol string `json:"protocol"`
	Listen string `json:"listen"`
	Target string `json:"target"`
	ProxyProtocol bool `json:"proxy_protocol,omitempty"`
}

// decodeFeatherProxyTopology validates the versioned topology emitted by the Panel's TopologyBuilder.
func decodeFeatherProxyTopology(raw []byte) (featherProxyTopology, error) {
	if len(raw) == 0 || len(raw) > maxFeatherProxyTopologySize {
		return featherProxyTopology{}, fmt.Errorf("FeatherProxy topology must be between 1 byte and %d bytes", maxFeatherProxyTopologySize)
	}
	var topology featherProxyTopology
	if err := json.Unmarshal(raw, &topology); err != nil {
		return featherProxyTopology{}, fmt.Errorf("decode FeatherProxy topology: %w", err)
	}
	meshPrefix, err := netip.ParsePrefix(topology.Mesh.Subnet)
	if err != nil { return featherProxyTopology{}, fmt.Errorf("invalid FeatherProxy mesh subnet: %w", err) }
	expectedMesh, _ := netip.ParsePrefix("100.96.0.0/16")
	if meshPrefix != expectedMesh { return featherProxyTopology{}, fmt.Errorf("FeatherProxy mesh subnet must remain %s", expectedMesh) }

	if len(topology.Peers) > maxFeatherProxyPeers || len(topology.Networks) > maxFeatherProxyNetworks || len(topology.Proxies) > maxFeatherProxyProxies { return featherProxyTopology{}, fmt.Errorf("FeatherProxy topology exceeds peer, network or proxy limits") }
	peerIDs := make(map[string]featherProxyPeer, len(topology.Peers))
	meshIPs := make(map[string]string, len(topology.Peers))
	publicKeys := make(map[string]string, len(topology.Peers))
	for _, peer := range topology.Peers {
		if strings.TrimSpace(peer.ID) == "" || strings.TrimSpace(peer.PublicKey) == "" || strings.TrimSpace(peer.MeshIP) == "" {
			return featherProxyTopology{}, fmt.Errorf("every FeatherProxy peer requires id, public_key, and mesh_ip")
		}
		if _, exists := peerIDs[peer.ID]; exists { return featherProxyTopology{}, fmt.Errorf("duplicate FeatherProxy peer id %q", peer.ID) }
		if !validWireGuardKey(peer.PublicKey) { return featherProxyTopology{}, fmt.Errorf("peer %q has an invalid WireGuard public key", peer.ID) }
		peerIP, err := netip.ParseAddr(peer.MeshIP)
		if err != nil || !peerIP.Is4() || !meshPrefix.Contains(peerIP) { return featherProxyTopology{}, fmt.Errorf("peer %q has an invalid or out-of-subnet mesh IP", peer.ID) }
		if peer.Endpoint != "" { if err := validateHostPort(peer.Endpoint); err != nil { return featherProxyTopology{}, fmt.Errorf("peer %q endpoint: %w", peer.ID, err) } }
		if peer.Keepalive < 0 || peer.Keepalive > 3600 { return featherProxyTopology{}, fmt.Errorf("peer %q keepalive must be between 0 and 3600", peer.ID) }
		if previous, exists := meshIPs[peer.MeshIP]; exists { return featherProxyTopology{}, fmt.Errorf("peers %q and %q share a mesh IP", previous, peer.ID) }
		meshIPs[peer.MeshIP] = peer.ID
		if previous, exists := publicKeys[peer.PublicKey]; exists { return featherProxyTopology{}, fmt.Errorf("peers %q and %q share a WireGuard public key", previous, peer.ID) }
		publicKeys[peer.PublicKey] = peer.ID
		peerIDs[peer.ID] = peer
	}
	for _, peer := range topology.Peers {
		if peer.Via == "" { continue }
		relay, exists := peerIDs[peer.Via]
		if !exists || !relay.Relay || relay.Via != "" || peer.Via == peer.ID { return featherProxyTopology{}, fmt.Errorf("peer %q references an invalid or chained relay %q", peer.ID, peer.Via) }
	}

	networkIDs := make(map[string]struct{}, len(topology.Networks))
	memberAddresses := make(map[string]string)
	for _, network := range topology.Networks {
		if len(network.Members) > maxFeatherProxyMembersPerNetwork || len(network.Rules) > maxFeatherProxyRules { return featherProxyTopology{}, fmt.Errorf("network %q exceeds member or rule limits", network.ID) }
		if strings.TrimSpace(network.ID) == "" || strings.TrimSpace(network.Name) == "" { return featherProxyTopology{}, fmt.Errorf("FeatherProxy network requires id and name") }
		if _, exists := networkIDs[network.ID]; exists { return featherProxyTopology{}, fmt.Errorf("duplicate FeatherProxy network id %q", network.ID) }
		networkIDs[network.ID] = struct{}{}
		prefix, err := netip.ParsePrefix(network.Subnet)
		if err != nil { return featherProxyTopology{}, fmt.Errorf("network %q subnet: %w", network.ID, err) }
		if err := validatePrivateNetworkPrefix(prefix, meshPrefix); err != nil { return featherProxyTopology{}, fmt.Errorf("network %q subnet: %w", network.ID, err) }
		if network.Policy != "allow" && network.Policy != "deny" { return featherProxyTopology{}, fmt.Errorf("network %q policy must be allow or deny", network.ID) }
		slices := make(map[string]netip.Prefix, len(network.Slices))
		for nodeID, rawSlice := range network.Slices {
			if _, exists := peerIDs[nodeID]; !exists { return featherProxyTopology{}, fmt.Errorf("network %q slice references unknown node %q", network.ID, nodeID) }
			slice, err := netip.ParsePrefix(rawSlice)
			if err != nil || !slice.Addr().Is4() || !prefix.Contains(slice.Masked().Addr()) || slice.Bits() < prefix.Bits() || slice.Bits() > 29 || slice.Bits()-prefix.Bits() > 16 || slice != slice.Masked() { return featherProxyTopology{}, fmt.Errorf("network %q has invalid slice for node %q", network.ID, nodeID) }
			slices[nodeID] = slice
		}
		type sliceRange struct { start, end uint32 }
		ranges := make([]sliceRange, 0, len(slices))
		for _, slice := range slices {
			address := slice.Addr().As4()
			start := binary.BigEndian.Uint32(address[:])
			mask := ^uint32(0)
			if bits := slice.Bits(); bits > 0 { mask <<= 32 - bits } else { mask = 0 }
			ranges = append(ranges, sliceRange{start: start, end: start | ^mask})
		}
		sort.Slice(ranges, func(i, j int) bool {
			if ranges[i].start != ranges[j].start { return ranges[i].start < ranges[j].start }
			return ranges[i].end < ranges[j].end
		})
		var maxEnd uint32
		for i, current := range ranges {
			if i > 0 && current.start <= maxEnd { return featherProxyTopology{}, fmt.Errorf("network %q has overlapping node slices", network.ID) }
			if i == 0 || current.end > maxEnd { maxEnd = current.end }
		}
		members := make(map[string]struct{}, len(network.Members))
		memberIPs := make(map[string]string, len(network.Members))
		for _, member := range network.Members {
			if member.ServerUUID == "" || member.NodeID == "" || member.IP == "" { return featherProxyTopology{}, fmt.Errorf("network %q contains a member with incomplete identity", network.ID) }
			if _, exists := members[member.ServerUUID]; exists { return featherProxyTopology{}, fmt.Errorf("network %q contains duplicate member %q", network.ID, member.ServerUUID) }
			members[member.ServerUUID] = struct{}{}
			memberAddresses[member.IP] = member.ServerUUID
			slice, exists := slices[member.NodeID]
			if !exists { return featherProxyTopology{}, fmt.Errorf("network %q member %q has no node slice", network.ID, member.ServerUUID) }
			ip, err := netip.ParseAddr(member.IP)
			if err != nil || !prefix.Contains(ip) || !slice.Contains(ip) { return featherProxyTopology{}, fmt.Errorf("network %q member %q IP is outside its assigned slice", network.ID, member.ServerUUID) }
			if !ip.Is4() || isReservedSliceAddress(slice, ip) { return featherProxyTopology{}, fmt.Errorf("network %q member %q uses a reserved slice address", network.ID, member.ServerUUID) }
			if previous, exists := memberIPs[member.IP]; exists { return featherProxyTopology{}, fmt.Errorf("network %q members %q and %q share an IP", network.ID, previous, member.ServerUUID) }
			memberIPs[member.IP] = member.ServerUUID
		}
		for _, rule := range network.Rules {
			for _, side := range []string{strings.ToLower(strings.TrimSpace(rule.From)), strings.ToLower(strings.TrimSpace(rule.To))} {
				if side != "*" && !validRuleSubject(side) { return featherProxyTopology{}, fmt.Errorf("network %q rule from/to must be *, an alias, or a server UUID", network.ID) }
			}
			protocol := strings.ToLower(strings.TrimSpace(rule.Protocol))
			if protocol != "tcp" && protocol != "udp" && protocol != "any" { return featherProxyTopology{}, fmt.Errorf("network %q has unsupported rule protocol %q", network.ID, rule.Protocol) }
			if rule.Ports != "" {
				parts := strings.Split(rule.Ports, "-")
				if len(parts) > 2 { return featherProxyTopology{}, fmt.Errorf("network %q rule has invalid port range", network.ID) }
				low, lowErr := strconv.Atoi(parts[0])
				high := low
				highErr := lowErr
				if len(parts) == 2 { high, highErr = strconv.Atoi(parts[1]) }
				if lowErr != nil || highErr != nil || low < 1 || high > 65535 || low > high { return featherProxyTopology{}, fmt.Errorf("network %q rule ports must be between 1 and 65535", network.ID) }
			}
		}
	}

	for i, left := range topology.Networks {
		leftPrefix, _ := netip.ParsePrefix(left.Subnet)
		for _, right := range topology.Networks[i+1:] {
			rightPrefix, _ := netip.ParsePrefix(right.Subnet)
			if leftPrefix.Contains(rightPrefix.Addr()) || rightPrefix.Contains(leftPrefix.Addr()) { return featherProxyTopology{}, fmt.Errorf("FeatherProxy networks %q and %q have overlapping subnets", left.ID, right.ID) }
		}
	}

	proxyIDs := make(map[string]struct{}, len(topology.Proxies))
	// Listener overlap is possible only for the same protocol and port on the
	// same node. Index parsed listeners once instead of reparsing every prior
	// listener for every proxy in the topology.
	listenersByNodeProtocolPort := make(map[featherProxyListenerKey]map[string]parsedFeatherProxyListener, len(topology.Proxies))
	wildcardListeners := make(map[featherProxyListenerKey]parsedFeatherProxyListener)
	listenersByProxyID := make(map[string]parsedFeatherProxyListener, len(topology.Proxies))
	for _, proxy := range topology.Proxies {
		if strings.TrimSpace(proxy.ID) == "" || strings.TrimSpace(proxy.NodeID) == "" { return featherProxyTopology{}, fmt.Errorf("FeatherProxy proxy requires id and node_id") }
		if _, exists := proxyIDs[proxy.ID]; exists { return featherProxyTopology{}, fmt.Errorf("duplicate FeatherProxy proxy id %q", proxy.ID) }
		proxyIDs[proxy.ID] = struct{}{}
		if _, exists := peerIDs[proxy.NodeID]; !exists { return featherProxyTopology{}, fmt.Errorf("proxy %q references unknown node %q", proxy.ID, proxy.NodeID) }
		protocol := strings.ToLower(proxy.Protocol)
		if protocol != "tcp" && protocol != "udp" { return featherProxyTopology{}, fmt.Errorf("proxy %q protocol must be tcp or udp", proxy.ID) }
		if err := validateIPv4HostPort(proxy.Listen); err != nil { return featherProxyTopology{}, fmt.Errorf("proxy %q listen endpoint: %w", proxy.ID, err) }
		if err := validateIPv4HostPort(proxy.Target); err != nil { return featherProxyTopology{}, fmt.Errorf("proxy %q target endpoint: %w", proxy.ID, err) }
		targetHost, _, _ := net.SplitHostPort(proxy.Target)
		if _, exists := memberAddresses[targetHost]; !exists { return featherProxyTopology{}, fmt.Errorf("proxy %q target must be an IP assigned to a private-network member", proxy.ID) }
		host, portText, _ := net.SplitHostPort(proxy.Listen)
		port, _ := strconv.Atoi(portText)
		key := featherProxyListenerKey{nodeID: proxy.NodeID, protocol: protocol, port: port}
		parsed := parsedFeatherProxyListener{proxy: proxy, host: host, port: port}
		// FeatherProxy listen addresses are validated IPv4 literals. At a fixed
		// node/protocol/port, only an identical address or 0.0.0.0 can overlap.
		// Keep an address index so even adversarial same-port topologies stay O(n).
		host = normalizeAddress(host)
		existingHosts := listenersByNodeProtocolPort[key]
		if existing, exists := existingHosts[host]; exists {
			return featherProxyTopology{}, fmt.Errorf("FeatherProxy proxies %q and %q have overlapping listeners", existing.proxy.ID, proxy.ID)
		}
		if wildcard, exists := wildcardListeners[key]; exists {
			return featherProxyTopology{}, fmt.Errorf("FeatherProxy proxies %q and %q have overlapping listeners", wildcard.proxy.ID, proxy.ID)
		}
		if host == "0.0.0.0" && len(existingHosts) > 0 {
			for _, existing := range existingHosts {
				return featherProxyTopology{}, fmt.Errorf("FeatherProxy proxies %q and %q have overlapping listeners", existing.proxy.ID, proxy.ID)
			}
		}
		if existingHosts == nil { existingHosts = make(map[string]parsedFeatherProxyListener) }
		existingHosts[host] = parsed
		listenersByNodeProtocolPort[key] = existingHosts
		if host == "0.0.0.0" { wildcardListeners[key] = parsed }
		listenersByProxyID[proxy.ID] = parsed
	}
	topology.rawDigest = sha256.Sum256(raw)
	topology.peersByID = peerIDs
	topology.networksByID = make(map[string]featherProxyNetwork, len(topology.Networks))
	for _, network := range topology.Networks { topology.networksByID[network.ID] = network }
	topology.proxiesByID = make(map[string]featherProxyProxy, len(topology.Proxies))
	for _, proxy := range topology.Proxies { topology.proxiesByID[proxy.ID] = proxy }
	topology.listenersByNodeProtocolPort = listenersByNodeProtocolPort
	topology.listenersByProxyID = listenersByProxyID
	return topology, nil
}

func validateHostPort(value string) error {
	host, portText, err := net.SplitHostPort(value)
	if err != nil { return err }
	if strings.TrimSpace(host) == "" { return fmt.Errorf("host is required") }
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 { return fmt.Errorf("port must be between 1 and 65535") }
	if _, err := netip.ParseAddr(host); err != nil {
		name := strings.TrimSuffix(strings.ToLower(host), ".")
		if name == "" || len(name) > 253 { return fmt.Errorf("invalid host %q", host) }
		for _, label := range strings.Split(name, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' { return fmt.Errorf("invalid host %q", host) }
			for _, ch := range label { if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' { return fmt.Errorf("invalid host %q", host) } }
		}
	}
	return nil
}

// validateFeatherProxyTopologyTransition protects public peer and proxy identities while allowing internal routes to change.
func FeatherProxyReservations(raw []byte, localNodeID ...string) ([]Reservation, error) {
	if len(raw) == 0 { return []Reservation{}, nil }
	topology, err := decodeFeatherProxyTopology(raw)
	if err != nil { return nil, err }
	nodeID := ""
	if len(localNodeID) > 0 { nodeID = strings.TrimSpace(localNodeID[0]) }
	return featherProxyReservationsFromTopology(topology, nodeID)
}

func featherProxyReservationsFromTopology(topology featherProxyTopology, nodeID string) ([]Reservation, error) {
	if nodeID != "" {
		if _, found := topology.peersByID[nodeID]; !found {
			return nil, fmt.Errorf("local FeatherProxy node %q is not present in the topology", nodeID)
		}
	}
	reservations := make([]Reservation, 0, len(topology.Proxies))
	for _, proxy := range topology.Proxies {
		if nodeID != "" && proxy.NodeID != nodeID { continue }
		listener, found := topology.listenersByProxyID[proxy.ID]
		if !found { return nil, fmt.Errorf("proxy %q has no validated listener index", proxy.ID) }
		reservations = append(reservations, Reservation{
			Name: "featherproxy:" + proxy.ID,
			Address: listener.host,
			Port: listener.port,
			Protocol: Protocol(strings.ToLower(proxy.Protocol)),
			Owner: "featherproxy",
			NodeID: proxy.NodeID,
		})
	}
	return reservations, nil
}



// featherProxyReservationsForKnownNode handles historical mesh snapshots that
// predate this node joining the mesh. Such a snapshot has no local listeners;
// it must not turn remote listeners into host reservations.
func featherProxyReservationsForKnownNode(raw []byte, nodeID string) ([]Reservation, error) {
	topology, err := decodeFeatherProxyTopology(raw)
	if err != nil { return nil, err }
	return featherProxyReservationsForKnownTopology(topology, nodeID)
}

func featherProxyReservationsForKnownTopology(topology featherProxyTopology, nodeID string) ([]Reservation, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" { return featherProxyReservationsFromTopology(topology, "") }
	if _, exists := topology.peersByID[nodeID]; !exists { return []Reservation{}, nil }
	return featherProxyReservationsFromTopology(topology, nodeID)
}

func featherProxyReservationsForContract(contract Contract, localNodeID ...string) ([]Reservation, error) {
	if len(contract.FeatherProxyTopology) == 0 { return []Reservation{}, nil }
	topology, err := topologyForContract(contract)
	if err != nil { return nil, err }
	nodeID := ""
	if len(localNodeID) > 0 { nodeID = strings.TrimSpace(localNodeID[0]) }
	return featherProxyReservationsFromTopology(topology, nodeID)
}

func EffectiveReservations(contract Contract, localNodeID ...string) ([]Reservation, error) {
	reservations := append([]Reservation(nil), contract.Reservations...)
	for _, endpoint := range contract.Endpoints {
		name := "endpoint:" + endpoint.ID
		for _, existing := range reservations { if existing.Name == name { return nil, fmt.Errorf("public endpoint name %q is already reserved", name) }; if reservationOverlaps(existing, endpoint.Public.Address, endpoint.Public.Port, endpoint.Public.Protocol) { return nil, fmt.Errorf("public endpoint %q conflicts with protected port %q", endpoint.ID, existing.Name) } }
		reservations = append(reservations, Reservation{Name:name, Address:endpoint.Public.Address, Port:endpoint.Public.Port, Protocol:endpoint.Public.Protocol, Owner:"network-manager"})
	}
	proxies, err := featherProxyReservationsForContract(contract, localNodeID...)
	if err != nil { return nil, err }
	nodeID := ""
	if len(localNodeID)>0 { nodeID=strings.TrimSpace(localNodeID[0]) }
	// The topology decoder has already checked proxy-to-proxy overlaps within
	// each node. Compare each proxy only with reservations from other sources,
	// then use a compact address index for the no-local-identity case where
	// listeners from every node must be considered together.
	explicitReservationCount := len(reservations)
	proxyListeners := make(map[featherProxyListenerKey]map[string]Reservation, len(proxies))
	wildcardListeners := make(map[featherProxyListenerKey]Reservation)
	for _, proxy := range proxies {
		for _, existing := range reservations[:explicitReservationCount] {
			if existing.Name == proxy.Name { return nil, fmt.Errorf("FeatherProxy listener name %q is already reserved", proxy.Name) }
			if nodeID != "" && reservationOverlaps(existing, proxy.Address, proxy.Port, proxy.Protocol) {
				return nil, fmt.Errorf("FeatherProxy listener %q conflicts with protected port %q", proxy.Name, existing.Name)
			}
		}
		key := featherProxyListenerKey{nodeID: proxy.NodeID, protocol: strings.ToLower(string(proxy.Protocol)), port: proxy.Port}
		host := normalizeAddress(proxy.Address)
		hosts := proxyListeners[key]
		if existing, found := hosts[host]; found {
			return nil, fmt.Errorf("FeatherProxy listener %q conflicts with protected port %q", proxy.Name, existing.Name)
		}
		if existing, found := wildcardListeners[key]; found {
			return nil, fmt.Errorf("FeatherProxy listener %q conflicts with protected port %q", proxy.Name, existing.Name)
		}
		if host == "0.0.0.0" && len(hosts) > 0 {
			for _, existing := range hosts {
				return nil, fmt.Errorf("FeatherProxy listener %q conflicts with protected port %q", proxy.Name, existing.Name)
			}
		}
		if hosts == nil { hosts = make(map[string]Reservation) }
		hosts[host] = proxy
		proxyListeners[key] = hosts
		if host == "0.0.0.0" { wildcardListeners[key] = proxy }
		reservations = append(reservations, proxy)
	}
	return reservations, nil
}

func validateFeatherProxyTopologyTransition(previous, desired featherProxyTopology, approvedRemovals ...[]string) error {
	approved := make(map[string]struct{})
	if len(approvedRemovals) > 0 {
		for _, key := range approvedRemovals[0] {
			key = strings.TrimSpace(key)
			if key != "" { approved[key] = struct{}{} }
		}
	}
	isApproved := func(key string) bool { _, ok := approved[key]; return ok }
	for _, old := range previous.Peers {
		if _, exists := desired.peersByID[old.ID]; !exists && !isApproved("featherproxy:peer:"+old.ID) {
			return fmt.Errorf("FeatherProxy peer %q cannot be removed without explicit approval", old.ID)
		}
	}
	for _, peer := range desired.Peers {
		if old, exists := previous.peersByID[peer.ID]; exists {
			// MeshIP, relay selection, and keepalive are internal overlay/routing details.
			// Public key and endpoint identify the externally reachable peer.
			if old.PublicKey != peer.PublicKey || normalizeEndpoint(old.Endpoint) != normalizeEndpoint(peer.Endpoint) { return fmt.Errorf("public identity for FeatherProxy peer %q is immutable", peer.ID) }
		}
	}
	for _, old := range previous.Networks {
		if _, exists := desired.networksByID[old.ID]; !exists {
			if !isApproved("featherproxy:network:"+old.ID) {
				return fmt.Errorf("FeatherProxy network %q cannot be removed without explicit approval", old.ID)
			}
			continue
		}
		next, exists := desired.networksByID[old.ID]
		if !exists { continue }
		nextMembers := make(map[string]struct{}, len(next.Members))
		for _, member := range next.Members { nextMembers[member.ServerUUID] = struct{}{} }
		for _, member := range old.Members {
			if _, exists := nextMembers[member.ServerUUID]; !exists && !isApproved("featherproxy:member:"+old.ID+":"+member.ServerUUID) {
				return fmt.Errorf("FeatherProxy member %q in network %q cannot be removed without explicit approval", member.ServerUUID, old.ID)
			}
		}
	}
	for _, network := range desired.Networks {
		if old, exists := previous.networksByID[network.ID]; exists {
			if old.Subnet != network.Subnet { return fmt.Errorf("subnet for FeatherProxy network %q is immutable", network.ID) }
			oldMembers := make(map[string]string, len(old.Members))
			for _, member := range old.Members { oldMembers[member.ServerUUID] = member.IP }
			for _, member := range network.Members { if ip, ok := oldMembers[member.ServerUUID]; ok && ip != member.IP { return fmt.Errorf("private IP for server %q in network %q is immutable", member.ServerUUID, network.ID) } }
		}
	}
	for _, old := range previous.Proxies {
		if _, exists := desired.proxiesByID[old.ID]; !exists && !isApproved("featherproxy:proxy:"+old.ID) {
			return fmt.Errorf("FeatherProxy proxy %q cannot be removed without explicit approval", old.ID)
		}
	}
	for _, proxy := range desired.Proxies {
		if old, exists := previous.proxiesByID[proxy.ID]; exists {
			if old.NodeID != proxy.NodeID && !isApproved("featherproxy:proxy:"+proxy.ID) {
				return fmt.Errorf("FeatherProxy proxy %q cannot change owning node without explicit migration approval", proxy.ID)
			}
			if normalizeEndpoint(old.Listen) != normalizeEndpoint(proxy.Listen) || strings.ToLower(old.Protocol) != strings.ToLower(proxy.Protocol) || old.ProxyProtocol != proxy.ProxyProtocol { return fmt.Errorf("public listener for FeatherProxy proxy %q is immutable", proxy.ID) }
		}
	}
	return nil
}

func normalizeEndpoint(value string) string {
	host, port, err := net.SplitHostPort(value)
	if err != nil { return strings.TrimSpace(value) }
	return normalizeAddress(host) + ":" + port
}

func sameFeatherProxyTopologyContent(left, right featherProxyTopology) bool {
	left.Revision = 0
	right.Revision = 0
	return sameFeatherProxyTopology(left, right)
}
func sameFeatherProxyTopology(left, right featherProxyTopology) bool {
	leftBytes, err := marshalCanonicalTopology(left); if err != nil { return false }
	rightBytes, err := marshalCanonicalTopology(right); if err != nil { return false }
	return bytes.Equal(leftBytes, rightBytes)
}

func marshalCanonicalTopology(topology featherProxyTopology) ([]byte, error) {
	copy := topology
	copy.Peers = append([]featherProxyPeer(nil), topology.Peers...)
	sort.Slice(copy.Peers, func(i, j int) bool { return copy.Peers[i].ID < copy.Peers[j].ID })
	copy.Networks = append([]featherProxyNetwork(nil), topology.Networks...)
	sort.Slice(copy.Networks, func(i, j int) bool { return copy.Networks[i].ID < copy.Networks[j].ID })
	for i := range copy.Networks {
		copy.Networks[i].Members = append([]featherProxyMember(nil), copy.Networks[i].Members...)
		sort.Slice(copy.Networks[i].Members, func(a, b int) bool { return copy.Networks[i].Members[a].ServerUUID < copy.Networks[i].Members[b].ServerUUID })
	}
	copy.Proxies = append([]featherProxyProxy(nil), topology.Proxies...)
	sort.Slice(copy.Proxies, func(i, j int) bool { return copy.Proxies[i].ID < copy.Proxies[j].ID })
	return json.Marshal(copy)
}

func validWireGuardKey(value string) bool {
	if len(value) != 44 || !strings.HasSuffix(value, "=") { return false }
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validatePrivateNetworkPrefix(prefix, mesh netip.Prefix) error {
	if !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 8 || prefix.Bits() > 29 { return fmt.Errorf("subnet must be a canonical IPv4 prefix between /8 and /29") }
	privateRanges := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}
	private := false
	for _, raw := range privateRanges { allowed, _ := netip.ParsePrefix(raw); if allowed.Contains(prefix.Addr()) && prefix.Bits() >= allowed.Bits() { private = true; break } }
	if !private { return fmt.Errorf("subnet must be inside an RFC1918 or shared CGNAT range") }
	if prefixesOverlap(prefix, mesh) { return fmt.Errorf("subnet overlaps the node mesh %s", mesh) }
	return nil
}

func prefixesOverlap(left, right netip.Prefix) bool {
	if left.Addr().Is4() != right.Addr().Is4() { return false }
	return left.Contains(right.Masked().Addr()) || right.Contains(left.Masked().Addr())
}

func isReservedSliceAddress(prefix netip.Prefix, address netip.Addr) bool {
	if !prefix.Addr().Is4() || !address.Is4() { return true }
	base := prefix.Masked().Addr().As4()
	value := address.As4()
	baseInt := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	valueInt := uint32(value[0])<<24 | uint32(value[1])<<16 | uint32(value[2])<<8 | uint32(value[3])
	size := uint32(1) << uint(32-prefix.Bits())
	return valueInt == baseInt || valueInt == baseInt+1 || valueInt == baseInt+size-1
}

func validRuleSubject(value string) bool {
	if len(value) == 0 { return false }
	if len(value) <= 63 {
		valid := true
		for i, ch := range value { if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' { valid = false; break }; if (i == 0 || i == len(value)-1) && ch == '-' { valid = false; break } }
		if valid { return true }
	}
	if len(value) < 8 || len(value) > 36 { return false }
	for _, ch := range value { if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && ch != '-' { return false } }
	return true
}

func validateIPv4HostPort(value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil { return err }
	address, err := netip.ParseAddr(host)
	if err != nil || !address.Is4() { return fmt.Errorf("host must be an IPv4 address") }
	if _, err := strconv.Atoi(port); err != nil { return fmt.Errorf("invalid port") }
	return validateHostPort(value)
}
