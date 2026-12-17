package networkmanager

import (
	"fmt"
	"sort"
	"strconv"

	"github.com/mythicalltd/featherwings/environment"
)

// AllocationBinding describes one host-published server port.
type AllocationBinding struct {
	ServerID string
	Address string
	Port int
	Protocol Protocol
}

// PortConflict identifies an allocation that collides with protected infrastructure.
type PortConflict struct {
	ServerID string `json:"server_id,omitempty"`
	Address string `json:"address"`
	Port int `json:"port"`
	Protocol Protocol `json:"protocol"`
	ProtectedPort string `json:"protected_port"`
	Owner string `json:"owner,omitempty"`
}

// FindAllocationConflicts checks published allocation bindings against protected listeners.
func FindAllocationConflicts(reservations []Reservation, allocations []AllocationBinding) []PortConflict {
	conflicts := make([]PortConflict, 0)
	seen := make(map[string]struct{})
	for _, allocation := range allocations {
		if allocation.Port < 1 || allocation.Port > 65535 { continue }
		address := allocation.Address
		if address == "" { address = "0.0.0.0" }
		protocol := allocation.Protocol
		if protocol != ProtocolTCP && protocol != ProtocolUDP { continue }
		for _, reservation := range reservations {
			if !portsOverlap(reservation.Address, reservation.Port, reservation.Protocol, address, allocation.Port, protocol) { continue }
			key := allocation.ServerID + "|" + normalizeAddress(address) + "|" + string(protocol) + "|" + strconv.Itoa(allocation.Port) + "|" + reservation.Name
			if _, ok := seen[key]; ok { continue }
			seen[key] = struct{}{}
			conflicts = append(conflicts, PortConflict{ServerID: allocation.ServerID, Address: address, Port: allocation.Port, Protocol: protocol, ProtectedPort: reservation.Name, Owner: reservation.Owner})
		}
	}
	sort.Slice(conflicts, func(i, j int) bool {
		if conflicts[i].ServerID != conflicts[j].ServerID { return conflicts[i].ServerID < conflicts[j].ServerID }
		if conflicts[i].Port != conflicts[j].Port { return conflicts[i].Port < conflicts[j].Port }
		if conflicts[i].Protocol != conflicts[j].Protocol { return conflicts[i].Protocol < conflicts[j].Protocol }
		return conflicts[i].ProtectedPort < conflicts[j].ProtectedPort
	})
	return conflicts
}

// BindingsFromAllocations converts Wings allocation configuration into host-published TCP and UDP bindings.
func BindingsFromAllocations(serverID string, allocations environment.Allocations) []AllocationBinding {
	out := make([]AllocationBinding, 0)
	for port, bindings := range (&allocations).DockerBindings() {
		portNumber := port.Int()
		protocol := Protocol(port.Proto())
		if portNumber < 1 || portNumber > 65535 || (protocol != ProtocolTCP && protocol != ProtocolUDP) {
			continue
		}
		for _, binding := range bindings {
			address := binding.HostIP
			if address == "" {
				address = "0.0.0.0"
			}
			hostPort, err := strconv.Atoi(binding.HostPort)
			if err != nil || hostPort < 1 || hostPort > 65535 {
				continue
			}
			out = append(out, AllocationBinding{ServerID: serverID, Address: address, Port: hostPort, Protocol: protocol})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port { return out[i].Port < out[j].Port }
		if out[i].Protocol != out[j].Protocol { return out[i].Protocol < out[j].Protocol }
		return out[i].Address < out[j].Address
	})
	return out
}

// ListenerConflict identifies a newly requested reservation already bound by an unmanaged host service.
type ListenerConflict struct {
	Reservation string `json:"reservation"`
	Address string `json:"address"`
	Port int `json:"port"`
	Protocol Protocol `json:"protocol"`
	State string `json:"state,omitempty"`
}

func FindListenerConflicts(reservations []Reservation, listeners []Listener, existingProxyReservations []Reservation) []ListenerConflict {
	conflicts := make([]ListenerConflict, 0)
	for _, reservation := range reservations {
		for _, listener := range listeners {
			if !portsOverlap(reservation.Address, reservation.Port, reservation.Protocol, listener.Address, listener.Port, listener.Protocol) { continue }
			managed := false
			for _, existing := range existingProxyReservations {
				if normalizeAddress(existing.Address) == normalizeAddress(listener.Address) && existing.Port == listener.Port && existing.Protocol == listener.Protocol { managed = true; break }
			}
			if managed { continue }
			conflicts = append(conflicts, ListenerConflict{Reservation:reservation.Name, Address:listener.Address, Port:listener.Port, Protocol:listener.Protocol, State:listener.State})
		}
	}
	sort.Slice(conflicts, func(i,j int) bool {
		if conflicts[i].Port != conflicts[j].Port { return conflicts[i].Port < conflicts[j].Port }
		if conflicts[i].Protocol != conflicts[j].Protocol { return conflicts[i].Protocol < conflicts[j].Protocol }
		return conflicts[i].Reservation < conflicts[j].Reservation
	})
	return conflicts
}

// FindNewAllocationConflicts returns only collisions introduced by a proposed allocation change.
// Existing conflicts are excluded so unrelated server configuration updates can still synchronize.
func FindNewAllocationConflicts(reservations []Reservation, current, proposed []AllocationBinding) []PortConflict {
	previous := FindAllocationConflicts(reservations, current)
	known := make(map[string]struct{}, len(previous))
	for _, conflict := range previous { known[allocationConflictKey(conflict)] = struct{}{} }
	all := FindAllocationConflicts(reservations, proposed)
	newConflicts := make([]PortConflict, 0, len(all))
	for _, conflict := range all { if _, exists := known[allocationConflictKey(conflict)]; !exists { newConflicts = append(newConflicts, conflict) } }
	return newConflicts
}

func allocationConflictKey(conflict PortConflict) string {
	return conflict.ServerID + "|" + normalizeAddress(conflict.Address) + "|" + strconv.Itoa(conflict.Port) + "|" + string(conflict.Protocol) + "|" + conflict.ProtectedPort
}

// AllocationConflictError reports a proposed allocation change that claims protected infrastructure ports.
type AllocationConflictError struct { Conflicts []PortConflict }

func (e *AllocationConflictError) Error() string {
	if e == nil { return "server allocation conflicts with protected infrastructure ports" }
	return fmt.Sprintf("%d new server allocation conflict(s) with protected infrastructure ports", len(e.Conflicts))
}
