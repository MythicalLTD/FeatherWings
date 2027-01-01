package networkmanager

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// ValidateContract rejects invalid, duplicate, or conflicting network entries.
func firewallFamilyMayMatchReservation(family int,reservation Reservation)bool{
	addresses:=append([]string{reservation.Address},reservation.ResolvedAddresses...)
	knownAny:=false
	for _,address:=range addresses{
		ip,err:=netip.ParseAddr(strings.Trim(strings.TrimSpace(address),"[]"))
		if err!=nil{continue}
		ip = ip.WithZone("").Unmap()
		knownAny=true
		if ip.Is6()&&ip.IsUnspecified(){return true}
		if familyForAddr(ip)==family{return true}
	}
	// If we cannot resolve any address, fail conservatively and treat it as
	// potentially overlapping a protected listener.
	return !knownAny
}

func firewallDestinationMayMatchReservation(destination string,reservation Reservation)bool{
	if strings.TrimSpace(destination)==""{return true}
	prefix,err:=netip.ParsePrefix(strings.TrimSpace(destination))
	if err!=nil{return true}
	addresses:=append([]string{reservation.Address},reservation.ResolvedAddresses...)
	knownAny:=false
	for _,address:=range addresses{
		ip,err:=netip.ParseAddr(strings.Trim(strings.TrimSpace(address),"[]"))
		if err!=nil{continue}
		ip = ip.WithZone("").Unmap()
		knownAny=true
		if ip.Is6()&&ip.IsUnspecified(){return true}
		if ip.Is4()!=prefix.Addr().Unmap().Is4(){continue}
		if ip.IsUnspecified()||prefix.Contains(ip){return true}
	}
	return !knownAny
}

func ValidateContract(contract Contract, localNodeID ...string) error {
	return validateContract(contract,true,localNodeID...)
}

// ValidateContractStructure validates persisted contract structure without
// treating remote FeatherProxy listeners as local host protection targets.
func ValidateContractStructure(contract Contract) error {
	return validateContract(contract,false)
}

func validateContract(contract Contract,includeUnscopedProxyListeners bool,localNodeID ...string) error {
	reservationNames := make(map[string]struct{}, len(contract.Reservations))
	for i, reservation := range contract.Reservations {
		if err := validateReservation(reservation); err != nil {
			return err
		}
		name := strings.TrimSpace(reservation.Name)
		if _, exists := reservationNames[name]; exists {
			return fmt.Errorf("duplicate protected port name %q", name)
		}
		reservationNames[name] = struct{}{}
		for _, existing := range contract.Reservations[:i] {
			if reservationsOverlap(existing, reservation) && !sameBuiltInListenerFamily(existing, reservation) {
				return fmt.Errorf("protected ports %q and %q overlap", existing.Name, reservation.Name)
			}
		}
	}

	endpointIDs := make(map[string]struct{}, len(contract.Endpoints))
	for i, endpoint := range contract.Endpoints {
		if err := validateEndpoint(endpoint); err != nil {
			return err
		}
		if _, exists := endpointIDs[endpoint.ID]; exists {
			return fmt.Errorf("duplicate endpoint ID %q", endpoint.ID)
		}
		endpointIDs[endpoint.ID] = struct{}{}
		for _, reservation := range contract.Reservations {
			if reservationOverlaps(reservation, endpoint.Public.Address, endpoint.Public.Port, endpoint.Public.Protocol) {
				return fmt.Errorf("endpoint %q conflicts with protected port %q", endpoint.ID, reservation.Name)
			}
		}
		for _, existing := range contract.Endpoints[:i] {
			if portsOverlap(existing.Public.Address, existing.Public.Port, existing.Public.Protocol, endpoint.Public.Address, endpoint.Public.Port, endpoint.Public.Protocol) {
				return fmt.Errorf("public endpoints %q and %q overlap", existing.ID, endpoint.ID)
			}
		}
	}
	linkIDs:=make(map[string]ManagedLink,len(contract.ManagedLinks))
	linkNames:=make(map[string]string,len(contract.ManagedLinks))
	for _,link:=range contract.ManagedLinks{
		if err:=validateManagedLink(link);err!=nil{return err}
		if _,ok:=linkIDs[link.ID];ok{return fmt.Errorf("duplicate managed link ID %q",link.ID)}
		if existing,ok:=linkNames[link.Name];ok{return fmt.Errorf("managed links %q and %q share a name",existing,link.ID)}
		linkIDs[link.ID]=link
		linkNames[link.Name]=link.ID
	}
	addressIDs:=make(map[string]struct{},len(contract.ManagedAddresses))
	addressPrefixes:=make(map[string]string,len(contract.ManagedAddresses))
	for _,address:=range contract.ManagedAddresses{
		if err:=validateManagedAddress(address);err!=nil{return err}
		if _,ok:=addressIDs[address.ID];ok{return fmt.Errorf("duplicate managed address ID %q",address.ID)}
		addressIDs[address.ID]=struct{}{}
		if _,ok:=linkIDs[address.LinkID];!ok{return fmt.Errorf("managed address %q references unknown link %q",address.ID,address.LinkID)}
		key:=address.LinkID+"|"+canonicalInterfacePrefix(address.Prefix)
		if existing,ok:=addressPrefixes[key];ok{return fmt.Errorf("managed addresses %q and %q duplicate a prefix on the same link",existing,address.ID)}
		addressPrefixes[key]=address.ID
	}
	for _,link:=range contract.ManagedLinks{
		if link.Parent!=""{
			if _,managed:=linkNames[link.Parent];managed{return fmt.Errorf("managed link %q cannot use another managed link as its parent in the current driver",link.ID)}
		}
	}

	routeIDs:=make(map[string]struct{},len(contract.ManagedRoutes))
	routeDestinations:=make(map[string]string,len(contract.ManagedRoutes))
	routeByID:=make(map[string]ManagedRoute,len(contract.ManagedRoutes))
	for _,route:=range contract.ManagedRoutes{
		if err:=validateManagedRoute(route);err!=nil{return err}
		if _,ok:=routeIDs[route.ID];ok{return fmt.Errorf("duplicate managed route ID %q",route.ID)}
		routeIDs[route.ID]=struct{}{}
		routeByID[route.ID]=route
		key:=fmt.Sprintf("%d|%s|%d",route.Table,canonicalPrefix(route.Destination),route.Metric)
		if existing,ok:=routeDestinations[key];ok{return fmt.Errorf("managed routes %q and %q share a destination and table",existing,route.ID)}
		routeDestinations[key]=route.ID
	}
	ruleIDs:=make(map[string]struct{},len(contract.ManagedRules))
	rulePriorities:=make(map[string]string,len(contract.ManagedRules))
	for _,rule:=range contract.ManagedRules{
		if err:=validateManagedRule(rule);err!=nil{return err}
		if _,ok:=ruleIDs[rule.ID];ok{return fmt.Errorf("duplicate managed routing rule ID %q",rule.ID)}
		ruleIDs[rule.ID]=struct{}{}
		key:=fmt.Sprintf("%d|%d",rule.Family,rule.Priority)
		if existing,ok:=rulePriorities[key];ok{return fmt.Errorf("managed routing rules %q and %q share a family and priority",existing,rule.ID)}
		rulePriorities[key]=rule.ID
	}

	failoverIDs:=make(map[string]struct{},len(contract.FailoverGroups))
	failoverRoutes:=make(map[string]string,len(contract.FailoverGroups)*2)
	for _,group:=range contract.FailoverGroups{
		if err:=validateManagedFailoverGroup(group,routeByID);err!=nil{return err}
		if _,exists:=failoverIDs[group.ID];exists{return fmt.Errorf("duplicate managed failover group ID %q",group.ID)}
		failoverIDs[group.ID]=struct{}{}
		for _,routeID:=range []string{group.PrimaryRouteID,group.BackupRouteID}{
			if existing,exists:=failoverRoutes[routeID];exists{return fmt.Errorf("managed route %q is already assigned to failover group %q",routeID,existing)}
			failoverRoutes[routeID]=group.ID
		}
		primaryRoute := routeByID[group.PrimaryRouteID]
		table := primaryRoute.Table
		primaryPrefix, _ := netip.ParsePrefix(primaryRoute.Destination)
		primaryFamily := familyForAddr(primaryPrefix.Addr())
		hasSelector := false
		for _, rule := range contract.ManagedRules {
			if rule.Table == table && rule.Family == primaryFamily {
				hasSelector = true
				break
			}
		}
		if !hasSelector {
			return fmt.Errorf("failover group %q uses routing table %d but no managed policy rule selects it for address family %d", group.ID, table, primaryFamily)
		}
	}

	dockerNetworkIDs:=make(map[string]ManagedDockerNetwork,len(contract.ManagedDockerNetworks))
	dockerNetworkNames:=make(map[string]string,len(contract.ManagedDockerNetworks))
	for _,network:=range contract.ManagedDockerNetworks{
		if err:=validateManagedDockerNetwork(network);err!=nil{return err}
		if _,ok:=dockerNetworkIDs[network.ID];ok{return fmt.Errorf("duplicate managed Docker network ID %q",network.ID)}
		if existing,ok:=dockerNetworkNames[network.Name];ok{return fmt.Errorf("managed Docker networks %q and %q share a name",existing,network.ID)}
		dockerNetworkIDs[network.ID]=network
		dockerNetworkNames[network.Name]=network.ID
	}
	dockerAttachmentIDs:=make(map[string]struct{},len(contract.ManagedDockerAttachments))
	dockerAttachmentPairs:=make(map[string]string,len(contract.ManagedDockerAttachments))
	dockerAttachmentAddresses:=make(map[string]string,len(contract.ManagedDockerAttachments))
	for _,attachment:=range contract.ManagedDockerAttachments{
		if err:=validateManagedDockerAttachment(attachment);err!=nil{return err}
		if _,ok:=dockerAttachmentIDs[attachment.ID];ok{return fmt.Errorf("duplicate managed Docker attachment ID %q",attachment.ID)}
		dockerAttachmentIDs[attachment.ID]=struct{}{}
		pair:=attachment.NetworkID+"|"+attachment.ContainerID
		if existing,ok:=dockerAttachmentPairs[pair];ok{return fmt.Errorf("Docker attachments %q and %q attach the same container to the same network",existing,attachment.ID)}
		dockerAttachmentPairs[pair]=attachment.ID
		if _,ok:=dockerNetworkIDs[attachment.NetworkID];!ok{return fmt.Errorf("Docker attachment %q references unknown managed network %q",attachment.ID,attachment.NetworkID)}
		networkSpec:=dockerNetworkIDs[attachment.NetworkID]
		for _,address:=range []string{attachment.IPv4,attachment.IPv6}{
			if address==""{continue}
			key:=attachment.NetworkID+"|"+normalizeIPString(address)
			if existing,ok:=dockerAttachmentAddresses[key];ok{return fmt.Errorf("Docker attachments %q and %q use the same static IP",existing,attachment.ID)}
			dockerAttachmentAddresses[key]=attachment.ID
			parsed,_:=netip.ParseAddr(address)
			if parsed.Is6()&&!networkSpec.EnableIPv6{return fmt.Errorf("Docker attachment %q requests IPv6 on a network with IPv6 disabled",attachment.ID)}
			contained:=false
			for _,ipam:=range networkSpec.IPAM{
				subnet,_:=netip.ParsePrefix(ipam.Subnet)
				if subnet.Addr().Is4()==parsed.Is4()&&subnet.Contains(parsed){contained=true;break}
			}
			if !contained{return fmt.Errorf("Docker attachment %q static address %q is outside the network's declared IPAM subnets",attachment.ID,address)}
		}
	}

	effectiveReservations, err := EffectiveReservations(contract, localNodeID...)
	if err != nil { return fmt.Errorf("derive effective protected listeners: %w", err) }
	// Persistence validation has no host identity. Do not treat listeners on
	// remote FeatherProxy nodes as local firewall/NAT protection targets.
	if !includeUnscopedProxyListeners&&len(localNodeID)==0{
		scoped:=effectiveReservations[:0]
		for _,reservation:=range effectiveReservations{if reservation.Owner!="featherproxy"{scoped=append(scoped,reservation)}}
		effectiveReservations=scoped
	}

	firewallIDs:=make(map[string]struct{},len(contract.ManagedFirewallRules))
	for _,rule:=range contract.ManagedFirewallRules{
		if err:=validateManagedFirewallRule(rule);err!=nil{return err}
		if _,ok:=firewallIDs[rule.ID];ok{return fmt.Errorf("duplicate managed firewall rule ID %q",rule.ID)}
		firewallIDs[rule.ID]=struct{}{}
		if (rule.Direction=="input"||rule.Direction=="output")&&(rule.Action=="drop"||rule.Action=="reject"){
			for _,reservation:=range effectiveReservations{
				if rule.Protocol!=""&&rule.Protocol!=reservation.Protocol{continue}
				address,port:=rule.Destination,rule.DestinationPort
				if rule.Direction=="output"{address,port=rule.Source,rule.SourcePort}
				if port>0&&port!=reservation.Port{continue}
				if rule.Family!=0&&!firewallFamilyMayMatchReservation(rule.Family,reservation){continue}
				if firewallDestinationMayMatchReservation(address,reservation){return fmt.Errorf("managed firewall rule %q could block protected listener %q",rule.ID,reservation.Name)}
			}
		}
	}
	natIDs:=make(map[string]struct{},len(contract.ManagedNATRules))
	if contract.ManagedForwarding!=nil&&contract.ManagedForwarding.IPv4==nil&&contract.ManagedForwarding.IPv6==nil{
		return fmt.Errorf("managed_forwarding must specify ipv4, ipv6, or both")
	}
	natTuples:=make(map[string]string,len(contract.ManagedNATRules))
	for _,rule:=range contract.ManagedNATRules{
		if err:=validateManagedNATRule(rule);err!=nil{return err}
		if _,ok:=natIDs[rule.ID];ok{return fmt.Errorf("duplicate managed NAT rule ID %q",rule.ID)}
		natIDs[rule.ID]=struct{}{}
		key:=strings.Join([]string{normalizeIPString(rule.PublicAddress),fmt.Sprint(rule.PublicPort),string(rule.Protocol)},"|")
		if existing,ok:=natTuples[key];ok{return fmt.Errorf("managed NAT rules %q and %q use the same public listener",existing,rule.ID)}
		natTuples[key]=rule.ID
		for _,reservation:=range effectiveReservations{
			if reservationOverlaps(reservation,rule.PublicAddress,rule.PublicPort,rule.Protocol){
				return fmt.Errorf("managed NAT rule %q public listener conflicts with protected port %q",rule.ID,reservation.Name)
			}
			if reservationOverlaps(reservation,rule.TargetAddress,rule.TargetPort,rule.Protocol){
				return fmt.Errorf("managed NAT rule %q target conflicts with protected port %q",rule.ID,reservation.Name)
			}
		}
		
	}
	snatIDs := make(map[string]struct{}, len(contract.ManagedSNATRules))
	snatKeys := make(map[string]string, len(contract.ManagedSNATRules))
	for _, rule := range contract.ManagedSNATRules {
		if err := validateManagedSNATRule(rule); err != nil { return err }
		if _, exists := snatIDs[rule.ID]; exists { return fmt.Errorf("duplicate managed SNAT rule ID %q", rule.ID) }
		snatIDs[rule.ID] = struct{}{}
		key := strings.Join([]string{canonicalOptionalPrefix(rule.Source), canonicalOptionalPrefix(rule.Destination), rule.OutputInterface}, "|")
		if existing, exists := snatKeys[key]; exists { return fmt.Errorf("managed SNAT rules %q and %q have identical selectors", existing, rule.ID) }
		snatKeys[key] = rule.ID
	}
	dnsIDs := make(map[string]struct{}, len(contract.ManagedDNSRecords))
	dnsNames := make(map[string]string, len(contract.ManagedDNSRecords))
	for _, record := range contract.ManagedDNSRecords {
		if err := validateManagedDNSRecord(record); err != nil { return err }
		if _, exists := dnsIDs[record.ID]; exists { return fmt.Errorf("duplicate managed DNS record ID %q", record.ID) }
		dnsIDs[record.ID] = struct{}{}
		key := record.Type + "|" + record.Name
		if existing, exists := dnsNames[key]; exists { return fmt.Errorf("managed DNS records %q and %q share a name and type", existing, record.ID) }
		dnsNames[key] = record.ID
	}
	return nil
}

// ValidateTransition allows internal target changes while preserving public identity.
// Endpoint removal requires an explicit entry in allowedRemovals.
func ValidateTransition(previous, desired Contract, allowedRemovals []string, localNodeID ...string) error {
	if err := cacheContractTopology(&previous); err != nil {
		return fmt.Errorf("previous FeatherProxy topology is invalid: %w", err)
	}
	if err := cacheContractTopology(&desired); err != nil {
		return fmt.Errorf("desired FeatherProxy topology is invalid: %w", err)
	}
	if err := ValidateContract(previous, localNodeID...); err != nil {
		return fmt.Errorf("previous contract is invalid: %w", err)
	}
	if err := ValidateContract(desired, localNodeID...); err != nil {
		return fmt.Errorf("desired contract is invalid: %w", err)
	}

	desiredReservations := make(map[string]Reservation, len(desired.Reservations))
	for _, reservation := range desired.Reservations {
		desiredReservations[reservation.Name] = reservation
	}
	for _, reservation := range previous.Reservations {
		next, exists := desiredReservations[reservation.Name]
		if !exists {
			return fmt.Errorf("protected port %q cannot be removed implicitly", reservation.Name)
		}
		if !sameReservation(reservation, next) {
			return fmt.Errorf("protected port %q cannot be reassigned", reservation.Name)
		}
	}

	allowed := make(map[string]struct{}, len(allowedRemovals))
	for _, id := range allowedRemovals {
		allowed[strings.TrimSpace(id)] = struct{}{}
	}
	desiredEndpoints := make(map[string]Endpoint, len(desired.Endpoints))
	for _, endpoint := range desired.Endpoints {
		desiredEndpoints[endpoint.ID] = endpoint
	}
	for _, endpoint := range previous.Endpoints {
		next, exists := desiredEndpoints[endpoint.ID]
		if !exists {
			if _, approved := allowed[endpoint.ID]; !approved {
				return fmt.Errorf("endpoint %q cannot be removed without explicit approval", endpoint.ID)
			}
			continue
		}
		if !sameIdentity(endpoint.Public, next.Public) {
			return fmt.Errorf("public identity for endpoint %q is immutable", endpoint.ID)
		}
	}
	desiredLinks:=make(map[string]ManagedLink,len(desired.ManagedLinks))
	for _,link:=range desired.ManagedLinks{desiredLinks[link.ID]=link}
	for _,link:=range previous.ManagedLinks{
		next,ok:=desiredLinks[link.ID]
		if !ok||!sameManagedLinkIdentity(link,next){
			if _,approved:=allowed["link:"+link.ID];!approved{return fmt.Errorf("managed link %q cannot be removed or recreated without explicit approval (approve link:%s)",link.ID,link.ID)}
			{
				for _,route:=range previous.ManagedRoutes{
				if route.Device==link.Name{
					return fmt.Errorf("managed link %q is still referenced by route %q; remove or move that route in a separate transaction before changing the link identity",link.ID,route.ID)
				}
				}
			}
		}
	}
	desiredAddresses:=make(map[string]ManagedAddress,len(desired.ManagedAddresses))
	for _,address:=range desired.ManagedAddresses{desiredAddresses[address.ID]=address}
	for _,address:=range previous.ManagedAddresses{
		next,ok:=desiredAddresses[address.ID]
		if !ok||!sameManagedAddress(address,next){
			if _,approved:=allowed["address:"+address.ID];!approved{return fmt.Errorf("managed address %q cannot be removed or changed without explicit approval (approve address:%s)",address.ID,address.ID)}
		}
	}

	desiredRoutes:=make(map[string]struct{},len(desired.ManagedRoutes))
	for _,route:=range desired.ManagedRoutes{desiredRoutes[route.ID]=struct{}{}}
	for _,route:=range previous.ManagedRoutes{if _,ok:=desiredRoutes[route.ID];!ok{if _,approved:=allowed["route:"+route.ID];!approved{return fmt.Errorf("managed route %q cannot be removed without explicit approval (approve route:%s)",route.ID,route.ID)}}}
	desiredFailovers:=make(map[string]ManagedFailoverGroup,len(desired.FailoverGroups))
	for _,group:=range desired.FailoverGroups{desiredFailovers[group.ID]=group}
	for _,group:=range previous.FailoverGroups{
		next,exists:=desiredFailovers[group.ID]
		if !exists||!sameManagedFailoverConfig(group,next){
			if _,approved:=allowed["failover:"+group.ID];!approved{return fmt.Errorf("failover group %q cannot be removed or reconfigured without explicit approval (approve failover:%s)",group.ID,group.ID)}
		}
	}

	desiredRules:=make(map[string]struct{},len(desired.ManagedRules))
	for _,rule:=range desired.ManagedRules{desiredRules[rule.ID]=struct{}{}}
	for _,rule:=range previous.ManagedRules{if _,ok:=desiredRules[rule.ID];!ok{if _,approved:=allowed["rule:"+rule.ID];!approved{return fmt.Errorf("managed routing rule %q cannot be removed without explicit approval (approve rule:%s)",rule.ID,rule.ID)}}}

	desiredDockerNetworks:=make(map[string]ManagedDockerNetwork,len(desired.ManagedDockerNetworks))
	for _,network:=range desired.ManagedDockerNetworks{desiredDockerNetworks[network.ID]=network}
	for _,network:=range previous.ManagedDockerNetworks{
		next,exists:=desiredDockerNetworks[network.ID]
		if !exists||!sameManagedDockerNetworkSpec(network,next){
			if _,approved:=allowed["docker-network:"+network.ID];!approved{return fmt.Errorf("managed Docker network %q cannot be removed or replaced without explicit approval (approve docker-network:%s)",network.ID,network.ID)}
			bridgeName:=strings.TrimSpace(network.Options["com.docker.network.bridge.name"])
			if bridgeName!=""{
				for _,route:=range previous.ManagedRoutes{
					if route.Device!=bridgeName{continue}
					for _,desiredRoute:=range desired.ManagedRoutes{
						if desiredRoute.ID==route.ID&&desiredRoute.Device==bridgeName{
							return fmt.Errorf("managed route %q still references Docker bridge %q; remove or move the route in a separate transaction before replacing or removing network %q",route.ID,bridgeName,network.ID)
						}
					}
				}
			}
		}
	}
	desiredDockerAttachments:=make(map[string]ManagedDockerAttachment,len(desired.ManagedDockerAttachments))
	for _,attachment:=range desired.ManagedDockerAttachments{desiredDockerAttachments[attachment.ID]=attachment}
	for _,attachment:=range previous.ManagedDockerAttachments{
		next,exists:=desiredDockerAttachments[attachment.ID]
		if !exists||!sameManagedDockerAttachment(attachment,next){
			if _,approved:=allowed["docker-attachment:"+attachment.ID];!approved{return fmt.Errorf("managed Docker attachment %q cannot be removed or changed without explicit approval (approve docker-attachment:%s)",attachment.ID,attachment.ID)}
		}
	}

	desiredFirewall:=make(map[string]ManagedFirewallRule,len(desired.ManagedFirewallRules))
	for _,rule:=range desired.ManagedFirewallRules{desiredFirewall[rule.ID]=rule}
	for _,rule:=range previous.ManagedFirewallRules{next,ok:=desiredFirewall[rule.ID];if !ok||!sameManagedFirewallRule(rule,next){if _,approved:=allowed["firewall:"+rule.ID];!approved{return fmt.Errorf("managed firewall rule %q cannot be removed or changed without explicit approval (approve firewall:%s)",rule.ID,rule.ID)}}}
	if previous.ManagedForwarding!=nil&&!sameManagedForwardingPolicy(previous.ManagedForwarding,desired.ManagedForwarding){
		if _,approved:=allowed["forwarding:policy"];!approved{
			return fmt.Errorf("managed IP forwarding policy cannot be removed or changed without explicit approval (approve forwarding:policy)")
		}
	}
	desiredNAT:=make(map[string]ManagedNATRule,len(desired.ManagedNATRules))
	for _,rule:=range desired.ManagedNATRules{desiredNAT[rule.ID]=rule}
	for _,rule:=range previous.ManagedNATRules{next,ok:=desiredNAT[rule.ID];if !ok||!sameManagedNATRule(rule,next){if _,approved:=allowed["nat:"+rule.ID];!approved{return fmt.Errorf("managed NAT rule %q cannot be removed or changed without explicit approval (approve nat:%s)",rule.ID,rule.ID)}}}
	desiredSNAT := make(map[string]ManagedSNATRule, len(desired.ManagedSNATRules))
	for _, rule := range desired.ManagedSNATRules { desiredSNAT[rule.ID] = rule }
	for _, rule := range previous.ManagedSNATRules {
		next, ok := desiredSNAT[rule.ID]
		if !ok || !sameManagedSNATRule(rule, next) {
			if _, approved := allowed["snat:"+rule.ID]; !approved {
				return fmt.Errorf("managed SNAT rule %q cannot be removed or changed without explicit approval (approve snat:%s)", rule.ID, rule.ID)
			}
		}
	}
	desiredDNS := make(map[string]ManagedDNSRecord, len(desired.ManagedDNSRecords))
	for _, record := range desired.ManagedDNSRecords { desiredDNS[record.ID] = record }
	for _, record := range previous.ManagedDNSRecords {
		next, ok := desiredDNS[record.ID]
		if ok && (record.Name != next.Name || record.Type != next.Type) {
			return fmt.Errorf("managed DNS record %q name and type are immutable; remove it in one transaction and create a new ID in a later transaction", record.ID)
		}
		if !ok || !sameManagedDNSRecord(record, next) {
			if _, approved := allowed["dns:"+record.ID]; !approved {
				return fmt.Errorf("managed DNS record %q cannot be removed or changed without explicit approval (approve dns:%s)", record.ID, record.ID)
			}
		}
	}
	if len(previous.FeatherProxyTopology) > 0 && len(desired.FeatherProxyTopology) == 0 {
		return fmt.Errorf("FeatherProxy topology cannot be cleared implicitly")
	}
	if len(previous.FeatherProxyTopology) > 0 && len(desired.FeatherProxyTopology) > 0 {
		previousTopology, err := topologyForContract(previous)
		if err != nil { return fmt.Errorf("previous FeatherProxy topology is invalid: %w", err) }
		desiredTopology, err := topologyForContract(desired)
		if err != nil { return fmt.Errorf("desired FeatherProxy topology is invalid: %w", err) }
		if err := validateFeatherProxyTopologyTransition(previousTopology, desiredTopology, allowedRemovals); err != nil { return err }
	}
	return nil
}

func validateEffectiveReservationOverlaps(reservations []Reservation, localNodeID ...string) error {
	type listenerKey struct { protocol Protocol; port int }
	exact:=make(map[listenerKey]map[string][]Reservation);wild4:=make(map[listenerKey][]Reservation);wild6:=make(map[listenerKey][]Reservation);wildAny:=make(map[listenerKey][]Reservation)
	addressesFor:=func(r Reservation)[]string{out:=[]string{normalizeAddress(r.Address)};for _,a:=range r.ResolvedAddresses{out=append(out,normalizeAddress(a))};return out}
	nodeID:="";if len(localNodeID)>0{nodeID=strings.TrimSpace(localNodeID[0])}
	check:=func(current,existing Reservation)error{
		if current.Owner=="featherproxy"&&existing.Owner=="featherproxy"&&current.NodeID!=""&&existing.NodeID!=""&&current.NodeID!=existing.NodeID{return nil}
		if nodeID==""&&((current.Owner=="featherproxy"&&existing.Owner!="featherproxy")||(existing.Owner=="featherproxy"&&current.Owner!="featherproxy")){return nil}
		if reservationsOverlap(existing,current)&&!sameBuiltInListenerFamily(existing,current){return fmt.Errorf("protected ports %q and %q overlap",existing.Name,current.Name)};return nil
	}
	for _,current:=range reservations{
		key:=listenerKey{protocol:current.Protocol,port:current.Port};if exact[key]==nil{exact[key]=make(map[string][]Reservation)}
		for _,address:=range addressesFor(current){
			candidates:=make([]Reservation,0,8);candidates=append(candidates,exact[key][address]...);parsed,parseErr:=netip.ParseAddr(address)
			switch{
			case address=="0.0.0.0":
				candidates=append(candidates,wild4[key]...);candidates=append(candidates,wild6[key]...);candidates=append(candidates,wildAny[key]...)
				for known,entries:=range exact[key]{if ip,err:=netip.ParseAddr(known);err==nil&&ip.Is4(){candidates=append(candidates,entries...)}}
			case address=="::"||address=="*":
				candidates=append(candidates,wild4[key]...);candidates=append(candidates,wild6[key]...);candidates=append(candidates,wildAny[key]...)
				for _,entries:=range exact[key]{candidates=append(candidates,entries...)}
			case parseErr==nil&&parsed.Is4():candidates=append(candidates,wild4[key]...);candidates=append(candidates,wild6[key]...);candidates=append(candidates,wildAny[key]...)
			case parseErr==nil&&parsed.Is6():candidates=append(candidates,wild6[key]...);candidates=append(candidates,wildAny[key]...)
			default:candidates=append(candidates,wild4[key]...);candidates=append(candidates,wild6[key]...);candidates=append(candidates,wildAny[key]...)
			}
			if address=="localhost"{candidates=append(candidates,exact[key]["127.0.0.1"]...);candidates=append(candidates,exact[key]["::1"]...)}
			if address=="127.0.0.1"||address=="::1"{candidates=append(candidates,exact[key]["localhost"]...)}
			for _,existing:=range candidates{if err:=check(current,existing);err!=nil{return err}}
		}
		for _,address:=range addressesFor(current){exact[key][address]=append(exact[key][address],current);switch address{case "0.0.0.0":wild4[key]=append(wild4[key],current);case "::":wild6[key]=append(wild6[key],current);case "*":wildAny[key]=append(wildAny[key],current)}}
	}
	return nil
}

func validateReservation(reservation Reservation) error {
	if strings.TrimSpace(reservation.Name) == "" {
		return fmt.Errorf("protected port name is required")
	}
	if err := validateAddress(reservation.Address); err != nil {
		return fmt.Errorf("protected port %q: %w", reservation.Name, err)
	}
	if err := validatePort(reservation.Port); err != nil {
		return fmt.Errorf("protected port %q: %w", reservation.Name, err)
	}
	if err := validateProtocol(reservation.Protocol); err != nil {
		return fmt.Errorf("protected port %q: %w", reservation.Name, err)
	}
	return nil
}

func validateEndpoint(endpoint Endpoint) error {
	if strings.TrimSpace(endpoint.ID) == "" {
		return fmt.Errorf("endpoint ID is required")
	}
	if err := validateAddress(endpoint.Public.Address); err != nil {
		return fmt.Errorf("endpoint %q public address: %w", endpoint.ID, err)
	}
	if err := validatePort(endpoint.Public.Port); err != nil {
		return fmt.Errorf("endpoint %q public port: %w", endpoint.ID, err)
	}
	if err := validateProtocol(endpoint.Public.Protocol); err != nil {
		return fmt.Errorf("endpoint %q public protocol: %w", endpoint.ID, err)
	}
	if err := validateAddress(endpoint.TargetAddress); err != nil {
		return fmt.Errorf("endpoint %q target address: %w", endpoint.ID, err)
	}
	if err := validatePort(endpoint.TargetPort); err != nil {
		return fmt.Errorf("endpoint %q target port: %w", endpoint.ID, err)
	}
	return nil
}

func validateAddress(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("address is required")
	}
	if _, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return nil
	}
	if len(value) > 253 {
		return fmt.Errorf("address is too long")
	}
	host := strings.TrimSuffix(strings.ToLower(value), ".")
	if host == "" {
		return fmt.Errorf("address is invalid")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("address %q is not a valid IP address or hostname", value)
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return fmt.Errorf("address %q is not a valid IP address or hostname", value)
			}
		}
	}
	return nil
}

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d is outside the valid range 1-65535", port)
	}
	return nil
}

func validateProtocol(protocol Protocol) error {
	if protocol != ProtocolTCP && protocol != ProtocolUDP {
		return fmt.Errorf("protocol %q must be tcp or udp", protocol)
	}
	return nil
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) { return false }
	for i := range left { if left[i] != right[i] { return false } }
	return true
}

func validateContractProtectedListeners(contract Contract,reservations []Reservation)error{
	for _,rule:=range contract.ManagedFirewallRules{
		if (rule.Direction!="input"&&rule.Direction!="output")||(rule.Action!="drop"&&rule.Action!="reject"){continue}
		for _,reservation:=range reservations{
			if rule.Protocol!=""&&rule.Protocol!=reservation.Protocol{continue}
			address,port:=rule.Destination,rule.DestinationPort
			if rule.Direction=="output"{address,port=rule.Source,rule.SourcePort}
			if port>0&&port!=reservation.Port{continue}
			if rule.Family!=0&&!firewallFamilyMayMatchReservation(rule.Family,reservation){continue}
			if firewallDestinationMayMatchReservation(address,reservation){return fmt.Errorf("managed firewall rule %q could block protected listener %q",rule.ID,reservation.Name)}
		}
	}
	for _,rule:=range contract.ManagedNATRules{
		for _,reservation:=range reservations{
			if reservationOverlaps(reservation,rule.PublicAddress,rule.PublicPort,rule.Protocol){return fmt.Errorf("managed NAT rule %q public listener conflicts with protected port %q",rule.ID,reservation.Name)}
			if reservationOverlaps(reservation,rule.TargetAddress,rule.TargetPort,rule.Protocol){return fmt.Errorf("managed NAT rule %q target conflicts with protected port %q",rule.ID,reservation.Name)}
		}
	}
	return nil
}

func reservationOverlaps(reservation Reservation, address string, port int, protocol Protocol) bool {
	if portsOverlap(reservation.Address, reservation.Port, reservation.Protocol, address, port, protocol) { return true }
	for _, resolved := range reservation.ResolvedAddresses {
		if portsOverlap(resolved, reservation.Port, reservation.Protocol, address, port, protocol) { return true }
	}
	return false
}

func reservationsOverlap(left, right Reservation) bool {
	if reservationOverlaps(left, right.Address, right.Port, right.Protocol) { return true }
	for _, resolved := range right.ResolvedAddresses {
		if reservationOverlaps(left, resolved, right.Port, right.Protocol) { return true }
	}
	return false
}

func reservationHasExactAddress(reservation Reservation, address string) bool {
	if normalizeAddress(reservation.Address) == normalizeAddress(address) { return true }
	for _, resolved := range reservation.ResolvedAddresses { if normalizeAddress(resolved) == normalizeAddress(address) { return true } }
	return false
}

// resolveReservationAddresses keeps the configured hostname in Address while
// recording every concrete address used by allocation conflict checks.
func resolveReservationAddresses(ctx context.Context, reservations []Reservation) ([]Reservation, error) {
	resolved := append([]Reservation(nil), reservations...)
	historicalBuiltins:=make(map[string]struct{})
	for _,reservation:=range reservations{if marker:=strings.Index(reservation.Name,"-config-");marker>0{baseName:=reservation.Name[:marker];if isBuiltInWingsName(baseName){historicalBuiltins[baseName]=struct{}{}}}}
	for i := range resolved {
		host := strings.TrimSpace(resolved[i].Address)
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil || isWildcard(host) { continue }
		addresses:=append([]string(nil),resolved[i].ResolvedAddresses...);seen:=make(map[string]struct{},len(addresses)+2);for _,a:=range addresses{seen[normalizeAddress(a)]=struct{}{}}
		answers,err:=net.DefaultResolver.LookupIPAddr(ctx,host)
		if err!=nil{if ctxErr:=ctx.Err();ctxErr!=nil{return nil,ctxErr};if len(addresses)==0{if _,historical:=historicalBuiltins[resolved[i].Name];historical{resolved[i].ResolutionWarning=fmt.Sprintf("historical listener %q hostname %q no longer resolves; retaining its hostname reservation",resolved[i].Name,host);continue};return nil,fmt.Errorf("resolve protected listener %q address %q: %w",resolved[i].Name,host,err)};continue}
		for _,answer:=range answers{address:=normalizeAddress(answer.String());if _,exists:=seen[address];exists{continue};seen[address]=struct{}{};addresses=append(addresses,address)}
		if len(addresses)==0{return nil,fmt.Errorf("protected listener %q hostname %q resolved to no addresses",resolved[i].Name,host)}
		sort.Strings(addresses);resolved[i].ResolvedAddresses=addresses
	}
	return resolved, nil
}

func preserveReservationResolutions(previous,candidate []Reservation)[]Reservation{
	out:=append([]Reservation(nil),candidate...)
	for i:=range out{for _,old:=range previous{if old.Name==out[i].Name&&old.Address==out[i].Address&&old.Port==out[i].Port&&old.Protocol==out[i].Protocol&&old.Owner==out[i].Owner&&old.NodeID==out[i].NodeID{
		seen:=make(map[string]struct{},len(out[i].ResolvedAddresses)+len(old.ResolvedAddresses));for _,a:=range out[i].ResolvedAddresses{seen[normalizeAddress(a)]=struct{}{}}
		for _,a:=range old.ResolvedAddresses{k:=normalizeAddress(a);if _,ok:=seen[k];ok{continue};seen[k]=struct{}{};out[i].ResolvedAddresses=append(out[i].ResolvedAddresses,k)};break
	}}};return out
}
func sameReservation(left,right Reservation)bool{return strings.TrimSpace(left.Name)==strings.TrimSpace(right.Name)&&normalizeAddress(left.Address)==normalizeAddress(right.Address)&&left.Port==right.Port&&left.Protocol==right.Protocol&&left.Owner==right.Owner&&left.NodeID==right.NodeID&&equalStrings(left.ResolvedAddresses,right.ResolvedAddresses)}

func sameIdentity(left, right EndpointIdentity) bool {
	return normalizeAddress(left.Address) == normalizeAddress(right.Address) &&
		left.Port == right.Port && left.Protocol == right.Protocol
}

func normalizeAddress(value string) string {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return address.Unmap().String()
	}
	return strings.TrimSuffix(strings.ToLower(value), ".")
}

func portsOverlap(leftAddress string, leftPort int, leftProtocol Protocol, rightAddress string, rightPort int, rightProtocol Protocol) bool {
	if leftPort != rightPort || leftProtocol != rightProtocol {
		return false
	}
	left := normalizeAddress(leftAddress)
	right := normalizeAddress(rightAddress)
	if left == right {
		return true
	}
	if left == "localhost" && (right == "127.0.0.1" || right == "::1") { return true }
	if right == "localhost" && (left == "127.0.0.1" || left == "::1") { return true }
	leftIP, leftErr := netip.ParseAddr(left)
	rightIP, rightErr := netip.ParseAddr(right)
	if leftErr == nil && rightErr == nil {
		leftWildcard := leftIP.IsUnspecified()
		rightWildcard := rightIP.IsUnspecified()
		if leftWildcard && rightWildcard {
			// An IPv6 wildcard can be dual-stack, so conservatively treat it as overlapping IPv4 wildcard binds.
			return leftIP.Is4() == rightIP.Is4() || leftIP.Is6() || rightIP.Is6()
		}
		if leftWildcard {
			if leftIP.Is4() { return rightIP.Is4() }
			return true
		}
		if rightWildcard {
			if rightIP.Is4() { return leftIP.Is4() }
			return true
		}
		return false
	}
	return isWildcard(left) || isWildcard(right)
}

func isWildcard(address string) bool {
	if address == "*" {
		return true
	}
	parsed, err := netip.ParseAddr(address)
	return err == nil && parsed.IsUnspecified()
}

// mergeProtectedReservations preserves explicit custom reservations while
// replacing configuration-derived built-in Wings listeners with the current
// startup configuration. A process restart closes the old listener sockets, so
// stale built-in addresses must not remain protected indefinitely.
func mergeProtectedReservations(previous, configured []Reservation) ([]Reservation, error) {
	merged := make([]Reservation, 0, len(previous)+len(configured))
	byName := make(map[string]Reservation, len(previous)+len(configured))
	for _, reservation := range previous {
		if isBuiltInWingsReservation(reservation) { continue }
		if _, exists := byName[reservation.Name]; exists { return nil, fmt.Errorf("duplicate stored protected port name %q", reservation.Name) }
		byName[reservation.Name] = reservation
		merged = append(merged, reservation)
	}
	for _, reservation := range configured {
		if existing, exists := byName[reservation.Name]; exists {
			if sameReservation(existing, reservation) { continue }
			return nil, fmt.Errorf("configured protected port %q conflicts with an explicit reservation", reservation.Name)
		}
		byName[reservation.Name] = reservation
		merged = append(merged, reservation)
	}
	return merged, nil
}

func isBuiltInWingsReservation(r Reservation) bool {
	if r.Owner != "featherwings" { return false }
	return isBuiltInWingsName(r.Name)
}

func isBuiltInWingsName(name string) bool {
	if index := strings.Index(name, "-config-"); index >= 0 { name = name[:index] }
	switch name {
	case "wings-api", "wings-sftp", "wings-fastdl", "wings-metrics", "wings-auto-tls-http-challenge", "wings-pprof": return true
	default: return false
	}
}

func sameBuiltInListenerFamily(a, b Reservation) bool {
	if a.Owner != "featherwings" || b.Owner != "featherwings" { return false }
	base := func(name string) string {
		if i := strings.Index(name, "-config-"); i >= 0 { return name[:i] }
		return name
	}
	left, right := base(a.Name), base(b.Name)
	return left == right && isBuiltInWingsName(left)
}

func topologyForContract(contract Contract) (featherProxyTopology, error) {
	if len(contract.FeatherProxyTopology) == 0 {
		return featherProxyTopology{}, fmt.Errorf("FeatherProxy topology is empty")
	}
	if cached := contract.validatedTopology; cached != nil && cached.rawDigest == sha256.Sum256(contract.FeatherProxyTopology) {
		return *cached, nil
	}
	return decodeFeatherProxyTopology(contract.FeatherProxyTopology)
}

func cacheContractTopology(contract *Contract) error {
	if contract == nil || len(contract.FeatherProxyTopology) == 0 { return nil }
	topology, err := topologyForContract(*contract)
	if err != nil { return err }
	contract.validatedTopology = &topology
	return nil
}


func sameManagedForwardingPolicy(a,b *ManagedForwardingPolicy)bool{
	if a==nil||b==nil{return a==nil&&b==nil}
	if a.IPv4==nil||b.IPv4==nil{
		if a.IPv4!=nil||b.IPv4!=nil{return false}
	}else if *a.IPv4!=*b.IPv4{return false}
	if a.IPv6==nil||b.IPv6==nil{
		if a.IPv6!=nil||b.IPv6!=nil{return false}
	}else if *a.IPv6!=*b.IPv6{return false}
	return true
}


// contractsPersistedEqual compares the serialized contract, deliberately ignoring
// transaction-only in-memory metadata and normalizing embedded JSON documents.
func contractsPersistedEqual(a, b Contract) bool {
	left, err := json.Marshal(a)
	if err != nil { return false }
	right, err := json.Marshal(b)
	if err != nil { return false }
	return string(left) == string(right)
}

// contractsPersistedEqualIgnoringReservations is used only for interrupted
// transaction recovery: protected reservations are re-derived from the
// current Wings listener configuration at startup and are not transaction state.
func contractsPersistedEqualIgnoringReservations(a, b Contract) bool {
	a = cloneContract(a)
	b = cloneContract(b)
	a.Reservations = nil
	b.Reservations = nil
	return contractsPersistedEqual(a, b)
}
