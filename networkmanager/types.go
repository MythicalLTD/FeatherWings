package networkmanager

import (
	"encoding/json"
	"time"

	"github.com/mythicalltd/featherwings/firewall/allocfw"
)

type Protocol string

const (
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

// Reservation protects a host listener from automatic allocation or reassignment.
type Reservation struct {
	Name              string   `json:"name"`
	Address           string   `json:"address"`
	Port              int      `json:"port"`
	Protocol          Protocol `json:"protocol"`
	Owner             string   `json:"owner,omitempty"`
	NodeID            string   `json:"-"`
	ResolvedAddresses []string `json:"-"`
	ResolutionWarning string   `json:"-"`
}

// EndpointIdentity is the public connection identity and must remain stable.
type EndpointIdentity struct {
	Address  string   `json:"address"`
	Port     int      `json:"port"`
	Protocol Protocol `json:"protocol"`
}

// Endpoint maps a stable public identity to a replaceable internal target.
type Endpoint struct {
	ID            string           `json:"id"`
	Public        EndpointIdentity `json:"public"`
	TargetAddress string           `json:"target_address"`
	TargetPort    int              `json:"target_port"`
}

type Contract struct {
	Reservations             []Reservation             `json:"reservations,omitempty"`
	Endpoints                []Endpoint                `json:"endpoints,omitempty"`
	ManagedLinks             []ManagedLink             `json:"managed_links,omitempty"`
	ManagedAddresses         []ManagedAddress          `json:"managed_addresses,omitempty"`
	ManagedRoutes            []ManagedRoute            `json:"managed_routes,omitempty"`
	ManagedRules             []ManagedRule             `json:"managed_rules,omitempty"`
	FailoverGroups           []ManagedFailoverGroup    `json:"failover_groups,omitempty"`
	ManagedDockerNetworks    []ManagedDockerNetwork    `json:"managed_docker_networks,omitempty"`
	ManagedDockerAttachments []ManagedDockerAttachment `json:"managed_docker_attachments,omitempty"`
	ManagedFirewallRules     []ManagedFirewallRule     `json:"managed_firewall_rules,omitempty"`
	ManagedNATRules          []ManagedNATRule          `json:"managed_nat_rules,omitempty"`
	ManagedSNATRules         []ManagedSNATRule         `json:"managed_snat_rules,omitempty"`
	ManagedDNSRecords        []ManagedDNSRecord        `json:"managed_dns_records,omitempty"`
	ManagedForwarding        *ManagedForwardingPolicy  `json:"managed_forwarding,omitempty"`
	FeatherProxyTopology     json.RawMessage           `json:"featherproxy_topology,omitempty" swaggertype:"object"`
	allowedRemovals          []string
	validatedTopology        *featherProxyTopology
}

// ManagedLink is a virtual Linux link created and owned by Network Manager.
type ManagedLink struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Parent string `json:"parent,omitempty"`
	VLANID int    `json:"vlan_id,omitempty"`
	MTU    int    `json:"mtu,omitempty"`
	Up     bool   `json:"up"`
}

// ManagedAddress is an IP prefix assigned to a Network Manager-owned virtual link.
type ManagedAddress struct {
	ID     string `json:"id"`
	LinkID string `json:"link_id"`
	Prefix string `json:"prefix"`
}

type ManagedRoute struct {
	ID          string `json:"id"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Device      string `json:"device"`
	Table       int    `json:"table"`
	Metric      int    `json:"metric,omitempty"`
}

// ManagedFailoverGroup chooses between two pre-authorized routes in one reserved table.
type ManagedFailoverGroup struct {
	ID                string `json:"id"`
	PrimaryRouteID    string `json:"primary_route_id"`
	BackupRouteID     string `json:"backup_route_id"`
	ProbeTarget       string `json:"probe_target"`
	IntervalSeconds   int    `json:"interval_seconds"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	ProbeCount        int    `json:"probe_count"`
	MaxLossPercent    int    `json:"max_loss_percent"`
	MaxLatencyMillis  int    `json:"max_latency_millis,omitempty"`
	FailureThreshold  int    `json:"failure_threshold"`
	RecoveryThreshold int    `json:"recovery_threshold"`
	PreferredMetric   int    `json:"preferred_metric"`
	StandbyMetric     int    `json:"standby_metric"`
	ActiveRouteID     string `json:"active_route_id,omitempty"`
}

type FailoverStatus struct {
	GroupID                      string    `json:"group_id"`
	ActiveRouteID                string    `json:"active_route_id,omitempty"`
	PrimaryAvailable             bool      `json:"primary_available"`
	BackupAvailable              bool      `json:"backup_available"`
	PrimaryLatencyMillis         float64   `json:"primary_latency_millis,omitempty"`
	BackupLatencyMillis          float64   `json:"backup_latency_millis,omitempty"`
	PrimaryLossPercent           float64   `json:"primary_loss_percent,omitempty"`
	BackupLossPercent            float64   `json:"backup_loss_percent,omitempty"`
	ConsecutivePrimaryFailures   int       `json:"consecutive_primary_failures,omitempty"`
	ConsecutivePrimaryRecoveries int       `json:"consecutive_primary_recoveries,omitempty"`
	LastChecked                  time.Time `json:"last_checked"`
	LastError                    string    `json:"last_error,omitempty"`
	Switched                     bool      `json:"switched,omitempty"`
}

type ManagedRule struct {
	ID              string `json:"id"`
	Family          int    `json:"family"`
	Priority        int    `json:"priority"`
	Source          string `json:"source,omitempty"`
	Destination     string `json:"destination,omitempty"`
	Table           int    `json:"table"`
	Mark            uint32 `json:"mark,omitempty"`
	MarkMask        uint32 `json:"mark_mask,omitempty"`
	InputInterface  string `json:"input_interface,omitempty"`
	OutputInterface string `json:"output_interface,omitempty"`
}

// ManagedDockerNetwork is a Docker Engine network that FeatherWings explicitly owns.
type ManagedDockerNetwork struct {
	ID          string                    `json:"id"`
	Name        string                    `json:"name"`
	Driver      string                    `json:"driver"`
	EnableIPv6  bool                      `json:"enable_ipv6,omitempty"`
	Internal    bool                      `json:"internal,omitempty"`
	Attachable  bool                      `json:"attachable,omitempty"`
	IPAMDriver  string                    `json:"ipam_driver,omitempty"`
	IPAMOptions map[string]string         `json:"ipam_options,omitempty"`
	IPAM        []ManagedDockerIPAMConfig `json:"ipam,omitempty"`
	Options     map[string]string         `json:"options,omitempty"`
	Labels      map[string]string         `json:"labels,omitempty"`
}

type ManagedDockerIPAMConfig struct {
	Subnet  string `json:"subnet"`
	IPRange string `json:"ip_range,omitempty"`
	Gateway string `json:"gateway,omitempty"`
}

// ManagedDockerAttachment is a static container attachment to a managed network.
type ManagedDockerAttachment struct {
	ID          string `json:"id"`
	NetworkID   string `json:"network_id"`
	ContainerID string `json:"container_id"`
	IPv4        string `json:"ipv4,omitempty"`
	IPv6        string `json:"ipv6,omitempty"`
}

// ManagedFirewallRule is a narrowly-scoped rule in the Network Manager nftables table.
type ManagedFirewallRule struct {
	ID              string   `json:"id"`
	Priority        int      `json:"priority,omitempty"`
	Family          int      `json:"family,omitempty"`
	Direction       string   `json:"direction"`
	Action          string   `json:"action"`
	Protocol        Protocol `json:"protocol,omitempty"`
	Source          string   `json:"source,omitempty"`
	Destination     string   `json:"destination,omitempty"`
	SourcePort      int      `json:"source_port,omitempty"`
	DestinationPort int      `json:"destination_port,omitempty"`
	InputInterface  string   `json:"input_interface,omitempty"`
	OutputInterface string   `json:"output_interface,omitempty"`
}

// ManagedNATRule describes an inbound destination-NAT port forwarding.
type ManagedNATRule struct {
	ID             string   `json:"id"`
	Protocol       Protocol `json:"protocol"`
	PublicAddress  string   `json:"public_address"`
	PublicPort     int      `json:"public_port"`
	TargetAddress  string   `json:"target_address"`
	TargetPort     int      `json:"target_port"`
	InputInterface string   `json:"input_interface,omitempty"`
}

// ManagedSNATRule describes narrowly scoped outbound source NAT or masquerade.
type ManagedSNATRule struct {
	ID              string `json:"id"`
	Source          string `json:"source,omitempty"`
	Destination     string `json:"destination,omitempty"`
	OutputInterface string `json:"output_interface"`
	ToAddress       string `json:"to_address,omitempty"`
}

// ManagedForwardingPolicy explicitly opts into changing host IP forwarding.
// A nil family pointer means "do not manage this sysctl"; false disables it.
type ManagedForwardingPolicy struct {
	IPv4 *bool `json:"ipv4,omitempty"`
	IPv6 *bool `json:"ipv6,omitempty"`
}

type Interface struct {
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	MTU       int      `json:"mtu"`
	Flags     []string `json:"flags,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	OperState string   `json:"oper_state,omitempty"`
	Master    string   `json:"master,omitempty"`
	LinkType  string   `json:"link_type,omitempty"`
}

type Listener struct {
	Address   string   `json:"address"`
	Interface string   `json:"interface,omitempty"`
	Port      int      `json:"port"`
	Protocol  Protocol `json:"protocol"`
	State     string   `json:"state,omitempty"`
}

type Tool struct {
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

// HostSnapshot is a read-only inventory of host networking capabilities.
type Route struct {
	Family      string `json:"family"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Device      string `json:"device,omitempty"`
	Table       string `json:"table,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Type        string `json:"type,omitempty"`
	Metric      int    `json:"metric,omitempty"`
}

type RoutingRule struct {
	Family           string `json:"family"`
	Priority         string `json:"priority,omitempty"`
	Source           string `json:"source,omitempty"`
	Destination      string `json:"destination,omitempty"`
	Table            string `json:"table,omitempty"`
	FirewallMark     string `json:"firewall_mark,omitempty"`
	FirewallMarkMask string `json:"firewall_mark_mask,omitempty"`
	Inverted         bool   `json:"inverted,omitempty"`
	InputInterface   string `json:"input_interface,omitempty"`
	OutputInterface  string `json:"output_interface,omitempty"`
}

type DockerNetwork struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Driver     string   `json:"driver"`
	Scope      string   `json:"scope,omitempty"`
	Internal   bool     `json:"internal"`
	Attachable bool     `json:"attachable"`
	Subnets    []string `json:"subnets,omitempty"`
	Gateways   []string `json:"gateways,omitempty"`
}

type FirewallSnapshot struct {
	IptablesVariant     string `json:"iptables_variant,omitempty"`
	IPv6IptablesVariant string `json:"ipv6_iptables_variant,omitempty"`
	NftablesAvailable   bool   `json:"nftables_available"`
	UFWActive           bool   `json:"ufw_active"`
	FirewalldActive     bool   `json:"firewalld_active"`
	DockerAvailable     bool   `json:"docker_available"`
	IPv4Forwarding      bool   `json:"ipv4_forwarding"`
	IPv4ForwardingKnown bool   `json:"ipv4_forwarding_known"`
	IPv6Forwarding      bool   `json:"ipv6_forwarding"`
	IPv6ForwardingKnown bool   `json:"ipv6_forwarding_known"`
}

type FeatherProxySnapshot struct {
	Enabled       bool            `json:"enabled"`
	Available     bool            `json:"available"`
	Version       string          `json:"version,omitempty"`
	NodeID        string          `json:"node_id,omitempty"`
	PublicKey     string          `json:"public_key,omitempty"`
	ListenPort    int             `json:"listen_port,omitempty"`
	WireGuardMode string          `json:"wireguard_mode,omitempty"`
	Revision      uint64          `json:"revision,omitempty"`
	Capabilities  map[string]bool `json:"capabilities,omitempty"`
	Networks      json.RawMessage `json:"networks,omitempty" swaggertype:"object"`
	Topology      json.RawMessage `json:"topology,omitempty" swaggertype:"object"`
	Peers         json.RawMessage `json:"peers,omitempty" swaggertype:"object"`
	Error         string          `json:"error,omitempty"`
}

type HostSnapshot struct {
	Hostname                  string                `json:"hostname,omitempty"`
	OS                        string                `json:"os"`
	Arch                      string                `json:"arch"`
	CapturedAt                time.Time             `json:"captured_at"`
	Interfaces                []Interface           `json:"interfaces"`
	Listeners                 []Listener            `json:"listeners"`
	ListenerInventoryComplete bool                  `json:"listener_inventory_complete"`
	Routes                    []Route               `json:"routes"`
	Rules                     []RoutingRule         `json:"rules"`
	DockerNetworks            []DockerNetwork       `json:"docker_networks"`
	Tools                     []Tool                `json:"tools"`
	Firewall                  FirewallSnapshot      `json:"firewall"`
	FeatherProxy              *FeatherProxySnapshot `json:"featherproxy,omitempty"`
	Warnings                  []string              `json:"warnings,omitempty"`
}

type Status struct {
	Ready               bool                        `json:"ready"`
	DiscoveryReadOnly   bool                        `json:"discovery_read_only"`
	ProtectedPorts      []Reservation               `json:"protected_ports"`
	Host                HostSnapshot                `json:"host"`
	Contract            Contract                    `json:"contract"`
	Warnings            []string                    `json:"warnings,omitempty"`
	AllocationConflicts []PortConflict              `json:"allocation_conflicts,omitempty"`
	AllocationFirewall  *allocfw.Status             `json:"allocation_firewall,omitempty"`
	FailoverGroups      []FailoverStatus            `json:"failover_groups,omitempty"`
	RecoveryPending     []TransactionRecoveryStatus `json:"recovery_pending,omitempty"`
	DriverHealth        []DriverHealthStatus        `json:"driver_health,omitempty"`
}

type DriverHealthStatus struct {
	Driver  string `json:"driver"`
	Healthy bool   `json:"healthy"`
	Error   string `json:"error,omitempty"`
}

type TransactionRecoveryStatus struct {
	TransactionID string    `json:"transaction_id"`
	Phase         string    `json:"phase"`
	StartedAt     time.Time `json:"started_at"`
	Error         string    `json:"error,omitempty"`
}