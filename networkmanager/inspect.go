package networkmanager

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mythicalltd/featherwings/internal/featherproxy"
)

const maxCommandOutput = 2 << 20

type CommandRunner interface {
	LookPath(string) (string, error)
	Run(context.Context, string, ...string) ([]byte, error)
}

type execCommandRunner struct{}
func ExecCommandRunner() CommandRunner { return execCommandRunner{} }
func (execCommandRunner) LookPath(name string) (string, error) { return exec.LookPath(name) }
func (runner execCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return runner.RunWithTimeout(ctx, 3*time.Second, name, args...)
}

// RunWithTimeout allows bounded long-running operations such as multi-packet
// path probes without weakening the short default timeout used by inventory.
func (execCommandRunner) RunWithTimeout(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	if timeout <= 0 { timeout = 3*time.Second }
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	command.Stdout = &limitedWriter{buffer: &stdout, limit: maxCommandOutput}
	command.Stderr = &limitedWriter{buffer: &stderr, limit: 64 << 10}
	if err := command.Run(); err != nil {
		if ctx.Err() != nil { return nil, fmt.Errorf("%s timed out: %w", name, ctx.Err()) }
		if message := strings.TrimSpace(stderr.String()); message != "" { return nil, fmt.Errorf("%s failed: %s", name, message) }
		return nil, fmt.Errorf("%s failed: %w", name, err)
	}
	return stdout.Bytes(), nil
}

type limitedWriter struct { buffer *bytes.Buffer; limit int }
func (w *limitedWriter) Write(data []byte) (int, error) {
	remaining := w.limit - w.buffer.Len()
	if remaining <= 0 { return 0, errors.New("command output limit exceeded") }
	if len(data) > remaining { n, _ := w.buffer.Write(data[:remaining]); return n, errors.New("command output limit exceeded") }
	return w.buffer.Write(data)
}

type Inspector interface { Inspect(context.Context) (HostSnapshot, error) }
type hostInspector struct { runner CommandRunner }
func HostInspector() Inspector { return NewHostInspector(nil) }
func NewHostInspector(runner CommandRunner) Inspector { if runner == nil { runner = ExecCommandRunner() }; return hostInspector{runner: runner} }

type ipLinkRecord struct {
	IfName string `json:"ifname"`
	IfIndex int `json:"ifindex"`
	MTU int `json:"mtu"`
	Flags []string `json:"flags"`
	OperState string `json:"operstate"`
	Master string `json:"master"`
	LinkType string `json:"link_type"`
}
type ipAddressRecord struct {
	IfName string `json:"ifname"`
	AddressInfo []struct { Local string `json:"local"`; PrefixLen int `json:"prefixlen"` } `json:"addr_info"`
}
type ipRouteRecord struct {
	Dst string `json:"dst"`
	Gateway string `json:"gateway"`
	Dev string `json:"dev"`
	Table json.RawMessage `json:"table"`
	Protocol string `json:"protocol"`
	Scope string `json:"scope"`
	Type string `json:"type"`
	Metric int `json:"metric"`
}
type ipRuleRecord struct {
	Priority json.RawMessage `json:"priority"`
	Src string `json:"src"`
	SrcLen *int `json:"srclen"`
	Dst string `json:"dst"`
	DstLen *int `json:"dstlen"`
	Table json.RawMessage `json:"table"`
	FwMark json.RawMessage `json:"fwmark"`
	FwMask json.RawMessage `json:"fwmask"`
	Not bool `json:"not"`
	IIF string `json:"iif"`
	OIF string `json:"oif"`
}
type dockerNetworkListRecord struct { ID string `json:"ID"`; Name string `json:"Name"`; Driver string `json:"Driver"`; Scope string `json:"Scope"` }
type dockerNetworkInspectRecord struct {
	ID string `json:"Id"`
	Name string `json:"Name"`
	Driver string `json:"Driver"`
	Scope string `json:"Scope"`
	Internal bool `json:"Internal"`
	Attachable bool `json:"Attachable"`
	IPAM struct { Config []struct { Subnet string `json:"Subnet"`; Gateway string `json:"Gateway"` } `json:"Config"` } `json:"IPAM"`
}

// Inspect performs read-only host discovery. It never writes routes, links, firewall rules or Docker configuration.
func (h hostInspector) Inspect(ctx context.Context) (HostSnapshot, error) {
	if h.runner == nil { return HostSnapshot{}, fmt.Errorf("network command runner is not initialized") }
	if err := ctx.Err(); err != nil { return HostSnapshot{}, err }
	hostname, _ := os.Hostname()
	snapshot := HostSnapshot{Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH, CapturedAt: time.Now().UTC(), Interfaces: []Interface{}, Listeners: []Listener{}, Routes: []Route{}, Rules: []RoutingRule{}, DockerNetworks: []DockerNetwork{}, Tools: []Tool{}, Warnings: []string{}}
	interfaces, err := net.Interfaces()
	if err != nil { return HostSnapshot{}, fmt.Errorf("list network interfaces: %w", err) }
	for _, item := range interfaces {
		entry := Interface{Name: item.Name, Index: item.Index, MTU: item.MTU, Flags: splitFlags(item.Flags.String()), Addresses: []string{}}
		addresses, addressErr := item.Addrs()
		if addressErr == nil { for _, address := range addresses { entry.Addresses = append(entry.Addresses, address.String()) }; sort.Strings(entry.Addresses) }
		snapshot.Interfaces = append(snapshot.Interfaces, entry)
	}
	sort.Slice(snapshot.Interfaces, func(i, j int) bool { return snapshot.Interfaces[i].Name < snapshot.Interfaces[j].Name })
	for _, name := range []string{"ip", "ss", "iptables", "ip6tables", "nft", "ufw", "firewall-cmd", "docker", "sysctl"} {
		tool := Tool{Name: name}
		if path, lookupErr := h.runner.LookPath(name); lookupErr == nil { tool.Path = path }
		snapshot.Tools = append(snapshot.Tools, tool)
	}
	if runtime.GOOS == "linux" {
		if _, ok := toolPath(snapshot.Tools, "ss"); ok { h.inspectListeners(ctx, &snapshot) } else { snapshot.Warnings = append(snapshot.Warnings, "ss is unavailable; host listening sockets were not inventoried") }
		h.inspectFirewall(ctx, &snapshot)
		if _, ok := toolPath(snapshot.Tools, "ip"); !ok { snapshot.Warnings = append(snapshot.Warnings, "iproute2 is unavailable; route and policy-rule inventory is incomplete") } else {
			byName := make(map[string]int, len(snapshot.Interfaces)); for i, item := range snapshot.Interfaces { byName[item.Name] = i }
			h.inspectLinks(ctx, &snapshot, byName)
			h.inspectAddresses(ctx, &snapshot, byName)
			h.inspectRoutes(ctx, &snapshot)
			h.inspectRules(ctx, &snapshot)
		}
		if _, ok := toolPath(snapshot.Tools, "docker"); ok { h.inspectDockerNetworks(ctx, &snapshot) } else { snapshot.Warnings = append(snapshot.Warnings, "Docker CLI is unavailable; Docker network inventory was skipped") }
	}
	h.inspectFeatherProxy(ctx, &snapshot)
	if err := ctx.Err(); err != nil { return HostSnapshot{}, err }
	return snapshot, nil
}

func (h hostInspector) inspectLinks(ctx context.Context, snapshot *HostSnapshot, byName map[string]int) {
	out, err := h.runner.Run(ctx, "ip", "-j", "-details", "link", "show")
	if err != nil { snapshot.Warnings = append(snapshot.Warnings, "network link details are unavailable"); return }
	var records []ipLinkRecord; if json.Unmarshal(out, &records) != nil { snapshot.Warnings = append(snapshot.Warnings, "network link inventory returned invalid JSON"); return }
	for _, record := range records {
		index, exists := byName[record.IfName]; if !exists { index=len(snapshot.Interfaces); byName[record.IfName]=index; snapshot.Interfaces=append(snapshot.Interfaces, Interface{Name:record.IfName, Addresses:[]string{}}) }
		item := &snapshot.Interfaces[index]; if record.IfIndex!=0 { item.Index=record.IfIndex }; if record.MTU!=0 { item.MTU=record.MTU }; if len(record.Flags)>0 { item.Flags=append([]string(nil),record.Flags...) }; item.OperState=record.OperState; item.Master=record.Master; item.LinkType=record.LinkType
	}
	sort.Slice(snapshot.Interfaces,func(i,j int)bool{return snapshot.Interfaces[i].Name<snapshot.Interfaces[j].Name})
	for i,item:=range snapshot.Interfaces { byName[item.Name]=i }
}

func (h hostInspector) inspectAddresses(ctx context.Context, snapshot *HostSnapshot, byName map[string]int) {
	out,err:=h.runner.Run(ctx,"ip","-j","address","show"); if err!=nil { snapshot.Warnings=append(snapshot.Warnings,"detailed interface addresses are unavailable"); return }
	var records []ipAddressRecord; if json.Unmarshal(out,&records)!=nil { snapshot.Warnings=append(snapshot.Warnings,"interface address inventory returned invalid JSON"); return }
	for _,record:=range records { index,exists:=byName[record.IfName]; if !exists { continue }; addresses:=make([]string,0,len(record.AddressInfo)); for _,info:=range record.AddressInfo { if info.Local!="" { addresses=append(addresses,info.Local+"/"+strconv.Itoa(info.PrefixLen)) } }; sort.Strings(addresses); snapshot.Interfaces[index].Addresses=addresses }
}

func (h hostInspector) inspectRoutes(ctx context.Context,snapshot *HostSnapshot) {
	families:=[]struct{name string; args []string}{{"ipv4",[]string{"-j","route","show","table","all"}},{"ipv6",[]string{"-j","-6","route","show","table","all"}}}
	for _,family:=range families { out,err:=h.runner.Run(ctx,"ip",family.args...); if err!=nil { snapshot.Warnings=append(snapshot.Warnings,family.name+" route inventory is unavailable"); continue }; var records []ipRouteRecord; if json.Unmarshal(out,&records)!=nil { snapshot.Warnings=append(snapshot.Warnings,family.name+" route inventory returned invalid JSON"); continue }; for _,record:=range records { destination:=record.Dst; if destination=="" { destination="default" }; snapshot.Routes=append(snapshot.Routes,Route{Family:family.name,Destination:destination,Gateway:record.Gateway,Device:record.Dev,Table:rawString(record.Table),Protocol:record.Protocol,Scope:record.Scope,Type:record.Type,Metric:record.Metric}) } }
	sort.Slice(snapshot.Routes,func(i,j int)bool{a,b:=snapshot.Routes[i],snapshot.Routes[j];if a.Family!=b.Family{return a.Family<b.Family};if a.Table!=b.Table{return a.Table<b.Table};if a.Destination!=b.Destination{return a.Destination<b.Destination};return a.Device<b.Device})
}

func (h hostInspector) inspectRules(ctx context.Context,snapshot *HostSnapshot) {
	families:=[]struct{name string; args []string}{{"ipv4",[]string{"-j","rule","show"}},{"ipv6",[]string{"-j","-6","rule","show"}}}
	for _,family:=range families { out,err:=h.runner.Run(ctx,"ip",family.args...); if err!=nil { snapshot.Warnings=append(snapshot.Warnings,family.name+" policy-rule inventory is unavailable"); continue }; var records []ipRuleRecord; if json.Unmarshal(out,&records)!=nil { snapshot.Warnings=append(snapshot.Warnings,family.name+" policy-rule inventory returned invalid JSON"); continue }; for _,record:=range records { snapshot.Rules=append(snapshot.Rules,RoutingRule{Family:family.name,Priority:rawString(record.Priority),Source:ruleSelector(record.Src,record.SrcLen),Destination:ruleSelector(record.Dst,record.DstLen),Table:rawString(record.Table),FirewallMark:rawString(record.FwMark),FirewallMarkMask:rawString(record.FwMask),Inverted:record.Not,InputInterface:record.IIF,OutputInterface:record.OIF}) } }
	sort.Slice(snapshot.Rules,func(i,j int)bool{if snapshot.Rules[i].Family!=snapshot.Rules[j].Family{return snapshot.Rules[i].Family<snapshot.Rules[j].Family};return snapshot.Rules[i].Priority<snapshot.Rules[j].Priority})
}

func (h hostInspector) inspectListeners(ctx context.Context, snapshot *HostSnapshot) {
	snapshot.ListenerInventoryComplete = true
	for _, entry := range []struct { protocol Protocol; args []string }{
		{ProtocolTCP, []string{"-H", "-ltn"}},
		{ProtocolUDP, []string{"-H", "-lun"}},
	} {
		out, err := h.runner.Run(ctx, "ss", entry.args...)
		if err != nil { snapshot.ListenerInventoryComplete = false; snapshot.Warnings = append(snapshot.Warnings, "host "+string(entry.protocol)+" listeners could not be inventoried"); continue }
		snapshot.Listeners = append(snapshot.Listeners, parseSSListeners(out, entry.protocol)... )
	}
	sort.Slice(snapshot.Listeners, func(i, j int) bool {
		if snapshot.Listeners[i].Protocol != snapshot.Listeners[j].Protocol { return snapshot.Listeners[i].Protocol < snapshot.Listeners[j].Protocol }
		if snapshot.Listeners[i].Port != snapshot.Listeners[j].Port { return snapshot.Listeners[i].Port < snapshot.Listeners[j].Port }
		return snapshot.Listeners[i].Address < snapshot.Listeners[j].Address
	})
}


func ruleSelector(address string, prefixLength *int) string {
	if address == "" || address == "all" {
		return address
	}
	if strings.Contains(address, "/") {
		return address
	}
	if prefixLength != nil {
		return fmt.Sprintf("%s/%d", address, *prefixLength)
	}
	if parsed, err := netip.ParseAddr(address); err == nil {
		if parsed.Is4() { return address + "/32" }
		return address + "/128"
	}
	return address
}

func splitSSHostPort(value string) (string, string, string, error) {
	// Some iproute2 versions print the interface scope after the closing
	// bracket (for example: [fe80::1]%eth0:53), rather than inside it.
	interfaceName := ""
	if suffix := strings.Index(value, "]%"); suffix >= 0 {
		portSeparator := strings.LastIndex(value, ":")
		if portSeparator <= suffix+1 {
			return "", "", "", fmt.Errorf("invalid scoped socket address %q", value)
		}
		interfaceName = value[suffix+2 : portSeparator]
		value = value[:suffix+1] + value[portSeparator:]
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return "", "", "", err
	}
	// Keep the interface for diagnostics, but strip it from the host used by
	// address-overlap checks. iproute2 can also place the scope inside brackets
	// or append it to an IPv4 address.
	if scope := strings.LastIndex(host, "%"); scope >= 0 {
		if interfaceName == "" {
			interfaceName = host[scope+1:]
		}
		host = host[:scope]
	}
	return host, port, interfaceName, nil
}

func parseSSListeners(output []byte, protocol Protocol) []Listener {
	listeners := make([]Listener, 0)
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 4096), maxCommandOutput)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 { continue }
		address, portText, interfaceName, err := splitSSHostPort(fields[3])
		if err != nil { continue }
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 { continue }
		listeners = append(listeners, Listener{Address: address, Interface: interfaceName, Port: port, Protocol: protocol, State: strings.ToLower(fields[0])})
	}
	return listeners
}
func (h hostInspector) inspectFirewall(ctx context.Context, snapshot *HostSnapshot) {
	if _, ok := toolPath(snapshot.Tools, "iptables"); ok {
		if out, err := h.runner.Run(ctx, "iptables", "-V"); err == nil { snapshot.Firewall.IptablesVariant = firewallVariant(string(out)) }
	}
	if _, ok := toolPath(snapshot.Tools, "ip6tables"); ok {
		if out, err := h.runner.Run(ctx, "ip6tables", "-V"); err == nil { snapshot.Firewall.IPv6IptablesVariant = firewallVariant(string(out)) }
	}
	if _, ok := toolPath(snapshot.Tools, "nft"); ok {
		if _, err := h.runner.Run(ctx, "nft", "--version"); err == nil { snapshot.Firewall.NftablesAvailable = true }
	}
	if _, ok := toolPath(snapshot.Tools, "ufw"); ok {
		if out, err := h.runner.Run(ctx, "ufw", "status"); err == nil { snapshot.Firewall.UFWActive = strings.Contains(string(out), "Status: active") }
	}
	if _, ok := toolPath(snapshot.Tools, "firewall-cmd"); ok {
		if out, err := h.runner.Run(ctx, "firewall-cmd", "--state"); err == nil { snapshot.Firewall.FirewalldActive = strings.TrimSpace(string(out)) == "running" }
	}
	if _, ok := toolPath(snapshot.Tools, "docker"); ok { snapshot.Firewall.DockerAvailable = true }
	if path,ok:=toolPath(snapshot.Tools,"sysctl");ok{
		if out,err:=h.runner.Run(ctx,path,"-n",ipv4ForwardingSysctl);err==nil{
			value:=strings.TrimSpace(string(out))
			if value=="0"||value=="1"{snapshot.Firewall.IPv4ForwardingKnown=true;snapshot.Firewall.IPv4Forwarding=value=="1"}
		}
		if out,err:=h.runner.Run(ctx,path,"-n",ipv6ForwardingSysctl);err==nil{
			value:=strings.TrimSpace(string(out))
			if value=="0"||value=="1"{snapshot.Firewall.IPv6ForwardingKnown=true;snapshot.Firewall.IPv6Forwarding=value=="1"}
		}
	}
}

func firewallVariant(output string) string {
	output = strings.ToLower(output)
	switch {
	case strings.Contains(output, "nf_tables"): return "nftables-compat"
	case strings.Contains(output, "legacy"): return "legacy"
	default: return "unknown"
	}
}
func (h hostInspector) inspectDockerNetworks(ctx context.Context, snapshot *HostSnapshot) {
	out, err := h.runner.Run(ctx, "docker", "network", "ls", "--no-trunc", "--format", "{{json .}}")
	if err != nil { snapshot.Warnings = append(snapshot.Warnings, "Docker network inventory is unavailable"); return }
	ids := make([]string, 0)
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 4096), maxCommandOutput)
	for scanner.Scan() {
		var record dockerNetworkListRecord
		if json.Unmarshal(scanner.Bytes(), &record) != nil { snapshot.Warnings = append(snapshot.Warnings, "Docker returned an invalid network list entry"); continue }
		if record.ID == "" { continue }
		ids = append(ids, record.ID)
		snapshot.DockerNetworks = append(snapshot.DockerNetworks, DockerNetwork{ID: record.ID, Name: record.Name, Driver: record.Driver, Scope: record.Scope})
	}
	if scanner.Err() != nil { snapshot.Warnings = append(snapshot.Warnings, "Docker network list exceeded the inventory limit") }
	byID := make(map[string]int, len(snapshot.DockerNetworks))
	for i, network := range snapshot.DockerNetworks { byID[network.ID] = i }
	for start := 0; start < len(ids); start += 20 {
		end := start + 20
		if end > len(ids) { end = len(ids) }
		args := append([]string{"network", "inspect"}, ids[start:end]...)
		inspect, err := h.runner.Run(ctx, "docker", args...)
		if err != nil { snapshot.Warnings = append(snapshot.Warnings, "some Docker network details are unavailable"); continue }
		var records []dockerNetworkInspectRecord
		if json.Unmarshal(inspect, &records) != nil { snapshot.Warnings = append(snapshot.Warnings, "some Docker network details returned invalid JSON"); continue }
		for _, record := range records {
			index, exists := byID[record.ID]
			if !exists { continue }
			network := &snapshot.DockerNetworks[index]
			network.Internal = record.Internal
			network.Attachable = record.Attachable
			for _, ipam := range record.IPAM.Config {
				if ipam.Subnet != "" { network.Subnets = append(network.Subnets, ipam.Subnet) }
				if ipam.Gateway != "" { network.Gateways = append(network.Gateways, ipam.Gateway) }
			}
			sort.Strings(network.Subnets)
			sort.Strings(network.Gateways)
		}
	}
}
func (h hostInspector) inspectFeatherProxy(ctx context.Context, snapshot *HostSnapshot) {
	client, err := featherproxy.Current()
	if errors.Is(err, featherproxy.ErrDisabled) { return }
	status := &FeatherProxySnapshot{Enabled:true, Capabilities:map[string]bool{}}
	if err != nil {
		status.Error = err.Error()
		snapshot.FeatherProxy = status
		snapshot.Warnings = append(snapshot.Warnings, "FeatherProxy is configured but its client could not be initialized")
		return
	}
	requestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	system, err := client.System(requestCtx)
	cancel()
	if err != nil {
		status.Error = err.Error()
		snapshot.FeatherProxy = status
		snapshot.Warnings = append(snapshot.Warnings, "FeatherProxy agent is unavailable")
		return
	}
	status.Available = system.Capabilities["private_networks"]
	status.Version = system.Version
	status.NodeID = system.NodeID
	status.PublicKey = system.PublicKey
	status.ListenPort = system.ListenPort
	status.WireGuardMode = system.WireGuardMode
	status.Revision = system.Revision
	for key, value := range system.Capabilities { status.Capabilities[key] = value }
	resources := []struct{ path string; target *json.RawMessage }{
		{path:"/api/v1/topology", target:&status.Topology},
		{path:"/api/v1/networks", target:&status.Networks},
		{path:"/api/v1/peers", target:&status.Peers},
	}
	for _, resource := range resources {
		limit := int64(1 << 20)
		timeout := 2 * time.Second
		if resource.path == "/api/v1/topology" { limit = maxFeatherProxyTopologySize; timeout = 5 * time.Second }
		resourceCtx, resourceCancel := context.WithTimeout(ctx, timeout)
		response, requestErr := client.Do(resourceCtx, http.MethodGet, resource.path, nil, nil)
		if requestErr != nil {
			resourceCancel()
			snapshot.Warnings = append(snapshot.Warnings, "FeatherProxy "+strings.TrimPrefix(resource.path, "/api/v1/")+" inventory is unavailable")
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
		closeErr := response.Body.Close()
		resourceCancel()
		if readErr != nil || closeErr != nil || int64(len(data)) > limit || response.StatusCode < 200 || response.StatusCode > 299 || !json.Valid(data) {
			snapshot.Warnings = append(snapshot.Warnings, "FeatherProxy "+strings.TrimPrefix(resource.path, "/api/v1/")+" inventory could not be decoded")
			continue
		}
		*resource.target = append(json.RawMessage(nil), data...)
	}
	snapshot.FeatherProxy = status
}
func toolPath(tools []Tool,name string)(string,bool){for _,tool:=range tools{if tool.Name==name&&tool.Path!=""{return tool.Path,true}};return "",false}
func rawString(value json.RawMessage)string{if len(value)==0||string(value)=="null"{return ""};var text string;if json.Unmarshal(value,&text)==nil{return text};return string(value)}
func splitFlags(flags string)[]string{if strings.TrimSpace(flags)==""{return nil};parts:=strings.Fields(flags);sort.Strings(parts);return parts}
