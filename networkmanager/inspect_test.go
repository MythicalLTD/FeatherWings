package networkmanager

import (
	"context"
	"runtime"
	"testing"
)

type fakeCommandRunner struct { paths map[string]string; outputs map[string][]byte; calls [][]string }
func (f *fakeCommandRunner) LookPath(name string) (string,error) { if path,ok:=f.paths[name]; ok { return path,nil }; return "",context.DeadlineExceeded }
func (f *fakeCommandRunner) Run(_ context.Context,name string,args ...string)([]byte,error) { call:=append([]string{name},args...); f.calls=append(f.calls,call); key:=name+" "+joinArgs(args); if out,ok:=f.outputs[key];ok{return out,nil};return []byte("[]"),nil }
func joinArgs(args []string)string{out:="";for i,arg:=range args{if i>0{out+=" "};out+=arg};return out}

func TestHostInspectorCapturesRoutesRulesAndDockerNetworks(t *testing.T) {
	if runtime.GOOS != "linux" { t.Skip("iproute2 and Docker inventory test is Linux-specific") }
	runner:=&fakeCommandRunner{
		paths:map[string]string{"ip":"/usr/sbin/ip","ss":"/usr/bin/ss","docker":"/usr/bin/docker","nft":"/usr/sbin/nft","iptables":"/usr/sbin/iptables","ip6tables":"/usr/sbin/ip6tables","ufw":"/usr/sbin/ufw","firewall-cmd":"/usr/bin/firewall-cmd"},
		outputs:map[string][]byte{
			"ss -H -ltn":[]byte("LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\nLISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 128 [fe80::1]%eth0:54 [::]:*"),
			"ss -H -lun":[]byte("UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*"),
			"ip -j -details link show":[]byte(`[ {"ifname":"eth0","ifindex":2,"mtu":1500,"flags":["UP"],"operstate":"UP","link_type":"ether"} ]`),
			"ip -j address show":[]byte(`[ {"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24}]} ]`),
			"ip -j route show table all":[]byte(`[ {"dst":"default","gateway":"192.0.2.1","dev":"eth0","table":254,"metric":100} ]`),
			"ip -j -6 route show table all":[]byte(`[ {"dst":"::/0","gateway":"2001:db8::1","dev":"eth0","table":"main"} ]`),
			"ip -j rule show":[]byte(`[ {"priority":100,"src":"192.0.2.0","srclen":24,"dst":"198.51.100.0","dstlen":24,"table":100,"fwmark":"0x1","fwmask":"0xff","not":true} ]`),
			"ip -j -6 rule show":[]byte(`[]`),
			"iptables -V":[]byte("iptables v1.8.9 (nf_tables)"),
			"ip6tables -V":[]byte("ip6tables v1.8.9 (legacy)"),
			"nft --version":[]byte("nftables v1.0.2"),
			"ufw status":[]byte("Status: active"),
			"firewall-cmd --state":[]byte("running"),
			"docker network ls --no-trunc --format {{json .}}":[]byte(`{"ID":"network123","Name":"bridge","Driver":"bridge","Scope":"local"}`),
			"docker network inspect network123":[]byte(`[ {"Id":"network123","Name":"bridge","Driver":"bridge","Scope":"local","Internal":false,"Attachable":true,"IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}} ]`),
		},
	}
	snapshot,err:=NewHostInspector(runner).Inspect(context.Background());if err!=nil{t.Fatal(err)}
	if len(snapshot.Routes)!=2{t.Fatalf("expected IPv4 and IPv6 routes, got %+v",snapshot.Routes)}
	if len(snapshot.Rules)!=1||snapshot.Rules[0].Priority!="100"||snapshot.Rules[0].Source!="192.0.2.0/24"||snapshot.Rules[0].Destination!="198.51.100.0/24"{t.Fatalf("unexpected policy rules: %+v",snapshot.Rules)}
	if snapshot.Rules[0].FirewallMark!="0x1" || snapshot.Rules[0].FirewallMarkMask!="0xff" || !snapshot.Rules[0].Inverted { t.Fatalf("policy-rule inversion and firewall-mark mask were not preserved: %+v", snapshot.Rules[0]) }
	if len(snapshot.DockerNetworks)!=1||snapshot.DockerNetworks[0].Name!="bridge"{t.Fatalf("unexpected Docker networks: %+v",snapshot.DockerNetworks)}
	if len(snapshot.DockerNetworks[0].Subnets)!=1||snapshot.DockerNetworks[0].Subnets[0]!="172.18.0.0/16"{t.Fatalf("Docker subnet missing: %+v",snapshot.DockerNetworks[0])}
	if len(snapshot.Interfaces)==0{t.Fatal("expected local network interfaces")}
	if len(snapshot.Listeners)!=4 { t.Fatalf("expected four listening sockets, got %+v", snapshot.Listeners) }; foundScopedIPv4, foundScopedIPv6 := false, false; for _, listener := range snapshot.Listeners { if listener.Address == "127.0.0.53" && listener.Port == 53 && listener.Interface == "lo" { foundScopedIPv4 = true }; if listener.Address == "fe80::1" && listener.Port == 54 && listener.Interface == "eth0" { foundScopedIPv6 = true } }; if !foundScopedIPv4 || !foundScopedIPv6 { t.Fatalf("scoped socket addresses were not normalized with interface metadata: %+v", snapshot.Listeners) }
	if snapshot.Firewall.IptablesVariant!="nftables-compat"||snapshot.Firewall.IPv6IptablesVariant!="legacy"{t.Fatalf("unexpected iptables variants: %+v",snapshot.Firewall)}
	if !snapshot.Firewall.NftablesAvailable||!snapshot.Firewall.UFWActive||!snapshot.Firewall.FirewalldActive||!snapshot.Firewall.DockerAvailable{t.Fatalf("firewall capability detection failed: %+v",snapshot.Firewall)}
	for _,call:=range runner.calls{if len(call)>1&&(call[1]=="flush"||call[1]=="add"||call[1]=="delete"||call[1]=="replace"){t.Fatalf("host mutation command was executed: %v",call)}}
}

func TestHostInspectorReturnsCancellation(t *testing.T){ctx,cancel:=context.WithCancel(context.Background());cancel();_,err:=NewHostInspector(&fakeCommandRunner{}).Inspect(ctx);if err==nil{t.Fatal("expected context cancellation")}}


func TestRuleSelectorPreservesAbsentPrefixAndAll(t *testing.T) {
	if got := ruleSelector("192.0.2.1", nil); got != "192.0.2.1/32" {
		t.Fatalf("IPv4 host selector = %q", got)
	}
	if got := ruleSelector("2001:db8::1", nil); got != "2001:db8::1/128" {
		t.Fatalf("IPv6 host selector = %q", got)
	}
	zero := 0
	if got := ruleSelector("192.0.2.1", &zero); got != "192.0.2.1/0" {
		t.Fatalf("explicit zero prefix = %q", got)
	}
	twentyFour := 24
	if got := ruleSelector("192.0.2.0", &twentyFour); got != "192.0.2.0/24" {
		t.Fatalf("explicit prefix = %q", got)
	}
	if got := ruleSelector("all", nil); got != "all" {
		t.Fatalf("all selector = %q", got)
	}
}
