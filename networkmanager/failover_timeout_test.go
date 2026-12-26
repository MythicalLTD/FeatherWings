package networkmanager

import (
	"context"
	"net"
	"runtime"
	"testing"
	"time"
)

type timedFailoverRunner struct {
	timeout time.Duration
	args []string
}
func (r *timedFailoverRunner) LookPath(name string)(string,error){return "/usr/bin/ping",nil}
func (r *timedFailoverRunner) Run(context.Context,string,...string)([]byte,error){return nil,nil}
func (r *timedFailoverRunner) RunWithTimeout(_ context.Context,timeout time.Duration,_ string,args ...string)([]byte,error){
	r.timeout=timeout
	r.args=append([]string(nil),args...)
	return []byte("3 packets transmitted, 3 received, 0% packet loss\nrtt min/avg/max/mdev = 10.0/12.5/15.0/1.0 ms"),nil
}

func TestICMPFailoverProbeUsesWholeProbeTimeout(t *testing.T) {
	if runtime.GOOS!="linux" { t.Skip("path-bound ICMP probes are Linux-only") }
	if _,err:=net.InterfaceByName("lo");err!=nil { t.Skip("loopback interface is unavailable") }
	runner:=&timedFailoverRunner{}
	probe:=ICMPFailoverProbeRunner{Runner:runner}
	up,latency,loss,err:=probe.Probe(context.Background(),"lo","127.0.0.1",3,3)
	if err!=nil { t.Fatal(err) }
	if !up||latency!=12.5||loss!=0 { t.Fatalf("unexpected probe result: up=%v latency=%v loss=%v",up,latency,loss) }
	if runner.timeout!=11*time.Second {
		t.Fatalf("expected 11-second total probe timeout, got %s",runner.timeout)
	}
	if len(runner.args)==0||runner.args[0]!="-n" {
		t.Fatalf("unexpected ping arguments: %#v",runner.args)
	}
}
