package networkmanager

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type countingInspector struct { mu sync.Mutex; count int; snapshot HostSnapshot }
func (c *countingInspector) Inspect(context.Context)(HostSnapshot,error){c.mu.Lock();defer c.mu.Unlock();c.count++;return cloneHostSnapshot(c.snapshot),nil}

func TestCachedInspectorAvoidsRepeatedHostScans(t *testing.T){
	delegate:=&countingInspector{snapshot:HostSnapshot{OS:"linux",Interfaces:[]Interface{{Name:"eth0",Addresses:[]string{"192.0.2.1/24"}}},Listeners:[]Listener{{Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP}}}}
	cached:=NewCachedInspector(delegate,time.Minute)
	first,err:=cached.Inspect(context.Background());if err!=nil{t.Fatal(err)}
	second,err:=cached.Inspect(context.Background());if err!=nil{t.Fatal(err)}
	if delegate.count!=1{t.Fatalf("expected one host scan, got %d",delegate.count)}
	first.Interfaces[0].Addresses[0]="changed"
	first.Listeners[0].Port=1
	if second.Interfaces[0].Addresses[0]!="192.0.2.1/24"{t.Fatal("cached snapshots must be isolated from callers")}
	if second.Listeners[0].Port!=8080{t.Fatal("cached listener snapshots must be isolated from callers")}
}

func TestCachedInspectorCoalescesConcurrentScans(t *testing.T){
	delegate:=&countingInspector{snapshot:HostSnapshot{OS:"linux"}}
	cached:=NewCachedInspector(delegate,time.Minute)
	var wg sync.WaitGroup
	for i:=0;i<20;i++{wg.Add(1);go func(){defer wg.Done();if _,err:=cached.Inspect(context.Background());err!=nil{t.Error(err)}}()}
	wg.Wait()
	if delegate.count!=1{t.Fatalf("expected concurrent scans to coalesce, got %d",delegate.count)}
}

func TestCachedInspectorDeepCopiesFeatherProxySnapshot(t *testing.T) {
	delegate := &countingInspector{snapshot: HostSnapshot{OS:"linux", FeatherProxy:&FeatherProxySnapshot{Enabled:true, Capabilities:map[string]bool{"private_networks":true}, Networks:[]byte(`[{"id":"mesh"}]`), Peers:[]byte(`[]`)}}}
	cached := NewCachedInspector(delegate, time.Minute)
	first, err := cached.Inspect(context.Background()); if err != nil { t.Fatal(err) }
	second, err := cached.Inspect(context.Background()); if err != nil { t.Fatal(err) }
	first.FeatherProxy.Capabilities["private_networks"] = false
	first.FeatherProxy.Networks[0] = 'x'
	if !second.FeatherProxy.Capabilities["private_networks"] { t.Fatal("cached capabilities were mutated by a caller") }
	if string(second.FeatherProxy.Networks) != `[{"id":"mesh"}]` { t.Fatalf("cached topology was mutated by a caller: %s", second.FeatherProxy.Networks) }
}

type orderedInspector struct {
	calls atomic.Int32
	oldStarted chan struct{}
	releaseOld chan struct{}
}

func (i *orderedInspector) Inspect(context.Context) (HostSnapshot, error) {
	if i.calls.Add(1) == 1 {
		close(i.oldStarted)
		<-i.releaseOld
		return HostSnapshot{OS: "old-scan"}, nil
	}
	return HostSnapshot{OS: "fresh-scan"}, nil
}

func TestInspectFreshCannotBeOverwrittenByOlderCachedScan(t *testing.T) {
	delegate := &orderedInspector{oldStarted: make(chan struct{}), releaseOld: make(chan struct{})}
	cached := NewCachedInspector(delegate, time.Minute)

	oldDone := make(chan error, 1)
	go func() {
		_, err := cached.Inspect(context.Background())
		oldDone <- err
	}()
	<-delegate.oldStarted

	fresh, err := cached.(interface {
		InspectFresh(context.Context) (HostSnapshot, error)
	}).InspectFresh(context.Background())
	if err != nil { t.Fatal(err) }
	if fresh.OS != "fresh-scan" { t.Fatalf("expected fresh scan, got %q", fresh.OS) }

	close(delegate.releaseOld)
	if err := <-oldDone; err != nil { t.Fatal(err) }

	cachedSnapshot, err := cached.Inspect(context.Background())
	if err != nil { t.Fatal(err) }
	if cachedSnapshot.OS != "fresh-scan" {
		t.Fatalf("older cached scan overwrote fresh snapshot: got %q", cachedSnapshot.OS)
	}
}
