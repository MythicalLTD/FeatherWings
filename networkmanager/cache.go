package networkmanager

import (
	"context"
	"sync"
	"time"
)

const defaultHostSnapshotCacheTTL = 5 * time.Second

type cachedInspector struct {
	delegate Inspector
	ttl time.Duration
	mu sync.Mutex
	snapshot HostSnapshot
	expires time.Time
	loading chan struct{}
	generation uint64
}

// NewCachedInspector coalesces concurrent host scans and caches the result for a short TTL.
func NewCachedInspector(delegate Inspector, ttl time.Duration) Inspector {
	if delegate == nil { delegate = HostInspector() }
	if ttl <= 0 { ttl = defaultHostSnapshotCacheTTL }
	return &cachedInspector{delegate:delegate, ttl:ttl}
}

func NewCachedHostInspector(runner CommandRunner, ttl time.Duration) Inspector {
	return NewCachedInspector(NewHostInspector(runner), ttl)
}

// InspectFresh bypasses the status cache for mutation preflight and refreshes the cached snapshot.
func (c *cachedInspector) InspectFresh(ctx context.Context) (HostSnapshot, error) {
	c.mu.Lock()
	c.generation++
	generation := c.generation
	c.mu.Unlock()
	snapshot, err := c.delegate.Inspect(ctx)
	if err != nil { return HostSnapshot{}, err }
	c.mu.Lock()
	if generation == c.generation {
		c.snapshot = cloneHostSnapshot(snapshot)
		c.expires = time.Now().Add(c.ttl)
	}
	c.mu.Unlock()
	return cloneHostSnapshot(snapshot), nil
}

func (c *cachedInspector) Inspect(ctx context.Context) (HostSnapshot,error) {
	for {
		if err:=ctx.Err();err!=nil{return HostSnapshot{},err}
		c.mu.Lock()
		if time.Now().Before(c.expires) { snapshot:=cloneHostSnapshot(c.snapshot);c.mu.Unlock();return snapshot,nil }
		if c.loading!=nil {
			wait:=c.loading;c.mu.Unlock()
			select { case <-ctx.Done(): return HostSnapshot{},ctx.Err(); case <-wait: continue }
		}
		wait:=make(chan struct{});c.loading=wait;c.generation++;generation:=c.generation;c.mu.Unlock()
		snapshot,err:=c.delegate.Inspect(ctx)
		c.mu.Lock()
		if err==nil && generation==c.generation { c.snapshot=cloneHostSnapshot(snapshot);c.expires=time.Now().Add(c.ttl) }
		c.loading=nil;close(wait);c.mu.Unlock()
		if err!=nil{return HostSnapshot{},err}
		return cloneHostSnapshot(snapshot),nil
	}
}

func cloneHostSnapshot(snapshot HostSnapshot) HostSnapshot {
	clone:=snapshot
	clone.Interfaces=append([]Interface(nil),snapshot.Interfaces...)
	clone.Listeners=append([]Listener(nil),snapshot.Listeners...)
	for i:=range clone.Interfaces { clone.Interfaces[i].Flags=append([]string(nil),snapshot.Interfaces[i].Flags...);clone.Interfaces[i].Addresses=append([]string(nil),snapshot.Interfaces[i].Addresses...) }
	clone.Routes=append([]Route(nil),snapshot.Routes...)
	clone.Rules=append([]RoutingRule(nil),snapshot.Rules...)
	clone.DockerNetworks=append([]DockerNetwork(nil),snapshot.DockerNetworks...)
	for i:=range clone.DockerNetworks { clone.DockerNetworks[i].Subnets=append([]string(nil),snapshot.DockerNetworks[i].Subnets...);clone.DockerNetworks[i].Gateways=append([]string(nil),snapshot.DockerNetworks[i].Gateways...) }
	clone.Tools=append([]Tool(nil),snapshot.Tools...)
	clone.Warnings=append([]string(nil),snapshot.Warnings...)
	if snapshot.FeatherProxy != nil {
		proxy := *snapshot.FeatherProxy
		proxy.Capabilities = make(map[string]bool, len(snapshot.FeatherProxy.Capabilities))
		for key, value := range snapshot.FeatherProxy.Capabilities { proxy.Capabilities[key] = value }
		proxy.Networks = append([]byte(nil), snapshot.FeatherProxy.Networks...)
		proxy.Topology = append([]byte(nil), snapshot.FeatherProxy.Topology...)
		proxy.Peers = append([]byte(nil), snapshot.FeatherProxy.Peers...)
		clone.FeatherProxy = &proxy
	}
	return clone
}
