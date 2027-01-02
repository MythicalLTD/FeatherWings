package server

import (
	"testing"
	"github.com/mythicalltd/featherwings/environment"
)

func TestAllocationsSnapshotDoesNotExposeInternalMaps(t *testing.T) {
	configuration:=&Configuration{configurationData:configurationData{Allocations:environment.Allocations{
		DefaultMapping:&environment.DefaultAllocationMapping{Ip:"192.0.2.10",Port:25565},
		Mappings:map[string][]int{"0.0.0.0":{25565,25566}},
	}}}
	snapshot:=configuration.AllocationsSnapshot()
	snapshot.DefaultMapping.Port=1
	snapshot.Mappings["0.0.0.0"][0]=2
	snapshot.Mappings["new"]=[]int{3}
	actual:=configuration.AllocationsSnapshot()
	if actual.DefaultMapping.Port!=25565{t.Fatalf("default allocation was mutated through snapshot: %+v",actual.DefaultMapping)}
	if actual.Mappings["0.0.0.0"][0]!=25565{t.Fatalf("mapping slice was mutated through snapshot: %+v",actual.Mappings)}
	if _,exists:=actual.Mappings["new"];exists{t.Fatal("snapshot map mutation escaped into configuration")}
}
