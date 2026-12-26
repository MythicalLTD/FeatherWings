package networkmanager

import "testing"

func TestFindNewAllocationConflictsIgnoresExistingConflicts(t *testing.T) {
	reservations:=[]Reservation{{Name:"api",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP}}
	current:=[]AllocationBinding{{ServerID:"old",Address:"192.0.2.1",Port:8080,Protocol:ProtocolTCP}}
	proposed:=[]AllocationBinding{{ServerID:"old",Address:"192.0.2.1",Port:8080,Protocol:ProtocolTCP},{ServerID:"new",Address:"192.0.2.2",Port:8080,Protocol:ProtocolTCP}}
	conflicts:=FindNewAllocationConflicts(reservations,current,proposed)
	if len(conflicts)!=1||conflicts[0].ServerID!="new"{t.Fatalf("expected only new conflict to be returned, got %+v",conflicts)}
}

func TestFindNewAllocationConflictsAllowsUnrelatedChanges(t *testing.T) {
	reservations:=[]Reservation{{Name:"api",Address:"0.0.0.0",Port:8080,Protocol:ProtocolTCP}}
	current:=[]AllocationBinding{{ServerID:"old",Address:"192.0.2.1",Port:8080,Protocol:ProtocolTCP}}
	proposed:=[]AllocationBinding{{ServerID:"old",Address:"192.0.2.1",Port:8080,Protocol:ProtocolTCP},{ServerID:"other",Address:"192.0.2.2",Port:25565,Protocol:ProtocolTCP}}
	if conflicts:=FindNewAllocationConflicts(reservations,current,proposed);len(conflicts)!=0{t.Fatalf("unrelated change should be allowed, got %+v",conflicts)}
}
