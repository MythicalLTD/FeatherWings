package networkmanager

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

type fakeDriver struct { name string; events *[]string; preflightErr error; applyErr error; healthErr error; rollbackErr error; noToken bool }
func (d fakeDriver) Name() string { return d.name }
func (d fakeDriver) Plan(context.Context, Contract, Contract) (DriverPlan, error) { *d.events = append(*d.events, "plan:"+d.name); return DriverPlan{Driver:d.name, Changes:[]Change{{Resource:d.name, Action:"replace"}}}, nil }
func (d fakeDriver) Preflight(context.Context, DriverPlan) error { *d.events = append(*d.events, "preflight:"+d.name); return d.preflightErr }
func (d fakeDriver) Apply(context.Context, DriverPlan) (RollbackToken, error) { *d.events = append(*d.events, "apply:"+d.name); if d.applyErr != nil { if d.noToken { return nil, d.applyErr }; return RollbackToken("partial"), d.applyErr }; return RollbackToken("undo"), nil }
func (d fakeDriver) HealthCheck(context.Context, Contract) error { *d.events = append(*d.events, "health:"+d.name); return d.healthErr }
func (d fakeDriver) Rollback(_ context.Context, _ DriverPlan, _ RollbackToken) error { *d.events = append(*d.events, "rollback:"+d.name); return d.rollbackErr }

func TestCoordinatorPreflightsEveryDriverBeforeApplying(t *testing.T) {
	events := []string{}
	a := fakeDriver{name:"a", events:&events}
	b := fakeDriver{name:"b", events:&events, preflightErr:errors.New("preflight blocked")}
	c, err := NewCoordinator(a,b); if err != nil { t.Fatal(err) }
	p, err := c.Prepare(context.Background(), Contract{}, Contract{}, nil); if err != nil { t.Fatal(err) }
	if _, err := c.Execute(context.Background(), p); err == nil { t.Fatal("expected preflight error") }
	for _, event := range events { if len(event) >= 6 && event[:6] == "apply:" { t.Fatalf("apply ran before all preflights: %v", events) } }
}

func TestCoordinatorRollsBackInReverseOrderAfterApplyFailure(t *testing.T) {
	events := []string{}
	a := fakeDriver{name:"a", events:&events}
	b := fakeDriver{name:"b", events:&events, applyErr:errors.New("partial failure")}
	c, err := NewCoordinator(a,b); if err != nil { t.Fatal(err) }
	p, err := c.Prepare(context.Background(), Contract{}, Contract{}, nil); if err != nil { t.Fatal(err) }
	_, err = c.Execute(context.Background(), p); if err == nil { t.Fatal("expected apply error") }
	got := fmt.Sprint(events)
	if got != "[plan:a plan:b preflight:a preflight:b apply:a apply:b rollback:b rollback:a]" { t.Fatalf("unexpected execution order: %s", got) }
}

func TestCoordinatorRollsBackWhenHealthCheckFails(t *testing.T) {
	events := []string{}
	a := fakeDriver{name:"a", events:&events, healthErr:errors.New("endpoint unreachable")}
	c, err := NewCoordinator(a); if err != nil { t.Fatal(err) }
	p, err := c.Prepare(context.Background(), Contract{}, Contract{}, nil); if err != nil { t.Fatal(err) }
	result, err := c.Execute(context.Background(), p); if err == nil { t.Fatal("expected health check error") }
	if result.Committed { t.Fatal("transaction must not be committed") }
	if fmt.Sprint(result.RolledBackDrivers) != "[a]" { t.Fatalf("expected rollback, got %v", result.RolledBackDrivers) }
}

func TestCoordinatorRejectsMismatchedPlan(t *testing.T) {
	events := []string{}
	c, err := NewCoordinator(fakeDriver{name:"a", events:&events}); if err != nil { t.Fatal(err) }
	if _, err := c.Execute(context.Background(), PreparedTransaction{}); err == nil { t.Fatal("expected plan mismatch") }
}

func TestCoordinatorDoesNotMarkNoTokenApplyFailureAsMutated(t *testing.T) {
	events := []string{}
	driver := fakeDriver{name:"a", events:&events, applyErr:errors.New("failed before mutation"), noToken:true}
	coordinator, err := NewCoordinator(driver); if err != nil { t.Fatal(err) }
	prepared, err := coordinator.Prepare(context.Background(), Contract{}, Contract{}, nil); if err != nil { t.Fatal(err) }
	result, err := coordinator.Execute(context.Background(), prepared); if err == nil { t.Fatal("expected apply error") }
	if len(result.AppliedDrivers) != 0 || len(result.RolledBackDrivers) != 0 { t.Fatalf("a no-token failure must not be reported as applied: %+v", result) }
}
