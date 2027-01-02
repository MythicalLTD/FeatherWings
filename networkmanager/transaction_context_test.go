package networkmanager

import (
	"context"
	"errors"
	"testing"
)

type cancellationRollbackDriver struct {
	cancel context.CancelFunc
	rollbackContextErr error
}

func (d *cancellationRollbackDriver) Name() string { return "cancel-rollback-test" }
func (d *cancellationRollbackDriver) Plan(context.Context, Contract, Contract) (DriverPlan, error) {
	return DriverPlan{Driver:d.Name()}, nil
}
func (d *cancellationRollbackDriver) Preflight(context.Context, DriverPlan) error { return nil }
func (d *cancellationRollbackDriver) Apply(context.Context, DriverPlan) (RollbackToken, error) {
	d.cancel()
	return RollbackToken("token"), nil
}
func (d *cancellationRollbackDriver) HealthCheck(ctx context.Context, _ Contract) error {
	if err:=ctx.Err();err!=nil{return err}
	return errors.New("expected cancellation")
}
func (d *cancellationRollbackDriver) Rollback(ctx context.Context, _ DriverPlan, _ RollbackToken) error {
	d.rollbackContextErr=ctx.Err()
	return nil
}

func TestCoordinatorRollsBackAfterRequestContextCancellation(t *testing.T) {
	ctx,cancel:=context.WithCancel(context.Background())
	driver:=&cancellationRollbackDriver{cancel:cancel}
	coordinator,err:=NewCoordinator(driver)
	if err!=nil{t.Fatal(err)}
	transaction:=PreparedTransaction{
		ID:"cancelled-transaction",
		Previous:Contract{},
		Desired:Contract{},
		DriverPlans:[]DriverPlan{{Driver:driver.Name()}},
	}
	result,err:=coordinator.Execute(ctx,transaction)
	if err==nil{t.Fatal("expected cancelled transaction to fail")}
	if driver.rollbackContextErr!=nil{t.Fatalf("rollback received cancelled context: %v",driver.rollbackContextErr)}
	if len(result.RolledBackDrivers)!=1||result.RolledBackDrivers[0]!=driver.Name(){
		t.Fatalf("driver was not rolled back: %#v",result.RolledBackDrivers)
	}
}
