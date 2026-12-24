package maintenance

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

func TestNewRuntimeRejectsTransientRetentionDrift(t *testing.T) {
	settings := ProtocolRuntimeSettings()
	settings.TransientStateRetentionSeconds++
	if _, err := NewRuntime(settings, RuntimeDependencies{}); !errors.Is(err, ErrInvalidRuntimeConfiguration) {
		t.Fatalf("NewRuntime() error = %v, want invalid runtime configuration", err)
	}
}

func TestRuntimeStartReturnsCleanlyForCancelledContext(t *testing.T) {
	quotaController, err := quota.NewResolvedIdentityMaintenanceController(quota.CatalogueRequestPolicy{LocalUserMaximum: 2, LocalUserWindow: time.Hour})
	if err != nil {
		t.Fatalf("NewResolvedIdentityMaintenanceController: %v", err)
	}
	runtime, err := NewRuntime(ProtocolRuntimeSettings(), RuntimeDependencies{
		Pool:                      new(pgxpool.Pool),
		RetentionAppender:         audit.NewRetentionMaintenanceAppender(),
		RetentionPolicy:           staticRuntimePolicySource{policy: retention.ProtocolRuntimePolicy()},
		ConfiguredRetentionPolicy: staticConfiguredRetentionPolicy{},
		Quota:                     quotaController,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := runtime.Start(ctx)
	if err := <-result; err != nil {
		t.Fatalf("cancelled runtime result = %v, want nil", err)
	}
	if _, open := <-result; open {
		t.Fatal("runtime result channel remained open after terminal result")
	}
}

func TestRuntimeRunTreatsCancellationDuringSchedulerExitAsClean(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	runtime := &Runtime{runner: cancellingRunner{cancel: cancel}}
	if err := runtime.Run(ctx); err != nil {
		t.Fatalf("Run() error = %v, want nil after cancellation", err)
	}
}

func TestNewRuntimeRejectsScheduleSelectionOutsideProtocolEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*RuntimeSettings)
	}{
		{name: "cadence", mutate: func(settings *RuntimeSettings) {
			settings.TransientCadenceSeconds = limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds - limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum
		}},
		{name: "batch", mutate: func(settings *RuntimeSettings) {
			settings.QuotaBatchSize = limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum + limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum
		}},
		{name: "lease", mutate: func(settings *RuntimeSettings) { settings.CursorLeaseSeconds++ }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings := ProtocolRuntimeSettings()
			test.mutate(&settings)
			if _, err := NewRuntime(settings, RuntimeDependencies{}); !errors.Is(err, ErrInvalidRuntimeConfiguration) {
				t.Fatalf("NewRuntime() error = %v, want invalid runtime configuration", err)
			}
		})
	}
}

func TestNewRuntimeAcceptsProtocolBoundedScheduleSelections(t *testing.T) {
	settings := ProtocolRuntimeSettings()
	settings.TransientCadenceSeconds = limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds
	settings.TransientBatchSize = limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum
	settings.QuotaCadenceSeconds = limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds
	settings.QuotaBatchSize = limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum
	if _, err := NewRuntime(settings, testRuntimeDependencies(t)); err != nil {
		t.Fatalf("NewRuntime() error = %v", err)
	}
}

func TestNewRuntimeRejectsInvalidRetentionSelection(t *testing.T) {
	settings := ProtocolRuntimeSettings()
	dependencies := testRuntimeDependencies(t)
	invalid := retention.ProtocolRuntimePolicy()
	invalid.RawEvidenceRetentionDays = 0
	dependencies.RetentionPolicy = staticRuntimePolicySource{policy: invalid}
	if _, err := NewRuntime(settings, dependencies); !errors.Is(err, ErrInvalidRuntimeDependencies) {
		t.Fatalf("NewRuntime() raw retention error = %v, want invalid runtime dependencies", err)
	}
}

// The retired invitation job stays in recorded history, and the runtime never
// schedules or runs it.
func TestNewRuntimeNeverSchedulesTheRetiredInvitationJob(t *testing.T) {
	runtime, err := NewRuntime(ProtocolRuntimeSettings(), testRuntimeDependencies(t))
	if err != nil {
		t.Fatalf("NewRuntime() error = %v", err)
	}
	want := []Domain{DomainFleetTrends, DomainQuota, DomainRetention, DomainTransient}
	scheduler, ok := runtime.runner.(*Scheduler)
	if !ok || !reflect.DeepEqual(scheduler.domainList, want) || len(scheduler.tasks) != len(want) {
		t.Errorf("schedules %v, want %v", scheduler.domainList, want)
	}
}

type cancellingRunner struct{ cancel context.CancelFunc }

func (runner cancellingRunner) Run(context.Context) error {
	runner.cancel()
	return errors.New("scheduler context ended")
}

func testRuntimeDependencies(t *testing.T) RuntimeDependencies {
	t.Helper()
	quotaController, err := quota.NewResolvedIdentityMaintenanceController(quota.CatalogueRequestPolicy{LocalUserMaximum: 2, LocalUserWindow: time.Hour})
	if err != nil {
		t.Fatalf("NewResolvedIdentityMaintenanceController: %v", err)
	}
	return RuntimeDependencies{
		Pool:                      new(pgxpool.Pool),
		RetentionAppender:         audit.NewRetentionMaintenanceAppender(),
		RetentionPolicy:           staticRuntimePolicySource{policy: retention.ProtocolRuntimePolicy()},
		ConfiguredRetentionPolicy: staticConfiguredRetentionPolicy{},
		Quota:                     quotaController,
	}
}

type staticRuntimePolicySource struct {
	policy retention.RuntimePolicy
	err    error
}

func (source staticRuntimePolicySource) Current(context.Context) (retention.RuntimePolicy, error) {
	return source.policy, source.err
}

type staticConfiguredRetentionPolicy struct{}

func (staticConfiguredRetentionPolicy) BindRun(context.Context, pgx.Tx, string) error { return nil }

func (staticConfiguredRetentionPolicy) RunPolicy(context.Context, string) (retentionpolicy.Policy, error) {
	return retentionpolicy.Policy{}, errors.New("configured retention policy was not expected")
}
