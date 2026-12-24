package maintenance

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

var (
	ErrInvalidRuntimeConfiguration = errors.New("maintenance runtime configuration is invalid")
	ErrInvalidRuntimeDependencies  = errors.New("maintenance runtime dependencies are invalid")
)

// RuntimeSettings is the fixed configuration seam between process config and
// the protocol-owned maintenance contract. Owner-controlled retention windows,
// cadence and batch come only from RuntimeDependencies.RetentionPolicy.
// The transient and quota cadences and batches are runtime settings
// (RuntimeDependencies.LiveSchedules); the values here are the protocol
// defaults a scheduler starts from and falls back to when a setting cannot be
// read.
type RuntimeSettings struct {
	TransientStateRetentionSeconds uint64
	TransientCadenceSeconds        uint64
	TransientBatchSize             uint64
	QuotaCadenceSeconds            uint64
	QuotaBatchSize                 uint64
	CursorLeaseSeconds             uint64
}

// ProtocolRuntimeSettings returns the fixed versioned defaults. Retention
// selections are seeded and read through retention.RuntimePolicySource.
func ProtocolRuntimeSettings() RuntimeSettings {
	return RuntimeSettings{
		TransientStateRetentionSeconds: limits.RetentionMaintenanceV1TransientStateRetentionSeconds,
		TransientCadenceSeconds:        limits.RetentionMaintenanceV1TransientMaintenanceCadenceSeconds,
		TransientBatchSize:             limits.RetentionMaintenanceV1TransientMaintenanceBatchSize,
		QuotaCadenceSeconds:            limits.RetentionMaintenanceV1QuotaMaintenanceCadenceSeconds,
		QuotaBatchSize:                 limits.RetentionMaintenanceV1QuotaMaintenanceBatchSize,
		CursorLeaseSeconds:             limits.RetentionMaintenanceV1CursorLeaseSeconds,
	}
}

// RuntimeDependencies are production services that retain authority over each
// domain. The runtime has no route or database-schema authority.
type RuntimeDependencies struct {
	Pool                           *pgxpool.Pool
	RetentionAppender              retention.Appender
	RetentionPolicy                retention.RuntimePolicySource
	ConfiguredRetentionPolicy      ConfiguredRetentionPolicySource
	Quota                          *quota.Controller
	ExternalDeviceMetadata         Task
	ExternalDeviceMetadataSchedule *Schedule
	// LiveSchedules, when set, supplies the cadence and batch of the domains
	// an Owner can change at run time. It is read by the running scheduler,
	// never copied at start.
	LiveSchedules LiveScheduleSource
}

// runtimeRunner isolates Runtime's lifecycle contract from the scheduler's
// PostgreSQL implementation.
type runtimeRunner interface {
	Run(context.Context) error
}

// Runtime is a validated scheduler composition. Start or Run are the only
// lifecycle entry points; callers cannot obtain its scheduler and alter task
// ownership after validation.
type Runtime struct{ runner runtimeRunner }

// NewRuntime composes all named maintenance domains using the exact generated
// schedules. It fails before a worker is created when a selection exceeds a
// generated envelope or drifts from a fixed transient/lease protocol value.
func NewRuntime(settings RuntimeSettings, dependencies RuntimeDependencies) (*Runtime, error) {
	if !validRuntimeSettings(settings) {
		return nil, ErrInvalidRuntimeConfiguration
	}
	if dependencies.Pool == nil || dependencies.RetentionAppender == nil || dependencies.RetentionPolicy == nil || dependencies.ConfiguredRetentionPolicy == nil || dependencies.Quota == nil {
		return nil, ErrInvalidRuntimeDependencies
	}
	if err := dependencies.Quota.Ready(context.Background()); err != nil {
		return nil, ErrInvalidRuntimeDependencies
	}
	currentRetention, err := dependencies.RetentionPolicy.Current(context.Background())
	if err != nil {
		return nil, ErrInvalidRuntimeDependencies
	}
	_, _, _, err = runtimeRetentionSelection(currentRetention)
	if err != nil {
		return nil, ErrInvalidRuntimeDependencies
	}
	schedules, lease, err := NewProtocolSchedules(ScheduleSettings{
		RetentionCadenceSeconds: currentRetention.MaintenanceCadenceSeconds,
		RetentionBatchSize:      currentRetention.MaintenanceBatchSize,
		TransientCadenceSeconds: settings.TransientCadenceSeconds,
		TransientBatchSize:      settings.TransientBatchSize,
		QuotaCadenceSeconds:     settings.QuotaCadenceSeconds,
		QuotaBatchSize:          settings.QuotaBatchSize,
	})
	if err != nil {
		return nil, ErrInvalidRuntimeConfiguration
	}
	// Poll hourly so a refresh that finishes after the first daily snapshot can
	// still supply a point. The collector does no fleet work for recorded metrics.
	schedules = append(schedules, Schedule{Domain: DomainFleetTrends, Cadence: time.Hour, BatchSize: 1})
	retentionService := retention.NewService(dependencies.Pool, dependencies.RetentionAppender)
	retentionTask := RetentionClassesTask{TaskDomain: DomainRetention, Service: retentionService, PolicySource: dependencies.RetentionPolicy, ConfiguredPolicy: dependencies.ConfiguredRetentionPolicy}
	tasks := []Task{
		retentionTask,
		fleetTrendsTask{pool: dependencies.Pool, timeout: lease},
		TransientRetentionTask{Service: retentionService, Pool: dependencies.Pool},
		QuotaPruningTask{Controller: dependencies.Quota, Pool: dependencies.Pool},
	}
	if (dependencies.ExternalDeviceMetadata == nil) != (dependencies.ExternalDeviceMetadataSchedule == nil) {
		return nil, ErrInvalidRuntimeDependencies
	}
	if dependencies.ExternalDeviceMetadata != nil {
		if !validSchedule(*dependencies.ExternalDeviceMetadataSchedule) || dependencies.ExternalDeviceMetadataSchedule.Domain != DomainExternalDeviceMetadata {
			return nil, ErrInvalidRuntimeDependencies
		}
		schedules = append(schedules, *dependencies.ExternalDeviceMetadataSchedule)
		tasks = append(tasks, dependencies.ExternalDeviceMetadata)
	}
	scheduler, err := NewScheduler(dependencies.Pool, lease, schedules, tasks)
	if err != nil {
		return nil, ErrInvalidRuntimeDependencies
	}
	if dependencies.LiveSchedules != nil {
		scheduler.WithLiveSchedules(dependencies.LiveSchedules)
	}
	return &Runtime{runner: scheduler}, nil
}

type fleetTrendsTask struct {
	pool    *pgxpool.Pool
	timeout time.Duration
}

func (fleetTrendsTask) Domain() Domain { return DomainFleetTrends }

func (task fleetTrendsTask) Run(ctx context.Context, _ string, _ int) error {
	ctx, cancel := context.WithTimeout(ctx, task.timeout)
	defer cancel()
	return captureFleetTrends(ctx, task.pool)
}

// Run blocks until cancellation or an unrecoverable scheduler failure. An
// already-cancelled context is a clean no-op, so normal process shutdown never
// creates a spurious maintenance failure.
func (runtime *Runtime) Run(ctx context.Context) error {
	if runtime == nil || runtime.runner == nil {
		return ErrInvalidRuntimeDependencies
	}
	if ctx == nil {
		return ErrInvalidRuntimeDependencies
	}
	if ctx.Err() != nil {
		return nil
	}
	err := runtime.runner.Run(ctx)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// Start begins Run in one owned goroutine. The returned channel receives one
// terminal result and then closes; cancelling ctx produces a nil result.
func (runtime *Runtime) Start(ctx context.Context) <-chan error {
	result := make(chan error, 1)
	go func() {
		result <- runtime.Run(ctx)
		close(result)
	}()
	return result
}

func validRuntimeSettings(settings RuntimeSettings) bool {
	if settings.TransientStateRetentionSeconds != limits.RetentionMaintenanceV1TransientStateRetentionSeconds ||
		settings.CursorLeaseSeconds != limits.RetentionMaintenanceV1CursorLeaseSeconds {
		return false
	}
	if transientRetentionPolicy(settings.TransientBatchSize) == nil {
		return false
	}
	retentionDefaults := retention.ProtocolRuntimePolicy()
	_, _, err := NewProtocolSchedules(ScheduleSettings{
		RetentionCadenceSeconds: retentionDefaults.MaintenanceCadenceSeconds,
		RetentionBatchSize:      retentionDefaults.MaintenanceBatchSize,
		TransientCadenceSeconds: settings.TransientCadenceSeconds,
		TransientBatchSize:      settings.TransientBatchSize,
		QuotaCadenceSeconds:     settings.QuotaCadenceSeconds,
		QuotaBatchSize:          settings.QuotaBatchSize,
	})
	return err == nil
}

func transientRetentionPolicy(batchSize uint64) retention.Policy {
	policy, err := NewRetentionPolicyWithBatches(ProtocolRetentionConfiguration(), limits.RetentionMaintenanceV1RetentionDeletionBatchSize, batchSize)
	if err != nil {
		return nil
	}
	return policy
}
