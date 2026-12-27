// Package maintenance owns the single durable scheduler boundary. Domain
// services retain authority over their own mutations, cursors and receipts.
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidConfiguration = errors.New("maintenance configuration is invalid")
	ErrUnavailable          = errors.New("maintenance is unavailable")
	errDatabaseOffline      = fmt.Errorf("%w: database offline", ErrUnavailable)
)

const (
	maximumConsecutiveFailures = 3
	initialFailureBackoff      = time.Second
)

// Domain is the closed, versioned maintenance ownership vocabulary.
type Domain string

type failureClass string

// Preserve the reason for a failed store call without passing database
// details to the task or probing a connection that may have recovered.
func storeFailure(err error) error {
	if store.ConnectionInterrupted(err) {
		return errDatabaseOffline
	}
	return ErrUnavailable
}

type recordedTaskFailure struct{ cause error }

func (err *recordedTaskFailure) Error() string { return err.cause.Error() }

func (err *recordedTaskFailure) Unwrap() error { return err.cause }

const (
	DomainRetention Domain = "retention"
	DomainTransient Domain = "transient"
	// DomainInvitation is retired: nothing schedules it. It stays so that its
	// recorded runs still read.
	DomainInvitation             Domain       = "invitation"
	DomainQuota                  Domain       = "quota"
	DomainExternalDeviceMetadata Domain       = "external_device_metadata"
	DomainFleetTrends            Domain       = "fleet_trends"
	failureTask                  failureClass = "task-failed"
	failureInterrupted           failureClass = "run-interrupted"
	failureLeaseRenewal          failureClass = "lease-renewal-failed"
	failureSchedule              failureClass = "schedule-invalid"
	failureStorage               failureClass = "storage-unavailable"
)

// Schedule contains only protocol-derived operational limits. The scheduler
// has no product defaults and therefore cannot silently change a domain's
// retention or load profile.
type Schedule struct {
	Domain    Domain
	Cadence   time.Duration
	BatchSize int
}

// Task performs exactly one idempotent domain run. It must record a durable
// receipt keyed by runID before it returns success, so a recovered scheduler
// lease can invoke it again without advancing a domain cursor twice.
type Task interface {
	Domain() Domain
	Run(context.Context, string, int) error
}

type externalDeviceMetadataSyncer interface {
	Sync(context.Context, externaldevicemetadata.Provider, uuid.UUID, uuid.UUID, uuid.UUID, time.Time) error
}

// ExternalDeviceMetadataTask adapts a configured read-only provider to the
// scheduler; snapshot publication and failure provenance remain in its store.
type ExternalDeviceMetadataTask struct {
	Store                   externalDeviceMetadataSyncer
	Provider                externaldevicemetadata.Provider
	ProviderConfigurationID uuid.UUID
}

func (task ExternalDeviceMetadataTask) Domain() Domain { return DomainExternalDeviceMetadata }

func (task ExternalDeviceMetadataTask) Run(ctx context.Context, runID string, _ int) error {
	if task.Store == nil || task.Provider == nil || task.ProviderConfigurationID == uuid.Nil {
		return ErrUnavailable
	}
	parsedRunID, err := canonicalid.Read(runID)
	if err != nil {
		return ErrUnavailable
	}
	if err := task.Store.Sync(ctx, task.Provider, task.ProviderConfigurationID, uuid.New(), parsedRunID, time.Now().UTC()); err != nil {
		return ErrUnavailable
	}
	return nil
}

// dynamicScheduleTask permits a domain to resolve its next cadence and batch
// from authoritative state after a successful run. Other domains remain on
// their validated static protocol schedules.
type dynamicScheduleTask interface {
	DynamicSchedule(context.Context, string) (Schedule, error)
}

// LiveScheduleSource resolves a domain's current cadence and batch size from
// authoritative state (the runtime settings). It answers false for a domain that
// keeps its static protocol schedule. An error leaves the static schedule in
// force, so an unreadable setting never stops a job or changes its load.
type LiveScheduleSource func(context.Context, Domain) (Schedule, bool, error)

// liveRecheckInterval bounds how long a waiting scheduler goes without reading
// its live schedules, which is how soon a saved cadence reaches a job that is
// not due for hours. The protocol's shortest cadence is longer than this.
const liveRecheckInterval = 30 * time.Second

// claimBindingTask binds domain authority inside the same transaction that
// creates or recovers the durable parent run and claims its lease.
type claimBindingTask interface {
	BindClaim(context.Context, pgx.Tx, string) error
}

// Scheduler leases one due domain at a time. It never owns domain business
// data; the global cursor records cadence and recovery ownership only.
type Scheduler struct {
	pool               *pgxpool.Pool
	lease              time.Duration
	owner              uuid.UUID
	tasks              map[Domain]Task
	schedules          map[Domain]Schedule
	domainList         []Domain
	wakeOverride       func(context.Context) (time.Time, time.Time, error)
	failureBackoffBase time.Duration
	// live, when set, supplies the cadence and batch of the domains it knows;
	// liveRecheck is how long a waiting scheduler goes without reading it.
	live        LiveScheduleSource
	liveRecheck time.Duration
}

// WithLiveSchedules makes the scheduler read the cadence and batch size of the
// domains source answers for each time it claims, completes or waits, so a
// change reaches a running scheduler without a restart.
func (scheduler *Scheduler) WithLiveSchedules(source LiveScheduleSource) *Scheduler {
	scheduler.live = source
	scheduler.liveRecheck = liveRecheckInterval
	return scheduler
}

// liveSchedule is one read of a domain's live schedule. It is false when the
// source answers none for the domain, cannot be read or gives an invalid one.
func (scheduler *Scheduler) liveSchedule(ctx context.Context, domain Domain) (Schedule, bool) {
	if scheduler.live == nil {
		return Schedule{}, false
	}
	live, ok, err := scheduler.live(ctx, domain)
	if err != nil || !ok || !validSchedule(live) || live.Domain != domain {
		return Schedule{}, false
	}
	return live, true
}

// currentSchedule is the schedule a domain runs on now: the live one when the
// source gives a valid one, otherwise the static protocol schedule.
func (scheduler *Scheduler) currentSchedule(ctx context.Context, domain Domain) Schedule {
	if live, ok := scheduler.liveSchedule(ctx, domain); ok {
		return live
	}
	return scheduler.schedules[domain]
}

// rescheduleLive moves the next due time of a waiting domain to its last
// completion plus its current cadence, so a cadence saved while the job waits
// takes effect now rather than after the old cadence runs out. The external
// metadata schedule is loaded at startup with its task, so use that schedule
// on the first pass. A domain that is leased, waits to retry a failed run or
// has no completed run is left alone; a run in progress completes on the
// current cadence. An unreadable live setting moves no due time.
//
// The statement finds a domain's last completion as the first row of an index
// on (domain, scheduled_at DESC). A domain has one run at a time and each is
// scheduled after the one before completed, so the latest scheduled is the
// latest completed. The cursor of a run that is leased, or failed and waiting
// for its retry, holds its run_id (a lease without one is refused by the
// schema). It stays a literal at its call, which is how query telemetry names it.
func (scheduler *Scheduler) rescheduleLive(ctx context.Context, startup bool) error {
	for _, domain := range scheduler.domainList {
		schedule, ok := scheduler.liveSchedule(ctx, domain)
		if !ok && startup && domain == DomainExternalDeviceMetadata {
			schedule, ok = scheduler.schedules[domain], true
		}
		if !ok {
			continue
		}
		seconds := schedule.Cadence.Seconds()
		if _, err := scheduler.pool.Exec(ctx, `UPDATE maintenance_domain_cursors AS cursor
SET next_due_at = last.completed_at + make_interval(secs => $2::double precision),
    overdue_at = last.completed_at + make_interval(secs => $3::double precision)
FROM (SELECT completed_at FROM maintenance_domain_runs
      WHERE domain = $1 AND completed_at IS NOT NULL ORDER BY scheduled_at DESC LIMIT 1) AS last
WHERE cursor.domain = $1 AND cursor.run_id IS NULL
  AND NOT (cursor.domain='transient' AND cursor.next_due_at=last.completed_at)
  AND cursor.next_due_at IS DISTINCT FROM last.completed_at + make_interval(secs => $2::double precision)`, string(domain), seconds, 2*seconds); err != nil {
			return storeFailure(err)
		}
	}
	return nil
}

// NewScheduler validates a fully explicit scheduler. The caller must provide
// all active named domains, each exactly once; omitted domains stay unmounted.
func NewScheduler(pool *pgxpool.Pool, lease time.Duration, schedules []Schedule, tasks []Task) (*Scheduler, error) {
	if pool == nil || lease <= 0 || len(schedules) == 0 || len(schedules) != len(tasks) {
		return nil, ErrInvalidConfiguration
	}
	scheduler := &Scheduler{
		pool: pool, lease: lease, owner: uuid.New(), tasks: make(map[Domain]Task, len(tasks)), schedules: make(map[Domain]Schedule, len(schedules)), failureBackoffBase: initialFailureBackoff,
	}
	for _, schedule := range schedules {
		if !validDomain(schedule.Domain) || schedule.Cadence <= 0 || schedule.BatchSize <= 0 {
			return nil, ErrInvalidConfiguration
		}
		if _, exists := scheduler.schedules[schedule.Domain]; exists {
			return nil, ErrInvalidConfiguration
		}
		scheduler.schedules[schedule.Domain] = schedule
		scheduler.domainList = append(scheduler.domainList, schedule.Domain)
	}
	for _, task := range tasks {
		if task == nil || !validDomain(task.Domain()) {
			return nil, ErrInvalidConfiguration
		}
		if _, exists := scheduler.tasks[task.Domain()]; exists {
			return nil, ErrInvalidConfiguration
		}
		if _, scheduled := scheduler.schedules[task.Domain()]; !scheduled {
			return nil, ErrInvalidConfiguration
		}
		scheduler.tasks[task.Domain()] = task
	}
	sort.Slice(scheduler.domainList, func(left, right int) bool { return scheduler.domainList[left] < scheduler.domainList[right] })
	return scheduler, nil
}

// RunOnce claims at most one due domain. It returns false if every domain is
// either not due or currently leased by another scheduler instance.
//
// Each claim attempt is one observed tick: a domain that is not due records
// nothing, a claimed run records its outcome, and a failure records its closed
// failure class on log, span and counter in addition to the durable run row
// (or in place of it when the store cannot take that row). The run identifier
// and the error never reach a signal.
func (scheduler *Scheduler) RunOnce(ctx context.Context) (bool, error) {
	if scheduler == nil || scheduler.pool == nil {
		return false, ErrUnavailable
	}
	for _, domain := range scheduler.domainList {
		// StartMaintenanceTick only notes the start time: no span exists until
		// the tick ends, so dropping it for an unclaimed domain leaves nothing open.
		tick := obs.StartMaintenanceTick(ctx, obs.MaintenanceDomain(domain))
		ran, failure, err := scheduler.runDomain(ctx, domain)
		if !ran && err == nil {
			continue
		}
		if failure != "" {
			tick.Failed(workerCause(failure))
		} else {
			tick.Completed()
		}
		return ran, err
	}
	return false, nil
}

// runPass continues past recorded task failures, but stops at the first success
// or scheduler/store error. RunOnce deliberately retains its single-tick contract.
func (scheduler *Scheduler) runPass(ctx context.Context, skip func(Domain) bool) (Domain, []Domain, error) {
	var failed []Domain
	for _, domain := range scheduler.domainList {
		if skip(domain) {
			continue
		}
		tick := obs.StartMaintenanceTick(ctx, obs.MaintenanceDomain(domain))
		ran, failure, err := scheduler.runDomain(ctx, domain)
		if !ran && err == nil {
			continue
		}
		if failure != "" {
			tick.Failed(workerCause(failure))
		} else {
			tick.Completed()
		}
		var taskFailure *recordedTaskFailure
		if errors.As(err, &taskFailure) {
			failed = append(failed, domain)
			continue
		}
		if err != nil {
			return "", failed, err
		}
		return domain, failed, nil
	}
	return "", failed, nil
}

// runDomain claims and runs one domain. It reports the failure class that best
// describes a failed tick: storage-unavailable whenever the durable failure row
// could not be written, so a store fault is never reported as a task fault.
func (scheduler *Scheduler) runDomain(ctx context.Context, domain Domain) (bool, failureClass, error) {
	task := scheduler.tasks[domain]
	runID, claimed, err := scheduler.claim(ctx, domain, task)
	if err != nil {
		return false, failureStorage, err
	}
	if !claimed {
		return false, "", nil
	}
	release := func(failure failureClass) (failureClass, bool) {
		if scheduler.recordFailureAndRelease(ctx, domain, runID, failure) != nil && ctx.Err() == nil {
			return failureStorage, false
		}
		return failure, true
	}
	taskErr, renewalErr := scheduler.runClaimedTask(ctx, domain, runID, task)
	if renewalErr != nil {
		failure := failureLeaseRenewal
		if ctx.Err() != nil {
			failure = failureInterrupted
		}
		if failure, ok := release(failure); !ok {
			return true, failure, ErrUnavailable
		}
		return true, failure, renewalErr
	}
	if taskErr != nil {
		failure, ok := release(classifyTaskFailure(ctx, taskErr))
		if !ok {
			return true, failure, ErrUnavailable
		}
		return true, failure, &recordedTaskFailure{cause: taskErr}
	}
	completionSchedule := scheduler.currentSchedule(ctx, domain)
	if dynamic, ok := task.(dynamicScheduleTask); ok {
		completionSchedule, err = dynamic.DynamicSchedule(ctx, runID.String())
		if err != nil {
			failure := failureStorage
			if ctx.Err() != nil {
				failure = failureInterrupted
			}
			failure, _ = release(failure)
			return true, failure, ErrUnavailable
		}
		if !validSchedule(completionSchedule) || completionSchedule.Domain != domain {
			failure, _ := release(failureSchedule)
			return true, failure, ErrUnavailable
		}
		// Dynamic resolution can perform a PostgreSQL policy read. Renew once
		// more before entering the lease-checked atomic completion phase.
		if err := scheduler.renewClaim(ctx, domain, runID); err != nil {
			if failure, ok := release(failureLeaseRenewal); !ok {
				return true, failure, ErrUnavailable
			}
			return true, failureLeaseRenewal, err
		}
	}
	if err := scheduler.complete(ctx, domain, runID, completionSchedule); err != nil {
		failure := failureStorage
		if ctx.Err() != nil {
			failure = failureInterrupted
		}
		if failure, ok := release(failure); !ok {
			return true, failure, ErrUnavailable
		}
		return true, failure, err
	}
	return true, "", nil
}

// workerCause maps the durable failure class onto the closed telemetry cause.
// An interrupted run is a shutdown: obs records it as interrupted, not failed,
// because the scheduler's context is already cancelled.
func workerCause(failure failureClass) obs.WorkerCause {
	switch failure {
	case failureTask:
		return obs.WorkerCauseTaskFailed
	case failureLeaseRenewal:
		return obs.WorkerCauseLeaseRenewalFailed
	case failureSchedule:
		return obs.WorkerCauseScheduleInvalid
	}
	return obs.WorkerCauseStorageUnavailable
}

func classifyTaskFailure(ctx context.Context, err error) failureClass {
	if ctx.Err() != nil {
		return failureInterrupted
	}
	if errors.Is(err, ErrUnavailable) {
		return failureStorage
	}
	return failureTask
}

// Run drives the scheduler until shutdown. It drains eligible due domains,
// then waits for the next durable wake or an in-memory task retry deadline.
// Task retry delays do not change the durable cadence or run identity.
func (scheduler *Scheduler) Run(ctx context.Context) error {
	return scheduler.run(ctx, waitForFailureRetry)
}

func (scheduler *Scheduler) run(ctx context.Context, wait func(context.Context, time.Duration) bool) error {
	if ctx == nil || wait == nil {
		return ErrUnavailable
	}
	consecutiveStoreFailures := 0
	// A connection outage can outlast the normal failure budget. Poll
	// at the capped interval until the database returns or the lease ends.
	shouldRetryStore := func(err error) bool {
		if consecutiveStoreFailures < maximumConsecutiveFailures {
			consecutiveStoreFailures++
			return true
		}
		return errors.Is(err, errDatabaseOffline)
	}
	type retryState struct {
		failures int
		until    time.Time
	}
	retries := make(map[Domain]retryState)
	// The live schedules are read at most once per liveRecheck, however often
	// the loop turns: a due job leased elsewhere turns it without waiting.
	var recheckAt time.Time
	for {
		if ctx.Err() != nil {
			return nil
		}
		if !time.Now().Before(recheckAt) {
			if err := scheduler.rescheduleLive(ctx, recheckAt.IsZero()); err != nil && ctx.Err() == nil {
				if !shouldRetryStore(err) {
					return err
				}
				if !wait(ctx, maintenanceFailureBackoff(consecutiveStoreFailures)) {
					return nil
				}
				continue
			}
			recheckAt = time.Now().Add(scheduler.liveRecheck)
		}
		now := time.Now()
		completed, failed, err := scheduler.runPass(ctx, func(domain Domain) bool {
			return now.Before(retries[domain].until)
		})
		for _, domain := range failed {
			state := retries[domain]
			if state.failures < 63 {
				state.failures++
			}
			state.until = time.Now().Add(taskFailureBackoff(scheduler.failureBackoffBase, scheduler.currentSchedule(ctx, domain).Cadence, state.failures))
			retries[domain] = state
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !shouldRetryStore(err) {
				return err
			}
			if !wait(ctx, maintenanceFailureBackoff(consecutiveStoreFailures)) {
				return nil
			}
			continue
		}
		if completed != "" {
			delete(retries, completed)
			consecutiveStoreFailures = 0
			continue
		}
		excluded := make([]string, 0, len(retries))
		var retryAt time.Time
		now = time.Now()
		for domain, state := range retries {
			if now.Before(state.until) {
				excluded = append(excluded, string(domain))
				if retryAt.IsZero() || state.until.Before(retryAt) {
					retryAt = state.until
				}
			}
		}
		wakeAt, databaseNow, err := scheduler.wake(ctx, excluded)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			obs.StartWorkerTick(ctx, obs.WorkerMaintenanceScheduler).Failed(obs.WorkerCauseStorageUnavailable)
			if !shouldRetryStore(err) {
				return err
			}
			if !wait(ctx, maintenanceFailureBackoff(consecutiveStoreFailures)) {
				return nil
			}
			continue
		}
		consecutiveStoreFailures = 0
		var delay time.Duration
		if !wakeAt.IsZero() {
			delay = wakeAt.Sub(databaseNow)
		}
		if !retryAt.IsZero() && (wakeAt.IsZero() || time.Until(retryAt) < delay) {
			delay = time.Until(retryAt)
		}
		if scheduler.live != nil {
			delay = min(delay, time.Until(recheckAt))
		}
		if delay <= 0 {
			continue
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil
		case <-timer.C:
		}
	}
}

// Maintenance work is idempotent by contract. A recorded task failure has
// already released its lease, so it can keep retrying. Store failures that
// prevent claim, release, renewal, or wake are bounded for supervision.
func maintenanceFailureBackoff(consecutiveFailures int) time.Duration {
	if consecutiveFailures <= 1 {
		return initialFailureBackoff
	}
	if consecutiveFailures > maximumConsecutiveFailures {
		consecutiveFailures = maximumConsecutiveFailures
	}
	return initialFailureBackoff << (consecutiveFailures - 1)
}

// taskFailureBackoff doubles without overflowing and never exceeds cadence.
func taskFailureBackoff(base, cadence time.Duration, failures int) time.Duration {
	if base >= cadence {
		return cadence
	}
	for i := 1; i < failures; i++ {
		if base >= cadence-base {
			return cadence
		}
		base *= 2
	}
	return base
}

func waitForFailureRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// wake reads the next durable wake time. Tests replace wakeOverride to reach
// the store-failure branch of run, which a real database cannot be made to
// take after a successful claim pass; production never sets it.
func (scheduler *Scheduler) wake(ctx context.Context, excluded []string) (time.Time, time.Time, error) {
	if scheduler.wakeOverride != nil {
		return scheduler.wakeOverride(ctx)
	}
	return scheduler.nextWakeExcluding(ctx, excluded)
}

func (scheduler *Scheduler) nextWakeExcluding(ctx context.Context, excluded []string) (time.Time, time.Time, error) {
	if excluded == nil {
		excluded = []string{}
	}
	var wakeAt pgtype.Timestamptz
	var databaseNow time.Time
	err := scheduler.pool.QueryRow(ctx, `SELECT clock_timestamp(), min(
    CASE
        WHEN lease_expires_at IS NULL THEN next_due_at
        WHEN lease_expires_at < next_due_at THEN lease_expires_at
        ELSE next_due_at
	END
) FROM maintenance_domain_cursors WHERE NOT (domain = ANY($1::text[]))`, excluded).Scan(&databaseNow, &wakeAt)
	if err != nil {
		return time.Time{}, time.Time{}, storeFailure(err)
	}
	return wakeAt.Time, databaseNow, nil
}

func (scheduler *Scheduler) claim(ctx context.Context, domain Domain, task Task) (uuid.UUID, bool, error) {
	var runID uuid.UUID
	claimed := false
	initialCadence := scheduler.schedules[domain].Cadence
	insertCursor := domain != DomainQuota || scheduler.live == nil
	cursorMissing := false
	claim := func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if insertCursor {
			if _, err := tx.Exec(ctx, `INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at)
VALUES ($1, $2, $3) ON CONFLICT (domain) DO NOTHING`, string(domain), now, now.Add(initialCadence)); err != nil {
				return ErrUnavailable
			}
		}
		var nextDue time.Time
		var currentRun, leaseOwner pgtype.UUID
		var leaseExpires pgtype.Timestamptz
		if err := tx.QueryRow(ctx, `SELECT next_due_at, run_id, lease_owner, lease_expires_at
FROM maintenance_domain_cursors WHERE domain = $1 FOR UPDATE`, string(domain)).Scan(&nextDue, &currentRun, &leaseOwner, &leaseExpires); err != nil {
			if !insertCursor && errors.Is(err, pgx.ErrNoRows) {
				cursorMissing = true
				return nil
			}
			return ErrUnavailable
		}
		if (leaseExpires.Valid && now.Before(leaseExpires.Time)) || now.Before(nextDue) {
			return nil
		}
		if currentRun.Valid {
			runID = uuid.UUID(currentRun.Bytes)
			if leaseOwner.Valid && leaseExpires.Valid {
				if _, err := tx.Exec(ctx, `UPDATE maintenance_domain_runs
SET last_failure_class = $2, last_failed_at = $3
WHERE run_id = $1`, pgconv.UUID(runID), string(failureInterrupted), now); err != nil {
					return ErrUnavailable
				}
			}
		} else {
			runID = uuid.New()
			if _, err := tx.Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at)
VALUES ($1, $2, $3)`, pgconv.UUID(runID), string(domain), nextDue); err != nil {
				return ErrUnavailable
			}
		}
		if binding, ok := task.(claimBindingTask); ok {
			if err := binding.BindClaim(ctx, tx, runID.String()); err != nil {
				return ErrUnavailable
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE maintenance_domain_cursors
SET run_id = $2, lease_owner = $3, lease_expires_at = $4
WHERE domain = $1`, string(domain), pgconv.UUID(runID), pgconv.UUID(scheduler.owner), pgconv.Timestamptz(now.Add(scheduler.lease).UTC())); err != nil {
			return ErrUnavailable
		}
		claimed = true
		return nil
	}
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionMaintenanceSchedulerClaim)
	err := store.WithTx(txCtx, scheduler.pool, pgx.TxOptions{}, claim)
	if err == nil && cursorMissing {
		// The settings read can use the same pool. Do it outside the claim
		// transaction and only for first use, not on every turn of the loop.
		// If another scheduler creates the cursor first, its deadline stands.
		initialCadence = scheduler.currentSchedule(ctx, domain).Cadence
		insertCursor = true
		err = store.WithTx(txCtx, scheduler.pool, pgx.TxOptions{}, claim)
	}
	if err != nil {
		return uuid.Nil, false, storeFailure(err)
	}
	return runID, claimed, nil
}

func (scheduler *Scheduler) runClaimedTask(ctx context.Context, domain Domain, runID uuid.UUID, task Task) (error, error) {
	taskCtx, cancelTask := context.WithCancel(ctx)
	renewalCtx, stopRenewal := context.WithCancel(ctx)
	renewalDone := make(chan error, 1)
	go func() {
		renewalDone <- scheduler.renewClaimUntilDone(renewalCtx, domain, runID, cancelTask)
	}()

	taskErr := task.Run(taskCtx, runID.String(), scheduler.currentSchedule(ctx, domain).BatchSize)
	var finalRenewalErr error
	if taskErr == nil {
		finalRenewalErr = scheduler.renewClaim(ctx, domain, runID)
	}
	stopRenewal()
	renewalErr := <-renewalDone
	cancelTask()
	if renewalErr != nil {
		return taskErr, renewalErr
	}
	if finalRenewalErr != nil {
		return taskErr, finalRenewalErr
	}
	return taskErr, nil
}

func (scheduler *Scheduler) renewClaimUntilDone(ctx context.Context, domain Domain, runID uuid.UUID, cancelTask context.CancelFunc) error {
	interval := scheduler.lease / 2
	if interval <= 0 {
		interval = scheduler.lease
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := scheduler.renewClaim(ctx, domain, runID); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				cancelTask()
				return err
			}
		}
	}
}

func (scheduler *Scheduler) renewClaim(ctx context.Context, domain Domain, runID uuid.UUID) error {
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionMaintenanceSchedulerRenewLease)
	err := store.WithTx(txCtx, scheduler.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var currentRun, leaseOwner pgtype.UUID
		var leaseExpires pgtype.Timestamptz
		if err := tx.QueryRow(ctx, `SELECT run_id, lease_owner, lease_expires_at
FROM maintenance_domain_cursors WHERE domain = $1 FOR UPDATE`, string(domain)).Scan(&currentRun, &leaseOwner, &leaseExpires); err != nil {
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || !currentRun.Valid || !leaseOwner.Valid || !leaseExpires.Valid ||
			uuid.UUID(currentRun.Bytes) != runID || uuid.UUID(leaseOwner.Bytes) != scheduler.owner || !now.Before(leaseExpires.Time) {
			return ErrUnavailable
		}
		command, err := tx.Exec(ctx, `UPDATE maintenance_domain_cursors
SET lease_expires_at = $4
WHERE domain = $1 AND run_id = $2 AND lease_owner = $3`, string(domain), pgconv.UUID(runID), pgconv.UUID(scheduler.owner), pgconv.Timestamptz(now.Add(scheduler.lease).UTC()))
		if err != nil || command.RowsAffected() != 1 {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (scheduler *Scheduler) complete(ctx context.Context, domain Domain, runID uuid.UUID, schedule Schedule) error {
	if !validSchedule(schedule) || schedule.Domain != domain {
		return ErrUnavailable
	}
	return scheduler.updateClaim(ctx, domain, runID, true, schedule)
}

func (scheduler *Scheduler) recordFailureAndRelease(
	ctx context.Context,
	domain Domain,
	runID uuid.UUID,
	failure failureClass,
) error {
	releaseCtx, cancelRelease := context.WithTimeout(context.WithoutCancel(ctx), scheduler.lease)
	defer cancelRelease()
	txCtx := obs.WithTransactionOperation(releaseCtx, obs.TransactionMaintenanceSchedulerReleaseFailed)
	return store.WithTx(txCtx, scheduler.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var currentRun, leaseOwner pgtype.UUID
		if err := tx.QueryRow(releaseCtx, `SELECT run_id, lease_owner
FROM maintenance_domain_cursors WHERE domain = $1 FOR UPDATE`, string(domain)).Scan(&currentRun, &leaseOwner); err != nil {
			return ErrUnavailable
		}
		if !currentRun.Valid || !leaseOwner.Valid || uuid.UUID(currentRun.Bytes) != runID || uuid.UUID(leaseOwner.Bytes) != scheduler.owner {
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(releaseCtx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(releaseCtx, `UPDATE maintenance_domain_runs
SET last_failure_class = $2, last_failed_at = $3 WHERE run_id = $1`, pgconv.UUID(runID), string(failure), now); err != nil {
			return ErrUnavailable
		}
		command, err := tx.Exec(releaseCtx, `UPDATE maintenance_domain_cursors
SET lease_owner = NULL, lease_expires_at = NULL
WHERE domain = $1 AND run_id = $2 AND lease_owner = $3`, string(domain), pgconv.UUID(runID), pgconv.UUID(scheduler.owner))
		if err != nil || command.RowsAffected() != 1 {
			return ErrUnavailable
		}
		return nil
	})
}

func (scheduler *Scheduler) updateClaim(ctx context.Context, domain Domain, runID uuid.UUID, completed bool, schedule Schedule) error {
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionMaintenanceSchedulerUpdateClaim)
	err := store.WithTx(txCtx, scheduler.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if completed {
			var currentRun, leaseOwner pgtype.UUID
			var leaseExpires pgtype.Timestamptz
			if err := tx.QueryRow(ctx, `SELECT run_id, lease_owner, lease_expires_at
FROM maintenance_domain_cursors WHERE domain = $1 FOR UPDATE`, string(domain)).Scan(&currentRun, &leaseOwner, &leaseExpires); err != nil {
				return ErrUnavailable
			}
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil || !currentRun.Valid || !leaseOwner.Valid || !leaseExpires.Valid || uuid.UUID(currentRun.Bytes) != runID ||
				uuid.UUID(leaseOwner.Bytes) != scheduler.owner || !now.Before(leaseExpires.Time) {
				return ErrUnavailable
			}
			command, err := tx.Exec(ctx, `UPDATE maintenance_domain_runs
	SET completed_at = $2 WHERE run_id = $1 AND completed_at IS NULL`, pgconv.UUID(runID), now)
			if err != nil {
				return ErrUnavailable
			}
			if command.RowsAffected() != 1 {
				return ErrUnavailable
			}
			if domain == DomainRetention {
				// Only retire receipts when the new run and its health evidence
				// commit together. Predecessor upgrade tests also run this scheduler.
				var present bool
				if err := tx.QueryRow(ctx, `SELECT to_regprocedure('public.prune_maintenance_receipts()') IS NOT NULL`).Scan(&present); err != nil {
					return ErrUnavailable
				}
				if present {
					if _, err := tx.Exec(ctx, `SELECT public.prune_maintenance_receipts()`); err != nil {
						return ErrUnavailable
					}
				}
			}
			nextDue := now.Add(schedule.Cadence)
			// A full transient batch asks for another pass. Release the lease
			// and let the scheduler visit other due domains before reclaiming.
			// Equality with completed_at survives a restart or a live schedule
			// refresh. The first short batch resumes the configured cadence.
			if domain == DomainTransient {
				var more bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM maintenance_domain_runs r JOIN retention_maintenance_receipts m USING (run_id)
 WHERE r.run_id=$1 AND m.retention_class='transient-auth-device-state'
 AND m.affected_count >= r.transient_batch_size
)`, pgconv.UUID(runID)).Scan(&more); err != nil {
					return ErrUnavailable
				}
				if more {
					nextDue = now
				}
			}
			command, err = tx.Exec(ctx, `UPDATE maintenance_domain_cursors
SET next_due_at = $4, overdue_at = $5, run_id = NULL, lease_owner = NULL, lease_expires_at = NULL
WHERE domain = $1 AND run_id = $2 AND lease_owner = $3`, string(domain), pgconv.UUID(runID), pgconv.UUID(scheduler.owner), nextDue, nextDue.Add(schedule.Cadence))
			if err != nil || command.RowsAffected() != 1 {
				return ErrUnavailable
			}
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE maintenance_domain_cursors
SET lease_owner = NULL, lease_expires_at = NULL
WHERE domain = $1 AND run_id = $2 AND lease_owner = $3`, string(domain), pgconv.UUID(runID), pgconv.UUID(scheduler.owner))
		if err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func validDomain(domain Domain) bool {
	return domain == DomainRetention || domain == DomainTransient || domain == DomainInvitation || domain == DomainQuota || domain == DomainExternalDeviceMetadata || domain == DomainFleetTrends
}

func validSchedule(schedule Schedule) bool {
	return validDomain(schedule.Domain) && schedule.Cadence > 0 && schedule.BatchSize > 0
}
