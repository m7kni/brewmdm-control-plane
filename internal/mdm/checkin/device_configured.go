package checkin

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

// deviceConfiguredRequestType is the command that releases a device waiting
// in Setup Assistant. The organisation's ADE profile sets
// await_device_configured, so an ADE device stays at Remote Management until
// the server sends it (BMC-0133.09).
const deviceConfiguredRequestType = mdmboundary.DeviceConfiguredRequestType

// deviceConfiguredTTL matches the generic command lifetime
// (command.DefaultCommandTTL).
const deviceConfiguredTTL = 7 * 24 * time.Hour

// tokenUpdateAwaitingConfiguration reports whether the signed TokenUpdate says
// the device is waiting in Setup Assistant for DeviceConfigured. Absent, false
// or unreadable is not awaiting.
func tokenUpdateAwaitingConfiguration(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	var fields struct {
		AwaitingConfiguration *bool `plist:"AwaitingConfiguration"`
	}
	if err := plist.Unmarshal(raw, &fields); err != nil {
		return false
	}
	return fields.AwaitingConfiguration != nil && *fields.AwaitingConfiguration
}

// releasePolicy says whether the TokenUpdate producer may queue
// DeviceConfigured. The zero value is the automatic release.
type releasePolicy uint8

const (
	// releaseAutomatically queues DeviceConfigured from the TokenUpdate that
	// reports the Mac awaiting configuration.
	releaseAutomatically releasePolicy = iota
	// holdForOwnerRelease leaves the Mac at Setup Assistant until the Owner
	// release sends DeviceConfigured (the mdm.ade.automaticRelease runtime
	// setting is off).
	holdForOwnerRelease
	// releaseAfterProfiles queues DeviceConfigured once every configuration
	// profile assigned to the enrolment is acknowledged or refused, or the
	// hold bound has passed (#279).
	releaseAfterProfiles
	// releaseAfterComposedProfiles is releaseAfterProfiles for a process whose
	// layer composer runs: the assigned set is complete only after the composer
	// has evaluated the enrolment.
	releaseAfterComposedProfiles
	// Ordinary release is manual, but migration readiness still uses layers.
	holdForOwnerReleaseComposed
)

func (policy releasePolicy) holdsForProfiles() bool {
	return policy == releaseAfterProfiles || policy == releaseAfterComposedProfiles
}

// WithAutomaticRelease sets whether an ADE Mac awaiting configuration is
// released automatically by its TokenUpdate (the default). When false the
// TokenUpdate still records the Setup Assistant state, which the Owner release
// and the console read, and queues nothing; the dedupe and re-arm rules are
// untouched. It applies to the whole process and to the ADE device channel
// only, because that is the one channel the producer serves.
func (service *PostgresService) WithAutomaticRelease(enabled bool) {
	service.releasePolicy = releaseAutomatically
	if !enabled {
		service.releasePolicy = holdForOwnerRelease
	}
}

// WithAutomaticReleaseSource makes the automatic release follow a runtime
// setting read at each TokenUpdate and each held-release re-evaluation, so an
// Owner's change applies without a restart. While source answers false the
// release behaves as WithAutomaticRelease(false); while it answers true the
// policy set by WithAutomaticRelease and WithProfileHold applies.
//
// The source reads through tx, the caller's transaction, so the read never
// takes a second pool connection while one is held.
func (service *PostgresService) WithAutomaticReleaseSource(source func(context.Context, pgx.Tx) bool) {
	service.automaticReleaseSource = source
}

// currentReleasePolicy is the release policy for one TokenUpdate or poll.
func (service *PostgresService) currentReleasePolicy(ctx context.Context, tx pgx.Tx) releasePolicy {
	if service.automaticReleaseSource != nil && service.releasePolicy != holdForOwnerRelease && !service.automaticReleaseSource(ctx, tx) {
		if service.releasePolicy == releaseAfterComposedProfiles {
			return holdForOwnerReleaseComposed
		}
		return holdForOwnerRelease
	}
	return service.releasePolicy
}

// WithProfileHold makes the automatic release wait for the enrolment's assigned
// configuration profiles (#279). Call it after WithAutomaticRelease; it leaves
// the Owner-release switch untouched. layered says the process runs the layer
// composer, so an enrolment it has not evaluated yet has an incomplete set.
func (service *PostgresService) WithProfileHold(layered bool) {
	if service.releasePolicy == holdForOwnerRelease {
		return
	}
	service.releasePolicy = releaseAfterProfiles
	if layered {
		service.releasePolicy = releaseAfterComposedProfiles
	}
}

// queueDeviceConfiguredTx is the one automatic DeviceConfigured producer. It
// runs inside the TokenUpdate transaction, after the enrolment row is written
// and any ADE activation has projected ade=true, so every setup command queued
// earlier in that transaction precedes it in the enrolment's queue.
//
// For the device channel of an enabled ADE enrolment it first records the
// TokenUpdate's AwaitingConfiguration (the Owner release and the console read
// it). When that is true it queues one DeviceConfigured. A non-ADE,
// user-channel, checked-out or not-awaiting enrolment never gets one. The
// queue is the record: a DeviceConfigured that is queued, in flight or
// acknowledged for the enrolment makes a replayed TokenUpdate a no-op. One
// that expired (parked) or that the device refused (failed) does not, so fresh
// signed awaiting-configuration evidence re-arms the release within the same
// enrolment epoch (BMC-0133.12), at most DeviceConfiguredAutomaticLimit
// entries per epoch. Every Authenticate clears the device channel's queue
// (ClearMDMQueueForAuthenticate), so a re-enrolment starts with none and is
// released again.
//
// Under holdForOwnerRelease the state is still recorded and nothing is queued,
// so the Owner release finds the Mac awaiting and no release held. An absent
// policy is the automatic release. Under a profile hold the release waits in
// releaseDeviceConfiguredTx and is re-evaluated by ReleaseHeldDeviceConfigured
// and HeldReleaseSweeper.
func queueDeviceConfiguredTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, deviceChannel bool, raw []byte, policy ...releasePolicy) (bool, error) {
	if !deviceChannel || enrolment == uuid.Nil {
		return false, nil
	}
	var eligible bool
	err := tx.QueryRow(ctx, `
		SELECT e.ade AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
		FROM mdm_enrolments e
		WHERE e.id=$1`, enrolment).Scan(&eligible)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || !eligible {
		return false, err
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return false, err
	}
	awaiting := tokenUpdateAwaitingConfiguration(raw)
	if err = mdmboundary.RecordSetupAssistantState(ctx, tx, enrolment, awaiting, now); err != nil {
		return false, err
	}
	if !awaiting {
		return false, nil
	}
	rule := releaseAutomatically
	if len(policy) > 0 {
		rule = policy[0]
	}
	return releaseDeviceConfiguredTx(ctx, tx, enrolment, rule, now)
}

// releaseDeviceConfiguredTx queues DeviceConfigured for an eligible enrolment
// that is awaiting configuration, unless the policy or the queue says not to.
// The caller holds the enrolment row lock.
func releaseDeviceConfiguredTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, policy releasePolicy, now time.Time) (bool, error) {
	generation, decided, err := mdmboundary.CurrentMigrationRelease(ctx, tx, enrolment)
	if err != nil || decided {
		return false, err
	}
	if generation != uuid.Nil {
		return releaseManagedMigration(ctx, tx, enrolment, generation, now)
	}
	if policy == holdForOwnerRelease || policy == holdForOwnerReleaseComposed {
		return false, nil
	}
	existing, err := mdmboundary.ReadDeviceConfiguredQueue(ctx, tx, enrolment)
	if err != nil || existing.Held || existing.Entries >= mdmboundary.DeviceConfiguredAutomaticLimit {
		return false, err
	}
	if policy.holdsForProfiles() {
		hold, err := mdmboundary.ReadDeviceConfiguredHold(ctx, tx, enrolment, policy == releaseAfterComposedProfiles)
		if err != nil || !hold.Active {
			return false, err
		}
		locking, err := activationLockPending(ctx, tx, enrolment)
		if err != nil {
			return false, err
		}
		if (locking || !hold.Settled()) && now.Before(hold.StartedAt.Add(mdmboundary.DeviceConfiguredHoldBound)) {
			return false, nil
		}
		if !hold.Settled() {
			entry, err := audit.NewMDMADEReleaseTimedOut(audit.Server(), enrolment, hold.StartedAt, hold.UnmetProfiles, hold.CompositionPending || hold.GroupEvaluationPending, now.UTC())
			if err != nil {
				return false, err
			}
			if err = audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
				return false, err
			}
		}
	}
	_, err = enqueueDeviceConfiguredTx(ctx, tx, enrolment, now)
	return err == nil, err
}

// enqueueDeviceConfiguredTx is the shared queue writer. Only the caller's
// release policy chooses whether this may create a new command.
func enqueueDeviceConfiguredTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time) (uuid.UUID, error) {
	// ADE is never User Enrollment; the shared refusal keeps that explicit.
	if err := userenrollment.RefuseCommand(ctx, tx, enrolment, deviceConfiguredRequestType); err != nil {
		return uuid.Nil, err
	}
	commandUUID := uuid.New()
	body, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": map[string]any{"RequestType": deviceConfiguredRequestType}})
	if err != nil {
		return uuid.Nil, err
	}
	queries := mdmdb.New(tx)
	id := pgtype.UUID{Bytes: enrolment, Valid: true}
	if _, err = queries.LockMDMEnrolmentQueuePosition(ctx, id); err != nil {
		return uuid.Nil, err
	}
	position, err := queries.NextMDMQueuePosition(ctx, id)
	if err != nil {
		return uuid.Nil, err
	}
	commandID := uuid.New()
	if err = commandorigin.Insert(ctx, tx, commandorigin.Automatic("setup release"), commandID, commandUUID.String(), deviceConfiguredRequestType, body, now.Add(deviceConfiguredTTL)); err != nil {
		return uuid.Nil, err
	}
	if err = queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: pgconv.UUID(uuid.New()), EnrolmentID: id, CommandID: pgconv.UUID(commandID), QueuePosition: int64(position)}); err != nil {
		return uuid.Nil, err
	}
	if err = mdmboundary.CloseActivationLockHold(ctx, tx, enrolment); err != nil {
		return uuid.Nil, err
	}
	return commandUUID, nil
}

// ReleaseHeldDeviceConfigured re-evaluates a profile hold inside the command
// poll transaction, after that poll's result has been observed, so the command
// that settles the last profile is answered with DeviceConfigured. Its
// signature is the command queue's poll guard.
func (service *PostgresService) ReleaseHeldDeviceConfigured(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, _ bool) error {
	if service == nil {
		return nil
	}
	policy := service.currentReleasePolicy(ctx, tx)
	if policy == releaseAutomatically {
		// Ordinary automatic release is only produced by TokenUpdate.
		policy = holdForOwnerRelease
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	_, err := releaseHeldDeviceConfiguredTx(ctx, tx, enrolment, policy)
	return err
}

func releaseHeldDeviceConfiguredTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, policy releasePolicy) (bool, error) {
	var eligible bool
	var now time.Time
	err := tx.QueryRow(ctx, `
		SELECT e.ade AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device', clock_timestamp()
		FROM mdm_enrolments e
		WHERE e.id=$1`, enrolment).Scan(&eligible, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || !eligible {
		return false, err
	}
	return releaseDeviceConfiguredTx(ctx, tx, enrolment, policy, now)
}

// heldReleaseSweepLimit is the page size of one sweep query; an internal
// schedule, not a protocol bound.
const heldReleaseSweepLimit = 256

// HeldReleaseSweeper re-evaluates held releases from the profile reconcile
// tick. A device that answered Idle stops polling until it is pushed, so a
// hold that settles or times out with nothing in flight needs this: the queued
// DeviceConfigured is what schedules the push.
type HeldReleaseSweeper struct {
	retries mdmboundary.EnrolmentRetries
	pool    *pgxpool.Pool
	policy  releasePolicy
	enabled func(context.Context) bool
	// promptGroupEvaluation is set by WithGroupEvaluationPrompt.
	promptGroupEvaluation func()
}

// WithGroupEvaluationPrompt sets what a sweep calls, once, when it leaves an
// enrolment held only until the group rules have been evaluated over it. The
// rules otherwise run on a schedule, and a device should not wait at Setup
// Assistant for the next tick. prompt must not block.
func (sweeper *HeldReleaseSweeper) WithGroupEvaluationPrompt(prompt func()) *HeldReleaseSweeper {
	if sweeper != nil {
		sweeper.promptGroupEvaluation = prompt
	}
	return sweeper
}

// WithEnabledSource controls ordinary automatic release, not the independent
// managed migration hold and timeout.
func (sweeper *HeldReleaseSweeper) WithEnabledSource(enabled func(context.Context) bool) *HeldReleaseSweeper {
	if sweeper != nil {
		sweeper.enabled = enabled
	}
	return sweeper
}

// NewHeldReleaseSweeper returns nil, a no-op, when the automatic release is off.
func NewHeldReleaseSweeper(pool *pgxpool.Pool, automaticRelease, layered bool) *HeldReleaseSweeper {
	if pool == nil || !automaticRelease {
		return nil
	}
	policy := releaseAfterProfiles
	if layered {
		policy = releaseAfterComposedProfiles
	}
	return &HeldReleaseSweeper{pool: pool, policy: policy}
}

// Sweep releases every held enrolment that is settled or past its bound and
// repairs witnessed wake loss after the ordinary cutoff or a committed migration
// timeout. One enrolment's failure does not stop the others.
func (sweeper *HeldReleaseSweeper) Sweep(ctx context.Context) error {
	if sweeper == nil {
		return nil
	}
	sweeper.retries.Advance(true)
	awaitingRules := false
	err := sweepHeldReleases(ctx, heldReleaseSweepLimit, sweeper.candidates, func(ctx context.Context, candidate heldReleaseCandidate) error {
		if !sweeper.retries.Ready(candidate.enrolment) {
			return nil
		}
		waiting, err := sweeper.release(ctx, candidate)
		sweeper.retries.Record(candidate.enrolment, err != nil)
		awaitingRules = awaitingRules || waiting
		return err
	})
	if awaitingRules && sweeper.promptGroupEvaluation != nil {
		sweeper.promptGroupEvaluation()
	}
	return err
}

// heldReleaseCandidate is one awaiting enrolment positioned by the sweep
// order. A nonzero repair hint is for an existing release, not a new one.
type heldReleaseCandidate struct {
	enrolment uuid.UUID
	startedAt time.Time
	repair    command.ADEReleaseWake
}

// sweepHeldReleases walks every candidate a page at a time, in sweep order, so
// a run of enrolments that stay held (profiles unmet, inside the bound) cannot
// keep a later settled enrolment out of the sweep. A page that fails to load
// ends the sweep; one enrolment's release failure does not stop the others.
func sweepHeldReleases(ctx context.Context, limit int, page func(ctx context.Context, after *heldReleaseCandidate, limit int) ([]heldReleaseCandidate, error), release func(ctx context.Context, candidate heldReleaseCandidate) error) error {
	var failures []error
	var after *heldReleaseCandidate
	for {
		batch, err := page(ctx, after, limit)
		if err != nil {
			return errors.Join(append(failures, err)...)
		}
		for _, candidate := range batch {
			if err := release(ctx, candidate); err != nil {
				failures = append(failures, err)
			}
		}
		if len(batch) < limit {
			return mdmboundary.TargetFailures(errors.Join(failures...))
		}
		last := batch[len(batch)-1]
		after = &last
	}
}

// candidates lists one page of awaiting enrolments after the cursor, oldest
// hold first.
func (sweeper *HeldReleaseSweeper) candidates(ctx context.Context, after *heldReleaseCandidate, limit int) ([]heldReleaseCandidate, error) {
	var afterStarted *time.Time
	afterID := uuid.Nil
	if after != nil {
		afterStarted, afterID = &after.startedAt, after.enrolment
	}
	ordinary := sweeper.enabled == nil || sweeper.enabled(ctx)
	rows, err := sweeper.pool.Query(ctx, `
		SELECT s.enrolment_id, s.hold_started_at, repair.queue_id, repair.authentication_generation
		FROM mdm_setup_assistant_states s
		JOIN mdm_enrolments e ON e.id=s.enrolment_id
		JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
		LEFT JOIN mdm_ade_managed_migrations m ON m.enrolment_id=e.id AND m.authentication_generation=d.authentication_generation
		LEFT JOIN LATERAL (
			SELECT r.queue_id,r.authentication_generation
			FROM mdm_ade_release_wake_repairs r
			JOIN mdm_enrolment_queue q ON q.id=r.queue_id
			JOIN mdm_commands c ON c.id=q.command_id
			WHERE q.enrolment_id=e.id AND q.state='queued' AND q.attempts=0 AND c.request_type=$2
			  AND c.expires_at>statement_timestamp() AND NOT r.spent
			  AND r.authentication_generation=d.authentication_generation
			  AND ((m.enrolment_id IS NULL AND s.hold_started_at <= statement_timestamp()-$6::interval)
			    OR (`+command.ADEMigrationTimeoutReleaseSQL+`))
			  AND NOT EXISTS (SELECT 1 FROM mdm_push_dispatch w WHERE w.enrolment_id=e.id)
			ORDER BY q.queue_position LIMIT 1
		) repair ON true
		WHERE s.awaiting_configuration AND s.hold_started_at IS NOT NULL
		  AND s.hold_authentication_generation IS NOT DISTINCT FROM d.authentication_generation
		  AND e.ade AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
		  AND ((m.enrolment_id IS NOT NULL AND (m.released_at IS NULL OR repair.queue_id IS NOT NULL))
		    OR ($7 AND m.enrolment_id IS NULL AND (repair.queue_id IS NOT NULL OR
		         (SELECT NOT COALESCE(bool_or(q.state IN ('queued','in_flight','acknowledged')), false) AND count(*) < $1
		          FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
		          WHERE q.enrolment_id=s.enrolment_id AND c.request_type=$2))))
		  AND ($4::timestamptz IS NULL OR (s.hold_started_at, s.enrolment_id) > ($4::timestamptz, $5::uuid))
		ORDER BY s.hold_started_at, s.enrolment_id
		LIMIT $3`, mdmboundary.DeviceConfiguredAutomaticLimit, deviceConfiguredRequestType, limit, afterStarted, afterID,
		pgtype.Interval{Microseconds: mdmboundary.DeviceConfiguredHoldBound.Microseconds(), Valid: true}, ordinary)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (heldReleaseCandidate, error) {
		var candidate heldReleaseCandidate
		var queueID, generation pgtype.UUID
		err := row.Scan(&candidate.enrolment, &candidate.startedAt, &queueID, &generation)
		if queueID.Valid && generation.Valid {
			candidate.repair = command.ADEReleaseWake{QueueID: queueID.Bytes, Generation: generation.Bytes}
		}
		return candidate, err
	})
}

func (sweeper *HeldReleaseSweeper) releaseOne(ctx context.Context, candidate heldReleaseCandidate) error {
	_, err := sweeper.release(ctx, candidate)
	return err
}

// release decides one candidate. Its first result reports an enrolment left
// held only until the group rules have been evaluated over it.
func (sweeper *HeldReleaseSweeper) release(ctx context.Context, candidate heldReleaseCandidate) (bool, error) {
	enrolment := candidate.enrolment
	policy := sweeper.policy
	if sweeper.enabled != nil && !sweeper.enabled(ctx) {
		policy = holdForOwnerRelease
		if sweeper.policy == releaseAfterComposedProfiles {
			policy = holdForOwnerReleaseComposed
		}
	}
	// Effective assignments and status observed after the enrolment lock
	// must not come from a snapshot opened before a competing writer.
	tx, err := sweeper.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if err != nil {
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) || errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	awaitingRules := false
	if candidate.repair.QueueID != uuid.Nil {
		if !policy.holdsForProfiles() {
			generation, _, err := mdmboundary.CurrentMigrationRelease(ctx, tx, enrolment)
			if err != nil || generation == uuid.Nil {
				return false, err
			}
		}
		if err = command.RepairADEReleaseWake(ctx, tx, scope, enrolment, candidate.repair); err != nil {
			return false, err
		}
	} else {
		released, err := releaseHeldDeviceConfiguredTx(ctx, tx, enrolment, policy)
		if err != nil {
			return false, err
		}
		if !released {
			if awaitingRules, err = heldAwaitingGroupRules(ctx, tx, enrolment, policy); err != nil {
				return false, err
			}
		}
	}
	return awaitingRules, tx.Commit(ctx)
}

// heldAwaitingGroupRules reports that the composer has evaluated a held
// enrolment and some group rule has not been evaluated over it since. Only
// then does an early rule evaluation shorten the hold. An ordinary hold waits
// for the rules only where the layer composer runs.
func heldAwaitingGroupRules(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, policy releasePolicy) (bool, error) {
	var since time.Time
	var migrating bool
	err := tx.QueryRow(ctx, `
		SELECT COALESCE(m.activated_at,s.hold_started_at),m.enrolment_id IS NOT NULL
		FROM mdm_setup_assistant_states s
		JOIN mdm_enrolments e ON e.id=s.enrolment_id
		JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
		LEFT JOIN mdm_ade_managed_migrations m ON m.enrolment_id=e.id
			AND m.authentication_generation=d.authentication_generation AND m.released_at IS NULL
		WHERE s.enrolment_id=$1 AND s.awaiting_configuration AND s.hold_started_at IS NOT NULL
		  AND s.hold_authentication_generation IS NOT DISTINCT FROM d.authentication_generation`, enrolment).Scan(&since, &migrating)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || (!migrating && policy != releaseAfterComposedProfiles) {
		return false, err
	}
	membership, err := mdmboundary.ReadHeldGroupEvaluation(ctx, tx, enrolment, since)
	return err == nil && membership.Composed && !membership.RulesEvaluated, err
}
