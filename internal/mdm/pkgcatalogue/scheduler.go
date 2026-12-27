package pkgcatalogue

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cataloguewake"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// AssignmentSweep visits standing assignments without any requester identity.
// The cursor is a work bookmark, not an entitlement or a copy of an assignment.
type AssignmentSweep struct {
	catalogue *Service
	producer  *appinstall.ScheduledCatalogueProducer
	limits    Limits
}

// NewAssignmentSweep creates the daemon's worker from the same catalogue used
// by the console and device paths. A deployment without MDM passes nil.
func NewAssignmentSweep(catalogue *Service) (*AssignmentSweep, error) {
	if catalogue == nil {
		return &AssignmentSweep{}, nil
	}
	limits, err := LimitsV1()
	if err != nil {
		return nil, err
	}
	origin := ""
	if catalogue.hosted != nil {
		origin = catalogue.packageOrigin
	}
	producer, err := appinstall.NewScheduledCatalogueProducer(catalogue.apps, origin)
	if err != nil {
		return nil, err
	}
	return &AssignmentSweep{catalogue: catalogue, producer: producer, limits: limits}, nil
}

// Run is supervised with the other maintenance workers. A committed hint may
// bring forward an extra page; neither hints nor a dead listener reset the cursor.
func (worker *AssignmentSweep) Run(ctx context.Context) error {
	if worker.catalogue == nil {
		<-ctx.Done()
		return nil
	}
	ticker := time.NewTicker(worker.limits.SweepCadence)
	defer ticker.Stop()
	listenCtx, cancel := context.WithCancel(ctx)
	done, wake := make(chan struct{}), make(chan struct{}, 1)
	go func() {
		defer close(done)
		worker.listenForWake(listenCtx, wake)
	}()
	defer func() {
		cancel()
		<-done
	}()
	return worker.runPages(ctx, ticker.C, wake)
}

func (worker *AssignmentSweep) runPages(ctx context.Context, ticks <-chan time.Time, wake <-chan struct{}) error {
	ready := wake
	for ctx.Err() == nil {
		if err := worker.Tick(ctx); err != nil && ctx.Err() == nil {
			// Errors can contain SQL details. Keep identifiers and payloads out.
			obs.Logger(ctx).WarnContext(ctx, "standing catalogue sweep did not finish its tick")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticks:
			ready = wake
		case <-ready:
			ready = nil // A burst cannot exceed one extra bounded page per interval.
		}
	}
	return nil
}

func (worker *AssignmentSweep) listenForWake(ctx context.Context, wake chan<- struct{}) {
	for ctx.Err() == nil {
		worker.receiveWake(ctx, wake)
		if ctx.Err() != nil {
			return
		}
		obs.Logger(ctx).WarnContext(ctx, "standing catalogue wake listener unavailable; periodic sweep continues")
		timer := time.NewTimer(worker.limits.SweepCadence)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (worker *AssignmentSweep) receiveWake(ctx context.Context, wake chan<- struct{}) {
	setup, cancel := context.WithTimeout(ctx, worker.limits.SweepTargetBudget)
	defer cancel()
	lease, err := worker.catalogue.pool.Acquire(setup)
	if err != nil {
		return
	}
	conn := lease.Hijack() // A connection in LISTEN state must not re-enter the pool.
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.WithoutCancel(ctx), worker.limits.SweepTargetBudget)
		defer closeCancel()
		_ = conn.Close(closeCtx)
	}()
	if err := cataloguewake.Listen(setup, conn); err != nil {
		return
	}
	for ctx.Err() == nil {
		if _, err := conn.WaitForNotification(ctx); err != nil {
			return
		}
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

// Tick spends at most one configured page and one time budget. A running
// tick never starts the next round after reaching the current round's fence.
func (worker *AssignmentSweep) Tick(ctx context.Context) error {
	if worker.catalogue == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, worker.limits.SweepTickBudget)
	defer cancel()
	behind := errors.Join(worker.closeAbandonedSteps(ctx), worker.advanceMacRequests(ctx))
	for range worker.limits.ReconcileEnrolments {
		more, err := worker.step(ctx)
		if err != nil || !more {
			return errors.Join(behind, err)
		}
	}
	return behind
}

// closeAbandonedSteps ends the scripts whose assignments no longer cover their Mac.
// The round visits only covered Macs, so it would leave these open. It spends at most
// a quarter of a tick.
func (worker *AssignmentSweep) closeAbandonedSteps(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, worker.limits.SweepTickBudget/4)
	defer cancel()
	type target struct{ item, enrolment uuid.UUID }
	var found []target
	if err := worker.sweepTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT st.item_id,st.enrolment_id FROM mdm_package_catalogue_script_steps st
 JOIN managed_script_run_requests q ON q.id=st.request_id
 WHERE st.closed_at IS NULL AND st.mac_request_id IS NULL AND NOT (`+stepOwnedSQL+`)
 AND (q.completed_at IS NOT NULL OR q.expires_at<clock_timestamp() OR NOT EXISTS (SELECT 1 FROM script_work_documents d
  JOIN script_work_entries e ON e.document_id=d.id WHERE d.device_id=st.device_id AND e.entry_id=st.request_id))
 ORDER BY st.created_at,st.id LIMIT $1`, worker.limits.ReconcileEnrolments)
		if err != nil {
			return err
		}
		found, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (target, error) {
			var out target
			return out, row.Scan(&out.item, &out.enrolment)
		})
		return err
	}); err != nil {
		return err
	}
	var failures []error
	for _, next := range found {
		err := worker.sweepTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			// A retired Mac keeps its channel lock, and its step ends all the same.
			if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{next.enrolment}}); errors.Is(err, pgx.ErrNoRows) {
				return nil // The steps went with the enrolment.
			} else if err != nil && !errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
				return err
			}
			now, err := storepkg.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			return settleAssignmentStep(ctx, tx, next.item, next.enrolment, now)
		})
		if ctx.Err() != nil {
			break // The oldest are first in line at the next tick.
		}
		if err != nil && !deferrableSweepTarget(err) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

type sweepPair struct{ item, enrolment pgtype.UUID }

func (worker *AssignmentSweep) step(ctx context.Context) (bool, error) {
	var next sweepPair
	var advance mdmdb.AdvanceMDMCatalogueSweepCheckpointParams
	var targetErr error
	more := false
	err := worker.sweepTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q := mdmdb.New(tx)
		cursor, err := q.LockMDMCatalogueSweepCheckpoint(ctx)
		if err != nil {
			return err
		}
		if !cursor.RoundID.Valid {
			// Separate commit: a persistently locked first target cannot undo
			// the round's fence and prevent that target from being deferred.
			var upper sweepPair
			if err := tx.QueryRow(ctx, `SELECT (SELECT id FROM mdm_package_catalogue_items ORDER BY id DESC LIMIT 1),
 (SELECT id FROM mdm_enrolments ORDER BY id DESC LIMIT 1)`).Scan(&upper.item, &upper.enrolment); err != nil {
				return err
			}
			if !upper.item.Valid || !upper.enrolment.Valid {
				return nil
			}
			n, err := q.BeginMDMCatalogueSweepRound(ctx, mdmdb.BeginMDMCatalogueSweepRoundParams{
				RoundID: pgconv.ZeroToNullUUID(uuid.New()), UpperItemID: upper.item, UpperEnrolmentID: upper.enrolment,
			})
			more = true
			return sweptOne(n, err)
		}
		next, err = nextSweepPair(ctx, tx,
			sweepPair{cursor.LastItemID, cursor.LastEnrolmentID}, sweepPair{cursor.UpperItemID, cursor.UpperEnrolmentID})
		if errors.Is(err, pgx.ErrNoRows) {
			n, err := q.FinishMDMCatalogueSweepRound(ctx, mdmdb.FinishMDMCatalogueSweepRoundParams{
				RoundID: cursor.RoundID, PreviousItemID: cursor.LastItemID, PreviousEnrolmentID: cursor.LastEnrolmentID,
			})
			return sweptOne(n, err)
		}
		if err != nil {
			return err
		}
		advance = mdmdb.AdvanceMDMCatalogueSweepCheckpointParams{RoundID: cursor.RoundID,
			PreviousItemID: cursor.LastItemID, PreviousEnrolmentID: cursor.LastEnrolmentID, NextItemID: next.item, NextEnrolmentID: next.enrolment}
		if next.enrolment.Valid {
			if targetErr = worker.reconcilePair(ctx, tx, next.item.Bytes, next.enrolment.Bytes); targetErr != nil {
				return targetErr
			}
		} else {
			// The indexed seek exhausted this item's current candidate range.
			advance.NextEnrolmentID = cursor.UpperEnrolmentID
		}
		more = true
		n, err := q.AdvanceMDMCatalogueSweepCheckpoint(ctx, advance)
		return sweptOne(n, err)
	})
	if err == nil || targetErr == nil || ctx.Err() != nil || !deferrableSweepTarget(targetErr) {
		return more, err
	}
	// The target transaction rolled back. Move on only if nobody else has
	// visited this position or started another round. Revisit next wrap.
	err = worker.sweepTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q := mdmdb.New(tx)
		if _, err := q.LockMDMCatalogueSweepCheckpoint(ctx); err != nil {
			return err
		}
		_, err := q.AdvanceMDMCatalogueSweepCheckpoint(ctx, advance)
		return err
	})
	if err == nil {
		obs.Logger(ctx).WarnContext(ctx, "standing catalogue sweep deferred a target")
	}
	return true, err
}

func sweptOne(rows int64, err error) error {
	if err == nil && rows != 1 {
		return errors.New("standing catalogue sweep checkpoint changed")
	}
	return err
}

func deferrableSweepTarget(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, appinstall.ErrStandingCatalogueBudget) {
		return true
	}
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) {
		if dbErr.Code == "23514" && dbErr.ConstraintName == "mdm_package_catalogue_delivery_attempts_attempt_check" {
			return true // The existing durable numbering range is exhausted.
		}
		switch dbErr.Code {
		case "55P03", "57014", "40P01", "40001": // lock, statement or transaction contention
			return true
		}
	}
	return false
}

func (worker *AssignmentSweep) sweepTx(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, worker.limits.SweepTargetBudget)
	defer cancel()
	return storepkg.WithTx(ctx, worker.catalogue.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('lock_timeout',$1,true), set_config('statement_timeout',$2,true)`,
			strconv.FormatInt(worker.limits.SweepLockBudget.Milliseconds(), 10), strconv.FormatInt(worker.limits.SweepTargetBudget.Milliseconds(), 10)); err != nil {
			return err
		}
		return fn(ctx, tx)
	})
}

func nextSweepPair(ctx context.Context, tx pgx.Tx, last, upper sweepPair) (sweepPair, error) {
	item := last.item
	after := uuid.UUID(last.enrolment.Bytes)
	if !item.Valid || last.enrolment == upper.enrolment {
		after = uuid.Nil
		err := tx.QueryRow(ctx, `SELECT id FROM mdm_package_catalogue_items WHERE id>$1 AND id<=$2 AND retired_at IS NULL ORDER BY id LIMIT 1`, last.item.Bytes, upper.item).Scan(&item)
		if err != nil {
			return sweepPair{}, err
		}
	}
	var group bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_package_catalogue_assignments
 WHERE item_id=$1 AND group_id IS NOT NULL AND withdrawn_at IS NULL)`, item).Scan(&group); err != nil {
		return sweepPair{}, err
	}
	query := `SELECT enrolment_id FROM mdm_package_catalogue_assignments WHERE item_id=$1 AND withdrawn_at IS NULL
 AND enrolment_id>$2 AND enrolment_id<=$3 ORDER BY enrolment_id LIMIT 1`
	if group {
		// Scan one primary-key entry at a time, not a group expansion before
		// LIMIT. Sparse groups still cost work, charged even for nonmembers.
		query = `SELECT id FROM mdm_enrolments WHERE $1::uuid IS NOT NULL AND id>$2 AND id<=$3 ORDER BY id LIMIT 1`
	}
	out := sweepPair{item: item}
	err := tx.QueryRow(ctx, query, item, after, upper.enrolment).Scan(&out.enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	return out, err
}

func (worker *AssignmentSweep) reconcilePair(ctx context.Context, tx pgx.Tx, itemID, enrolment uuid.UUID) error {
	// An empty read here saves locks on a nonmember. It never admits work.
	var covered bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_package_catalogue_assignments a WHERE `+appinstall.StandingCatalogueCoverage+
		` AND a.withdrawn_at IS NULL)`, itemID, enrolment).Scan(&covered); err != nil || !covered {
		return err
	}
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	target, err := appinstall.LockStandingCatalogueTarget(ctx, tx, scope, itemID, enrolment, worker.limits.SweepHistoryRows)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return nil
	}
	if err != nil {
		return err
	}
	item, err := loadCatalogueItem(ctx, tx, itemID, false)
	if err != nil {
		return err
	}
	if item.retired || item.route != RouteCommand {
		return nil
	}
	assignments, err := standingAssignments(ctx, tx, itemID, enrolment)
	if err != nil || len(assignments) == 0 {
		return err
	}
	if err := worker.catalogue.prepareBuilds(ctx, tx, item); err != nil {
		return err
	}
	if err := checkStandingHistoryBudget(ctx, tx, item, enrolment, worker.limits); err != nil {
		return err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err := lockScriptSteps(ctx, tx, itemID, enrolment); err != nil {
		return err
	}
	evaluated, err := worker.catalogue.evaluateAssignments(ctx, tx, item, enrolment, assignments, now, worker.limits, true)
	if err != nil {
		return err
	}
	if err := endScriptStep(ctx, tx, evaluated.scripts.ended); err != nil {
		return err
	}
	if evaluated.scripts.start == StagePostInstall {
		if err := startScriptStep(ctx, tx, itemID, enrolment, now, evaluated); err != nil {
			return err
		}
	}
	if evaluated.desired == nil || evaluated.status.IneligibleReason != nil || (evaluated.desired.sourceURL == "" && worker.catalogue.hosted == nil && !evaluated.finishClock) {
		return nil
	}
	if after := evaluated.decision.inventoryAfter; !after.IsZero() {
		return worker.requestInventoryAfter(ctx, tx, scope, enrolment, evaluated.generation, now, &after)
	}
	// The existing inventory retry interval is also the lead time for a
	// routine refresh. Start before the freshness boundary, without changing
	// what counts as fresh or requiring a separate request per title.
	if observation := evaluated.status.Observation; observation.complete &&
		!observation.ObservedAt.After(now.Add(-worker.limits.InventoryFreshness+worker.limits.SweepInventoryRetry)) {
		if err := worker.requestInventory(ctx, tx, scope, enrolment, evaluated.generation, now); err != nil {
			return err
		}
	}
	if evaluated.decision.action == "" && !evaluated.startClock && !evaluated.finishClock {
		if evaluated.decision.state == StateRetryExhausted {
			if err := recordCatalogueRetryExhausted(ctx, tx, enrolment, evaluated.status.LatestAttempt); err != nil {
				return err
			}
		}
		if err := recordScriptRetryExhausted(ctx, tx, enrolment, evaluated.scripts.spent); err != nil {
			return err
		}
		// Only an in-progress delivery masks missing routine inventory.
		// For prerequisite waits, let wantsInventory distinguish missing
		// app evidence from an OS check that must finish first.
		inProgress := evaluated.status.State == StateQueued || evaluated.status.State == StateAcknowledged
		if evaluated.wantsInventory() || (inProgress && !evaluated.status.Observation.complete) {
			return worker.requestInventory(ctx, tx, scope, enrolment, evaluated.generation, now)
		}
		return nil
	}
	// A different delivery that just ended stops owning the queue, but
	// its outcome can make the prior inventory obsolete for this bundle.
	proof := evaluated.status.Observation
	fresh, err := currentUpdateInventory(ctx, tx, enrolment, item.bundle, now, proof)
	if err != nil {
		return err
	}
	if !fresh {
		return worker.requestInventory(ctx, tx, scope, enrolment, evaluated.generation, now)
	}
	if err := persistUpdateTiming(ctx, tx, itemID, enrolment, now, &evaluated); err != nil || evaluated.decision.action == "" {
		return err
	}
	if evaluated.scripts.start == StagePreInstall {
		return startScriptStep(ctx, tx, itemID, enrolment, now, evaluated)
	}
	delivery, err := worker.producer.CreateTx(ctx, tx, target, evaluated.desired.id)
	if errors.Is(err, appinstall.ErrForbidden) || errors.Is(err, appinstall.ErrNotFound) {
		return nil // Producer refused before queueing anything.
	}
	if err != nil {
		return err
	}
	var number int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(attempt),0)+1 FROM mdm_package_catalogue_delivery_attempts
 WHERE item_id=$1 AND enrolment_id=$2 AND revision_id=$3`, itemID, enrolment, evaluated.desired.id).Scan(&number); err != nil {
		return err
	}
	reason := evaluated.decision.action
	if number > 1 {
		reason = "retry"
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_delivery_attempts(id,item_id,revision_id,enrolment_id,authentication_generation,attempt,reason,delivery_id,queued_by_scheduler,queued_at,inventory_queue_id,queued_after_update_deadline,update_only,update_deadline_at,runs_postinstall)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,true,$9,$10,$11,$12,$13,$14)`, uuid.New(), itemID, evaluated.desired.id, enrolment, evaluated.generation, number, reason, uuid.MustParse(delivery.ID), delivery.RequestedAt, proof.inventoryQueue, evaluated.deadlineAdmission, evaluated.policy.mode == ModeUpdateOnly, evaluated.attemptDeadline(), evaluated.scripts.after)
	if err != nil {
		return err
	}
	return usePreinstallPass(ctx, tx, evaluated.scripts.pass, uuid.MustParse(delivery.ID))
}

func (worker *AssignmentSweep) requestInventory(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment, generation uuid.UUID, now time.Time) error {
	return worker.requestInventoryAfter(ctx, tx, scope, enrolment, generation, now, nil)
}

func (worker *AssignmentSweep) requestInventoryAfter(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment, generation uuid.UUID, now time.Time, after *time.Time) error {
	if worker.catalogue.inventory == nil || (after != nil && now.Before(*after)) {
		return nil
	}
	// All titles share the cooldown. Exempt only an exact complete receipt
	// proved to be from a different generation on this device channel; lack
	// of a current receipt alone does not tell a rollover from a failed query.
	// For a post-install follow-up, only a query that could have settled the
	// version should suppress a new request for the duration of the cooldown.
	var recent bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList' AND GREATEST(q.created_at,q.updated_at)>=$2
 AND ($4::timestamptz IS NULL OR COALESCE(q.sent_at,q.created_at)>=$4)
 AND NOT (q.state='acknowledged' AND EXISTS (
   SELECT 1 FROM mdm_catalogue_inventory_receipts proof
   JOIN mdm_enrolments e ON e.id=proof.enrolment_id AND e.device_channel_id=proof.device_channel_id
   WHERE proof.queue_id=q.id AND proof.enrolment_id=q.enrolment_id AND proof.command_id=q.command_id
     AND proof.raw_payload IS NOT NULL AND proof.authentication_generation<>$3)))`,
		enrolment, now.Add(-worker.limits.SweepInventoryRetry), pgconv.ZeroToNullUUID(generation), after).Scan(&recent); err != nil || recent {
		return err
	}
	_, err := worker.catalogue.inventory.RequestInstalledApplicationsTx(ctx, tx, scope, enrolment)
	if errors.Is(err, inventory.ErrForbidden) || errors.Is(err, inventory.ErrNotFound) {
		return nil
	}
	return err
}

// The target and item locks (or a read snapshot) keep the matching sets
// stable. Refuse rather than making a decision on a prefix of any history.
func checkStandingHistoryBudget(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment uuid.UUID, limits Limits) error {
	var exceeded bool
	err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM (SELECT 1 FROM mdm_package_catalogue_assignments WHERE item_id=$1 LIMIT $4+1) a)>$4
 OR (SELECT count(*) FROM (SELECT 1 FROM mdm_package_catalogue_delivery_attempts WHERE item_id=$1 AND enrolment_id=$2 LIMIT $4+1) a)>$4
 OR (SELECT count(*) FROM (SELECT 1 FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$2 AND bundle_identifier=$3 LIMIT $4+1) d)>$4`,
		item.id, enrolment, item.bundle, limits.SweepHistoryRows).Scan(&exceeded)
	if err == nil && exceeded {
		return appinstall.ErrStandingCatalogueBudget
	}
	return err
}

// Check the exact inventory receipt used by decide, not a second projection.
func currentUpdateInventory(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, now time.Time, proof Observation) (bool, error) {
	if !proof.complete || proof.inventoryQueue == uuid.Nil || proof.ObservedAt == nil || proof.ObservedAt.After(now) {
		return false, nil
	}
	return standingInventoryAfterDeliveries(ctx, tx, enrolment, bundle, *proof.ObservedAt)
}

func standingInventoryAfterDeliveries(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, observedAt time.Time) (bool, error) {
	var fresh bool
	err := tx.QueryRow(ctx, `SELECT NOT EXISTS (
 SELECT 1 FROM mdm_enterprise_application_deliveries d
 LEFT JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 LEFT JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 WHERE d.enrolment_id=$1 AND d.bundle_identifier=$2
   AND GREATEST(d.requested_at,d.acknowledged_at,d.verified_at,q.updated_at,q.parked_at)>$3)`, enrolment, bundle, observedAt).Scan(&fresh)
	return fresh, err
}
