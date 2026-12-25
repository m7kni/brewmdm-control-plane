package pkgcatalogue

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

// ReadPendingNativeUpdates projects timed native updates that are waiting to
// queue or send. It does not advertise a command already sent. Authentication
// and all evidence are read in one snapshot without renewing a reporting scope.
func (s *Service) ReadPendingNativeUpdates(ctx context.Context, token endpoint.SessionTokenDigest) ([]byte, string, error) {
	if s == nil || s.pool == nil {
		return nil, "", ErrDeliveryUnavailable
	}
	limits, err := LimitsV1()
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, limits.SweepTargetBudget)
	defer cancel()
	packet := wire.PendingNativeUpdatesResponseV1{SchemaID: wire.PendingNativeUpdatesSchemaIDV1,
		State: wire.PendingNativeUpdatesStateV1Known, Updates: []wire.PendingNativeUpdatesUpdateV1{}}
	var active uuid.UUID
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		active, err = deviceauthority.ReadActiveDeviceID(ctx, tx, token)
		if err != nil {
			if errors.Is(err, deviceauthority.ErrUnauthorized) {
				return storepkg.ExpectedRollback(ErrForbidden)
			}
			return err
		}
		if active == uuid.Nil {
			return storepkg.ExpectedRollback(ErrForbidden)
		}
		if !s.deliveryEnabled() {
			return storepkg.ExpectedRollback(ErrDeliveryUnavailable)
		}
		enrolment, err := deviceEnrolment(ctx, tx, active)
		if err != nil {
			return err
		}
		d, err := observation.ReadReportingDevice(ctx, tx, enrolment)
		if err != nil {
			return err
		}
		if d.ID != active || d.Generation == uuid.Nil {
			packet.State = wire.PendingNativeUpdatesStateV1Incomplete
			return nil
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return s.projectPendingNative(ctx, tx, d, now, limits, &packet)
	})
	if err != nil {
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			err = ErrForbidden
		}
		return nil, "", err
	}
	raw, err := encodePendingNative(packet)
	return raw, active.String(), err
}

type pendingNativeClock struct {
	item, anchor, attempt, sentAttempt, delivery uuid.UUID
	due                                          time.Time
	command                                      string
	updateOnly, hosted                           bool
}

func pendingNativeClocks(ctx context.Context, tx pgx.Tx, d observation.ReportingDevice, now time.Time, limit int) ([]pendingNativeClock, error) {
	// Keep sent and never-sent attempts separate. Both must cite this exact
	// clock, and only the latter can supply a command for a first-send notice.
	rows, err := tx.Query(ctx, `SELECT clock.item_id,clock.assignment_id,clock.due_at,
 COALESCE(work.attempt,$6),COALESCE(work.sent_attempt,$6),COALESCE(work.delivery,$6),COALESCE(work.command_uuid,''),
 COALESCE(work.update_only,false),COALESCE(work.hosted,false)
 FROM mdm_package_catalogue_update_deadlines clock
 LEFT JOIN LATERAL (
  SELECT CASE WHEN q.sent_at IS NULL THEN a.id END AS attempt,
   CASE WHEN q.sent_at IS NOT NULL THEN a.id END AS sent_attempt,
   d.id AS delivery,d.command_uuid,a.update_only,h.delivery_id IS NOT NULL AS hosted
  FROM (
   SELECT id,delivery_id,queued_at,update_only,update_deadline_at,inventory_queue_id
   FROM mdm_package_catalogue_delivery_attempts attempt
   WHERE attempt.item_id=clock.item_id AND attempt.enrolment_id=clock.enrolment_id AND attempt.authentication_generation=clock.authentication_generation
   ORDER BY attempt.queued_at DESC,attempt.id DESC LIMIT 1
  ) a
  JOIN mdm_enterprise_application_deliveries d ON d.id=a.delivery_id AND d.enrolment_id=clock.enrolment_id
  JOIN mdm_commands c ON c.command_uuid=d.command_uuid AND c.request_type='InstallEnterpriseApplication'
  JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
  LEFT JOIN mdm_hosted_package_deliveries h ON h.delivery_id=d.id
  WHERE a.update_deadline_at=clock.due_at AND a.queued_at BETWEEN clock.started_at AND $3 AND a.inventory_queue_id IS NOT NULL
    AND (q.sent_at IS NOT NULL OR (q.state='queued' AND q.attempts=0 AND c.expires_at>$3
     AND (c.raw_payload=$5)=(h.delivery_id IS NOT NULL)))
 ) work ON true
 WHERE clock.enrolment_id=$1 AND clock.authentication_generation=$2
 ORDER BY clock.due_at,clock.item_id LIMIT $4`, d.Enrolment, d.Generation, now, limit+1, appinstall.HostedCommandBody(), uuid.Nil)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (pendingNativeClock, error) {
		var out pendingNativeClock
		return out, row.Scan(&out.item, &out.anchor, &out.due, &out.attempt, &out.sentAttempt, &out.delivery, &out.command, &out.updateOnly, &out.hosted)
	})
}

func (s *Service) projectPendingNative(ctx context.Context, tx pgx.Tx, d observation.ReportingDevice, now time.Time, limits Limits, packet *wire.PendingNativeUpdatesResponseV1) error {
	clocks, err := pendingNativeClocks(ctx, tx, d, now, limits.ReconcileEnrolments)
	if err != nil || len(clocks) == 0 {
		return err
	}
	if len(clocks) > limits.ReconcileEnrolments {
		clocks = clocks[:limits.ReconcileEnrolments]
		packet.State = wire.PendingNativeUpdatesStateV1Incomplete
	}
	patcher, err := s.patcherGrants(ctx, tx, d)
	if err != nil {
		return err
	}
	for _, clock := range clocks {
		if patcher[clock.item].ItemID != uuid.Nil {
			continue
		}
		row, err := s.pendingNativeRow(ctx, tx, d, clock, now, limits)
		switch {
		case errors.Is(err, errPendingNativeIncomplete), errors.Is(err, appinstall.ErrStandingCatalogueBudget), errors.Is(err, ErrObjectUnavailable):
			packet.State = wire.PendingNativeUpdatesStateV1Incomplete
		case err != nil:
			return err
		case row == nil:
		case len(packet.Updates) == wire.CompanionNoticesV1DeviceChanges:
			packet.State = wire.PendingNativeUpdatesStateV1Incomplete
			return nil
		default:
			packet.Updates = append(packet.Updates, *row)
		}
	}
	return nil
}

var errPendingNativeIncomplete = errors.New("pending native update evidence is incomplete")

type pendingNativeTarget struct {
	item        catalogueItem
	evaluated   evaluation
	assignments []uuid.UUID
}

func (s *Service) readPendingNativeTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, clock pendingNativeClock, now time.Time, limits Limits) (*pendingNativeTarget, error) {
	item, err := loadCatalogueItem(ctx, tx, clock.item, false)
	if err != nil || item.retired || item.route != RouteCommand {
		return nil, err
	}
	if err := checkStandingHistoryBudget(ctx, tx, item, enrolment, limits); err != nil {
		return nil, err
	}
	assignments, err := coveringAssignments(ctx, tx, clock.item, enrolment)
	if err != nil || len(assignments) == 0 {
		return nil, err
	}
	evaluated, err := s.evaluateAssignments(ctx, tx, item, enrolment, assignments, now, limits, true)
	return &pendingNativeTarget{item, evaluated, assignments}, err
}

func (s *Service) pendingNativeRow(ctx context.Context, tx pgx.Tx, d observation.ReportingDevice, clock pendingNativeClock, now time.Time, limits Limits) (*wire.PendingNativeUpdatesUpdateV1, error) {
	target, err := s.readPendingNativeTarget(ctx, tx, d.Enrolment, clock, now, limits)
	if err != nil || target == nil {
		return nil, err
	}
	e := target.evaluated
	if e.status.IneligibleReason != nil || e.generation != d.Generation || e.desired == nil || e.policy.anchor != clock.anchor ||
		e.policy.deadlineDays == 0 || e.policy.waitingForRelease(now) || e.status.DeadlineAt == nil || !e.status.DeadlineAt.Equal(clock.due) {
		return nil, nil
	}
	attempt := e.status.LatestAttempt
	matchesWork := attempt != nil && attempt.revision == e.desired.id && attempt.deadline != nil &&
		attempt.deadline.Equal(clock.due) && clock.updateOnly == (e.policy.mode == ModeUpdateOnly) && attempt.Outcome == "in-progress"
	// A matching NotNow retry has already been sent, even when held in the
	// queue. Terminal or superseded dispatch history is not current work.
	if clock.sentAttempt != uuid.Nil && matchesWork && attempt.id == clock.sentAttempt {
		return nil, nil
	}
	if clock.attempt == uuid.Nil {
		// A running app prevents queueing in the first place. Reuse reconciliation's
		// verdict before showing a notice; never treat a surviving clock or a
		// reporting scope as sufficient evidence of pending work.
		if !e.decision.updating && e.decision.state != StateWaitingAppClose && e.decision.state != StateWaitingProcessEvidence {
			if e.wantsInventory() {
				return nil, errPendingNativeIncomplete
			}
			return nil, nil
		}
		if e.desired.sourceURL == "" && s.hosted == nil {
			return nil, errPendingNativeIncomplete
		}
	} else if !matchesWork || attempt.id != clock.attempt {
		return nil, nil
	}
	proof := e.status.Observation
	if !proof.complete || proof.ObservedAt == nil || proof.ObservedAt.Before(now.Add(-limits.InventoryFreshness)) || proof.ObservedAt.After(now) ||
		proof.ambiguous || proof.State == "unknown" {
		return nil, errPendingNativeIncomplete
	}
	if proof.State != "reported" || proof.Version == nil {
		return nil, nil
	}
	if order := proof.compare(e.desired.targetVersion, limits, observation.CompareAssignmentVersions); order != -1 && order != observation.MayBeOlder {
		return nil, nil
	}
	// Revalidate prerequisites for presentation even for a queued attempt.
	// The evaluator checks them only before it creates an attempt.
	prereqs, err := assignmentPrerequisites(ctx, tx, e.desired, target.assignments, limits)
	if err != nil {
		return nil, err
	}
	wait, err := prereqs.waiting(ctx, tx, d.Enrolment, now, limits)
	if err != nil {
		return nil, err
	}
	if wait != nil {
		if wait.Reason == PrerequisiteAppInventoryUnavailable || wait.Reason == PrerequisiteOSInventoryUnavailable {
			return nil, errPendingNativeIncomplete
		}
		return nil, nil
	}
	busy, err := otherDeliveryInProgress(ctx, tx, d.Enrolment, target.item.bundle)
	if err != nil || busy {
		return nil, err
	}
	var allowed bool
	if clock.attempt == uuid.Nil {
		allowed, err = currentUpdateInventory(ctx, tx, d.Enrolment, target.item.bundle, now, proof)
	} else {
		allowed, err = s.pendingNativeDeliveryAllowed(ctx, tx, d, clock, e, now)
	}
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, errPendingNativeIncomplete
	}
	row := wire.PendingNativeUpdatesUpdateV1{ItemID: clock.item.String(), TargetVersion: e.desired.targetVersion,
		DeadlineAt: clock.due.UTC().Format(time.RFC3339Nano)}
	if err := tx.QueryRow(ctx, `SELECT display_name FROM mdm_package_catalogue_items WHERE id=$1`, clock.item).Scan(&row.Title); err != nil {
		return nil, err
	}
	row.Process, err = pendingNativeProcess(ctx, tx, d, clock.item, now)
	return &row, err
}

func (s *Service) pendingNativeDeliveryAllowed(ctx context.Context, tx pgx.Tx, d observation.ReportingDevice, clock pendingNativeClock, e evaluation, now time.Time) (bool, error) {
	allowed, err := observation.StandingDeliveryInventoryAllows(ctx, tx, d.Enrolment, clock.command, now)
	if err != nil {
		return false, err
	}
	if !allowed {
		return false, errPendingNativeIncomplete
	}
	if !clock.hosted {
		if e.desired.sourceURL == "" {
			return false, nil
		}
		return observation.StandingVendorCommandAllows(ctx, tx, d.Enrolment, clock.command, now)
	}
	if s.hosted == nil {
		return false, errPendingNativeIncomplete
	}
	// The same pure lookup used by Materialise, but never sign or create
	// a manifest from a display read.
	binding, err := s.loadHosted(ctx, tx, clock.delivery)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil && binding.item == clock.item && binding.revision == e.desired.id && binding.generation == d.Generation, err
}

func pendingNativeProcess(ctx context.Context, tx pgx.Tx, d observation.ReportingDevice, item uuid.UUID, now time.Time) (wire.PendingNativeUpdatesProcessV1, error) {
	unknown := wire.PendingNativeUpdatesProcessV1{Result: wire.PendingNativeUpdatesResultV1Unknown}
	_, binding, err := observation.ResolveReportingScope(ctx, tx, d, item, PatcherReportingGrant{})
	if err != nil || binding == nil {
		return unknown, err
	}
	var observed time.Time
	var fact string
	err = tx.QueryRow(ctx, `SELECT observed_at,fact FROM mdm_app_reporting
 WHERE enrolment_id=$1 AND item_id=$2 AND binding=$3 AND NOT ambiguous AND fact IS NOT NULL AND sample_digest IS NOT NULL
 AND sampled_at<=$4 AND observed_at BETWEEN date_trunc('second',issued_at) AND sampled_at`,
		d.Enrolment, item, binding, now).Scan(&observed, &fact)
	if errors.Is(err, pgx.ErrNoRows) {
		return unknown, nil
	}
	running := wire.PendingNativeUpdatesRunningStateV1(fact)
	if err != nil || (running != wire.PendingNativeUpdatesRunningStateV1Running && running != wire.PendingNativeUpdatesRunningStateV1NotRunning) {
		return unknown, err
	}
	stamp := observed.UTC().Format(time.RFC3339Nano)
	if observed.Before(now.Add(-observation.PendingAppReportAge)) {
		return wire.PendingNativeUpdatesProcessV1{Result: wire.PendingNativeUpdatesResultV1Stale, ObservedAt: &stamp}, nil
	}
	return wire.PendingNativeUpdatesProcessV1{Result: wire.PendingNativeUpdatesResultV1Observed, ObservedAt: &stamp, RunningState: &running}, nil
}

func encodePendingNative(packet wire.PendingNativeUpdatesResponseV1) ([]byte, error) {
	for {
		raw, err := json.Marshal(packet)
		if err != nil {
			return nil, err
		}
		if len(raw) <= wire.CompanionNoticesV1ResponseBytes || len(packet.Updates) == 0 {
			_, err := wire.DecodePendingNativeUpdatesResponseV1(raw)
			return raw, err
		}
		packet.State = wire.PendingNativeUpdatesStateV1Incomplete
		packet.Updates = packet.Updates[:len(packet.Updates)-1]
	}
}
