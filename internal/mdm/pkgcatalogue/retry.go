package pkgcatalogue

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cataloguewake"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// RetryDeliveries resets the budget at the exact exhausted attempts the caller
// saw. A bulk retry also requires current coverage by the named assignment.
// Each target is committed separately. Retrying the same IDs cannot reset a
// later failure. This never queues a command: normal reconciliation still
// requires eligible assignment coverage and fresh inventory before delivery.
func (s *Service) RetryDeliveries(ctx context.Context, session auth.Session, itemID, assignmentID uuid.UUID, deliveries []uuid.UUID) (int, error) {
	who, err := browserActor(session)
	if err != nil {
		return 0, err
	}
	limits, err := LimitsV1()
	if err != nil {
		return 0, err
	}
	if itemID == uuid.Nil || len(deliveries) == 0 || len(deliveries) > limits.ReconcileEnrolments ||
		(assignmentID == uuid.Nil && len(deliveries) != 1) || slices.Contains(deliveries, uuid.Nil) {
		return 0, ErrInvalid
	}
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := who.requireFresh(ctx, tx); err != nil {
			return err
		}
		if !s.deliveryEnabled() {
			return ErrDeliveryUnavailable
		}
		item, err := loadCatalogueItem(ctx, tx, itemID, false)
		if err != nil {
			return err
		}
		if item.retired {
			return ErrConflict
		}
		if item.route != RouteCommand {
			return ErrDeliveryRoute
		}
		if assignmentID != uuid.Nil {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_package_catalogue_assignments WHERE item_id=$1 AND id=$2)`, itemID, assignmentID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
		}
		return auth.RecordAgentResource(ctx, tx, itemID.String())
	}); err != nil {
		return 0, err
	}
	reset := 0
	seen := make(map[uuid.UUID]bool, len(deliveries))
	for _, delivery := range deliveries {
		if seen[delivery] {
			continue
		}
		seen[delivery] = true
		var changed bool
		err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			changed, err = s.retryDeliveryTx(ctx, tx, who, itemID, assignmentID, delivery, limits)
			return err
		})
		if err != nil {
			return reset, err
		}
		if changed {
			reset++
		}
	}
	return reset, nil
}

func (s *Service) retryDeliveryTx(ctx context.Context, tx pgx.Tx, who actor, itemID, assignmentID, delivery uuid.UUID, limits Limits) (bool, error) {
	var enrolment uuid.UUID
	err := tx.QueryRow(ctx, `SELECT enrolment_id FROM mdm_package_catalogue_delivery_attempts WHERE item_id=$1 AND delivery_id=$2`, itemID, delivery).Scan(&enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	now, err := who.requireFresh(ctx, tx)
	if err != nil {
		return false, err
	}
	evaluated, err := s.evaluateForRetry(ctx, tx, scope, itemID, assignmentID, enrolment, now, limits)
	if err != nil || evaluated == nil {
		return false, err
	}
	latest := evaluated.status.LatestAttempt
	if !evaluated.status.Retryable || latest.Delivery.ID != delivery.String() {
		return false, nil
	}
	changed, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_delivery_attempts SET retry_reset=true WHERE delivery_id=$1 AND NOT retry_reset`, delivery)
	if err != nil || changed.RowsAffected() == 0 {
		return false, err
	}
	if err := s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueDeliveryRetried,
		Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID, Revision: evaluated.desired.id,
		Assignment: assignmentID, Target: enrolment, Delivery: delivery, At: now}); err != nil {
		return false, err
	}
	return true, cataloguewake.Signal(ctx, tx)
}

// evaluateForRetry locks the target and evaluates it as reconciliation would. It
// returns nil when no live assignment covers the enrolment any more. The caller
// holds the target scope and has checked authority.
func (s *Service) evaluateForRetry(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, itemID, assignmentID, enrolment uuid.UUID, now time.Time, limits Limits) (*evaluation, error) {
	if _, err := appinstall.LockStandingCatalogueTarget(ctx, tx, scope, itemID, enrolment, limits.SweepHistoryRows); err != nil {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return nil, nil
		}
		return nil, err
	}
	item, err := loadCatalogueItem(ctx, tx, itemID, false)
	if err != nil {
		return nil, err
	}
	if item.retired || item.route != RouteCommand {
		return nil, nil
	}
	assignments, err := coveringAssignments(ctx, tx, itemID, enrolment)
	if err != nil || len(assignments) == 0 || (assignmentID != uuid.Nil && !slices.Contains(assignments, assignmentID)) {
		return nil, err
	}
	evaluated, err := s.evaluate(ctx, tx, item, enrolment, assignments, now, limits)
	if err != nil {
		return nil, err
	}
	return &evaluated, nil
}

// RetryScriptStep lets a script that used up its attempts run again on one Mac.
// The caller names the exact failed step, so a repeat cannot reset a later one.
// Only the script runs again: a package that is already installed is not sent.
func (s *Service) RetryScriptStep(ctx context.Context, session auth.Session, itemID, stepID uuid.UUID) (bool, error) {
	who, err := browserActor(session)
	if err != nil {
		return false, err
	}
	limits, err := LimitsV1()
	if err != nil {
		return false, err
	}
	if itemID == uuid.Nil || stepID == uuid.Nil {
		return false, ErrInvalid
	}
	reset := false
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Only its lock order needs the enrolment before authority is checked. An
		// unknown step answers after that check.
		var enrolment uuid.UUID
		var scope *mdmboundary.TargetMutationScope
		err := tx.QueryRow(ctx, `SELECT enrolment_id FROM mdm_package_catalogue_script_steps WHERE id=$1 AND item_id=$2`, stepID, itemID).Scan(&enrolment)
		known := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if known {
			scope, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		if !known {
			return ErrNotFound
		}
		if err := auth.RecordAgentResource(ctx, tx, itemID.String()); err != nil || scope == nil {
			return err
		}
		evaluated, err := s.evaluateForRetry(ctx, tx, scope, itemID, uuid.Nil, enrolment, now, limits)
		if err != nil || evaluated == nil || evaluated.scripts.spent == nil || evaluated.scripts.spent.id != stepID {
			return err
		}
		if err := endScriptStep(ctx, tx, evaluated.scripts.ended); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_script_steps SET retry_reset=true WHERE id=$1`, stepID); err != nil {
			return err
		}
		if err := s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueDeliveryRetried,
			Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID, Revision: evaluated.scripts.spent.revision,
			Target: enrolment, ScriptStep: stepID, At: now}); err != nil {
			return err
		}
		reset = true
		return cataloguewake.Signal(ctx, tx)
	})
	return reset && err == nil, err
}
