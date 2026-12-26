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
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cataloguewake"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// RetryDeliveries resets the budget at the exact exhausted attempts the caller
// saw. A bulk retry also requires current coverage by the named assignment.
// Retrying the same IDs cannot reset a later failure. This never queues a
// command: normal reconciliation still requires eligible assignment coverage
// and fresh inventory before delivery.
//
// For limited callers, every selected delivery's target Mac is checked for
// scope and live approved assignment or offer coverage atomically before any
// delivery budget is reset; a mixed selection changes nothing.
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
	uniqueDeliveries := make([]uuid.UUID, 0, len(deliveries))
	seen := make(map[uuid.UUID]bool, len(deliveries))
	for _, delivery := range deliveries {
		if !seen[delivery] {
			seen[delivery] = true
			uniqueDeliveries = append(uniqueDeliveries, delivery)
		}
	}
	var restricted bool
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return err
		}
		_, sc, err := who.resolveScope(ctx, tx, session, opCatalogueRetry, authz.OperationsCreate, auth.LockUpdate)
		if err != nil {
			return err
		}
		restricted = sc.restricted
		if !s.deliveryEnabled() {
			return ErrDeliveryUnavailable
		}
		if restricted {
			visible, err := itemVisibleToScope(ctx, tx, sc, itemID)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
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
		if !restricted {
			return auth.RecordAgentResource(ctx, tx, itemID.String())
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if restricted {
		return s.retryDeliveriesScoped(ctx, session, who, itemID, assignmentID, uniqueDeliveries, limits)
	}
	reset := 0
	for _, delivery := range uniqueDeliveries {
		var changed bool
		err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			changed, err = s.retryDeliveryTx(ctx, tx, session, who, itemID, assignmentID, delivery, limits)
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

// retryDeliveriesScoped validates and resets all selected deliveries in one
// transaction so a mixed or withdrawn selection never partially resets.
func (s *Service) retryDeliveriesScoped(ctx context.Context, session auth.Session, who actor, itemID, assignmentID uuid.UUID, deliveries []uuid.UUID, limits Limits) (int, error) {
	// Discover candidate enrolments before taking target locks in canonical order.
	rows, err := s.pool.Query(ctx, `SELECT delivery_id, enrolment_id FROM mdm_package_catalogue_delivery_attempts WHERE item_id=$1 AND delivery_id=ANY($2::uuid[])`, itemID, deliveries)
	if err != nil {
		return 0, err
	}
	discovered := make(map[uuid.UUID]uuid.UUID, len(deliveries))
	var enrolmentList []uuid.UUID
	for rows.Next() {
		var deliveryID, enrolmentID uuid.UUID
		if err := rows.Scan(&deliveryID, &enrolmentID); err != nil {
			rows.Close()
			return 0, err
		}
		discovered[deliveryID] = enrolmentID
		enrolmentList = append(enrolmentList, enrolmentID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	uniqueEnrolments := uniqueSortedUUIDs(enrolmentList)

	reset := 0
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var scope *mdmboundary.TargetMutationScope
		if len(uniqueEnrolments) > 0 {
			var lockErr error
			scope, lockErr = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: uniqueEnrolments})
			if errors.Is(lockErr, pgx.ErrNoRows) || errors.Is(lockErr, mdmboundary.ErrEnrolmentRetired) {
				scope = nil
			} else if lockErr != nil {
				return lockErr
			}
		}
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return err
		}
		now, sc, err := who.resolveScope(ctx, tx, session, opCatalogueRetry, authz.OperationsCreate, auth.LockUpdate)
		if err != nil {
			return err
		}
		if sc.restricted {
			visible, err := itemVisibleToScope(ctx, tx, sc, itemID)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		// Re-read delivery -> enrolment mappings inside the transaction.
		if _, err := loadCatalogueItem(ctx, tx, itemID, true); err != nil {
			return err
		}
		txRows, err := tx.Query(ctx, `SELECT delivery_id, enrolment_id FROM mdm_package_catalogue_delivery_attempts WHERE item_id=$1 AND delivery_id=ANY($2::uuid[])`, itemID, deliveries)
		if err != nil {
			return err
		}
		byDelivery := make(map[uuid.UUID]uuid.UUID, len(deliveries))
		for txRows.Next() {
			var deliveryID, enrolmentID uuid.UUID
			if err := txRows.Scan(&deliveryID, &enrolmentID); err != nil {
				txRows.Close()
				return err
			}
			if discovered[deliveryID] != enrolmentID {
				txRows.Close()
				return ErrNotFound
			}
			byDelivery[deliveryID] = enrolmentID
		}
		txRows.Close()
		if err := txRows.Err(); err != nil {
			return err
		}
		if len(byDelivery) != len(deliveries) {
			return ErrNotFound
		}
		targets := make([]devicescope.Target, 0, len(deliveries))
		for _, delivery := range deliveries {
			enrolment := byDelivery[delivery]
			targets = append(targets, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
		}
		if sc.restricted {
			decision, err := auth.Decide(ctx, tx, sc.actor, opCatalogueRetry, targets...)
			if err != nil {
				return err
			}
			if decision.Result == auth.Invisible {
				return ErrNotFound
			}
			if decision.Result != auth.Permit {
				return ErrForbidden
			}
			for _, delivery := range deliveries {
				enrolment := byDelivery[delivery]
				_, covered, err := enrolmentCoveredByItemOfferOrAssignment(ctx, tx, itemID, uuid.Nil, enrolment, false)
				if err != nil {
					return err
				}
				if !covered {
					return ErrForbidden
				}
			}
		}
		if scope == nil {
			return ErrNotFound
		}
		if err := auth.RecordAgentResource(ctx, tx, itemID.String()); err != nil {
			return err
		}
		for _, delivery := range deliveries {
			enrolment := byDelivery[delivery]
			evaluated, err := s.evaluateForRetry(ctx, tx, scope, itemID, assignmentID, enrolment, now, limits)
			if err != nil {
				return err
			}
			if evaluated == nil {
				// An uncovered target must not partially reset a bulk retry.
				if len(deliveries) > 1 {
					return ErrForbidden
				}
				continue
			}
			latest := evaluated.status.LatestAttempt
			if !evaluated.status.Retryable || latest.Delivery.ID != delivery.String() {
				continue
			}
			changed, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_delivery_attempts SET retry_reset=true WHERE delivery_id=$1 AND NOT retry_reset`, delivery)
			if err != nil {
				return err
			}
			if changed.RowsAffected() == 0 {
				continue
			}
			if err := s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueDeliveryRetried,
				Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID, Revision: evaluated.desired.id,
				Assignment: assignmentID, Target: enrolment, Delivery: delivery, At: now}); err != nil {
				return err
			}
			reset++
		}
		if reset > 0 {
			return cataloguewake.Signal(ctx, tx)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return reset, nil
}

func (s *Service) retryDeliveryTx(ctx context.Context, tx pgx.Tx, session auth.Session, who actor, itemID, assignmentID, delivery uuid.UUID, limits Limits) (bool, error) {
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
	if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
		return false, err
	}
	now, sc, err := who.resolveScope(ctx, tx, session, opCatalogueRetry, authz.OperationsCreate, auth.LockUpdate)
	if err != nil {
		return false, err
	}
	if sc.restricted {
		decision, err := auth.Decide(ctx, tx, sc.actor, opCatalogueRetry, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
		if err != nil {
			return false, err
		}
		if decision.Result == auth.Invisible {
			return false, ErrNotFound
		}
		if decision.Result != auth.Permit {
			return false, ErrForbidden
		}
		_, covered, err := enrolmentCoveredByItemOfferOrAssignment(ctx, tx, itemID, uuid.Nil, enrolment, false)
		if err != nil {
			return false, err
		}
		if !covered {
			return false, ErrForbidden
		}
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
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return err
		}
		now, sc, err := who.resolveScope(ctx, tx, session, opCatalogueStepRetry, authz.OperationsCreate, auth.LockUpdate)
		if err != nil {
			return err
		}
		if !known {
			return ErrNotFound
		}
		if sc.restricted {
			if _, err := loadCatalogueItem(ctx, tx, itemID, true); err != nil {
				return err
			}
			decision, err := auth.Decide(ctx, tx, sc.actor, opCatalogueStepRetry, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
			if err != nil {
				return err
			}
			if decision.Result == auth.Invisible {
				return ErrNotFound
			}
			if decision.Result != auth.Permit {
				return ErrForbidden
			}
			visible, err := itemVisibleToScope(ctx, tx, sc, itemID)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
			_, covered, err := enrolmentCoveredByItemOfferOrAssignment(ctx, tx, itemID, uuid.Nil, enrolment, false)
			if err != nil {
				return err
			}
			if !covered {
				return ErrForbidden
			}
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
