package compliance

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type BreachReview struct {
	Violation
	AcceptedAt           time.Time                  `json:"acceptedAt"`
	Operation            string                     `json:"operation"`
	TargetKind           string                     `json:"targetKind"`
	TargetIdentity       string                     `json:"targetIdentity"`
	InventoryCollectedAt *time.Time                 `json:"inventoryCollectedAt"`
	Changes              []BreachChange             `json:"changes"`
	StatusAfterClearance string                     `json:"statusAfterClearance"`
	SmartGroupChanges    []groups.ConformanceChange `json:"smartGroupChanges"`
}

type BreachChange struct {
	Kind       string `json:"kind"`
	Identity   string `json:"identity"`
	ChangeKind string `json:"changeKind"`
	Admission  string `json:"admission"`
	Presence   string `json:"presence"`
}

func (service *Service) ReviewBreach(ctx context.Context, session auth.Session, deviceID string, smartGroups *groups.Service) (BreachReview, error) {
	if service == nil || service.pool == nil || smartGroups == nil {
		return BreachReview{}, ErrUnavailable
	}
	device, err := canonicalUUID(deviceID)
	if err != nil {
		return BreachReview{}, err
	}
	var review BreachReview
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := authorizeBreach(ctx, tx, session, device, false)
		if err != nil {
			return err
		}
		review, err = activeBreach(ctx, tx, device)
		if err != nil {
			return err
		}
		review.Changes, err = breachChanges(ctx, tx, device, review)
		if err != nil {
			return err
		}
		review.SmartGroupChanges, err = smartGroups.PreviewHomebrewConformance(ctx, tx, session, device, review.StatusAfterClearance, now)
		if err != nil {
			return ErrUnavailable
		}
		return nil
	})
	return review, err
}

func activeBreach(ctx context.Context, tx pgx.Tx, device uuid.UUID) (BreachReview, error) {
	var review BreachReview
	var execution uuid.UUID
	var clean bool
	err := tx.QueryRow(ctx, `
		SELECT breach.execution_id, breach.outcome, breach.accepted_at, breach.operation,
		       breach.target_kind, breach.target_identity, inventory.collected_at,
		       EXISTS(SELECT 1 FROM homebrew_containment_reports AS later
		              WHERE later.device_id=state.device_id AND later.accepted_at>breach.accepted_at
		                AND later.outcome='executed-contained')
		FROM device_homebrew_compliance_state AS state
		JOIN homebrew_containment_reports AS breach ON breach.device_id=state.device_id
		     AND breach.accepted_at=state.last_violation_at
		     AND breach.outcome IN ('containment-breach', 'containment-unknown')
		LEFT JOIN device_homebrew_inventory_heads AS inventory ON inventory.device_id=state.device_id
		     AND inventory.accepted_at>=breach.accepted_at AND inventory.collected_at>=breach.accepted_at
		WHERE state.device_id=$1 AND state.status='non-compliant'`, device).Scan(
		&execution, &review.Outcome, &review.AcceptedAt, &review.Operation, &review.TargetKind,
		&review.TargetIdentity, &review.InventoryCollectedAt, &clean)
	if errors.Is(err, pgx.ErrNoRows) {
		return BreachReview{}, ErrNotFound
	}
	if err != nil || execution == uuid.Nil {
		return BreachReview{}, ErrUnavailable
	}
	review.ExecutionID = execution.String()
	review.StatusAfterClearance = "not-evaluated"
	if clean {
		review.StatusAfterClearance = "compliant"
	}
	return review, nil
}

func breachChanges(ctx context.Context, tx pgx.Tx, device uuid.UUID, review BreachReview) ([]BreachChange, error) {
	rows, err := tx.Query(ctx, `
		SELECT change.kind, change.identity, change.change_kind, change.admission,
		       CASE WHEN NOT $3::boolean THEN 'unknown'
		            WHEN EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages AS package
		                         WHERE package.device_id=change.device_id AND package.kind=change.kind
		                           AND CASE WHEN package.tap_key='' THEN package.token
		                                    ELSE package.tap_key || '/' || package.token END = change.identity)
		            THEN 'installed' ELSE 'not-installed' END
		FROM homebrew_containment_unexpected_changes AS change
		WHERE change.device_id=$1 AND change.execution_id=$2
		ORDER BY change.kind, change.identity`, device, review.ExecutionID, review.InventoryCollectedAt != nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	changes := []BreachChange{}
	for rows.Next() {
		var change BreachChange
		if err := rows.Scan(&change.Kind, &change.Identity, &change.ChangeKind, &change.Admission, &change.Presence); err != nil {
			return nil, ErrUnavailable
		}
		changes = append(changes, change)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return changes, nil
}

func (service *Service) ClearBreach(ctx context.Context, session auth.Session, deviceID, executionID, reason string) error {
	if service == nil || service.pool == nil || service.appender == nil {
		return ErrUnavailable
	}
	device, err := canonicalUUID(deviceID)
	if err != nil {
		return err
	}
	execution, err := canonicalUUID(executionID)
	if err != nil {
		return err
	}
	reason = strings.TrimSpace(reason)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return ErrUnavailable
	}
	if reason == "" || uint64(len(reason)) > limits.HomebrewClearanceReasonUTF8Bytes ||
		!utf8.ValidString(reason) || strings.ContainsFunc(reason, unicode.IsControl) {
		return ErrInvalidInput
	}

	return store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := authorizeBreach(ctx, tx, session, device, true)
		if err != nil {
			return err
		}
		// Reports and clearances both take the active endpoint row first.
		// Read the reviewed revision only after that lock has been acquired.
		var locked uuid.UUID
		err = tx.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 AND status='active' FOR UPDATE`, device).Scan(&locked)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		var updatedAt time.Time
		err = tx.QueryRow(ctx, `
			SELECT updated_at FROM device_homebrew_compliance_state
			WHERE device_id=$1 AND status='non-compliant' FOR UPDATE`, device).Scan(&updatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		review, err := activeBreach(ctx, tx, device)
		if err != nil {
			return ErrUnavailable
		}
		if review.ExecutionID != execution.String() {
			return ErrConflict
		}
		actor, err := canonicalUUID(session.UserID)
		if err != nil {
			return ErrForbidden
		}
		clearedAt := nextComplianceAcceptedAt(now, updatedAt)
		if _, err := tx.Exec(ctx, `
			INSERT INTO homebrew_containment_clearances(device_id, execution_id, actor_user_id, cleared_at, reason)
			VALUES ($1,$2,$3,$4,$5)`, device, execution, actor, clearedAt, reason); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `
			UPDATE device_homebrew_compliance_state
			SET status=$2, first_violation_at=NULL, last_violation_at=NULL, updated_at=$3
			WHERE device_id=$1`, device, review.StatusAfterClearance, clearedAt); err != nil {
			return ErrUnavailable
		}
		event, err := audit.NewHomebrewContainmentCleared(actor, device, execution, clearedAt, review.StatusAfterClearance)
		if err != nil || service.appender.Append(ctx, tx, event) != nil {
			return ErrUnavailable
		}
		return nil
	})
}

func authorizeBreach(ctx context.Context, tx pgx.Tx, session auth.Session, device uuid.UUID, write bool) (time.Time, error) {
	if session.AgentGrant != nil || session.Scope != authz.GeneralSession {
		return time.Time{}, ErrForbidden
	}
	user, userErr := canonicalUUID(session.UserID)
	sid, sessionErr := canonicalUUID(session.ID)
	if userErr != nil || sessionErr != nil {
		return time.Time{}, ErrForbidden
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	require := auth.RequireOIDCAdministrativeSessionRead
	if write {
		require = auth.RequireNativeAdministrativeSession
	}
	if err := require(ctx, tx, user, sid, now); err != nil {
		return time.Time{}, ErrForbidden
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
	if err != nil {
		return time.Time{}, ErrForbidden
	}
	operation := auth.Operation{Key: "compliance.breach", AnyOf: []auth.Requirement{{
		All: []authz.Capability{authz.FleetRead}, Presets: authz.AdministrativePresets(), PersonOnly: true,
	}}}
	fleet, err := auth.Decide(ctx, tx, actor, operation)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	if fleet.Result != auth.Permit {
		return time.Time{}, ErrForbidden
	}
	decision, err := auth.Decide(ctx, tx, actor, operation, devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device})
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	if decision.Result == auth.Invisible {
		return time.Time{}, ErrNotFound
	}
	if decision.Result != auth.Permit {
		return time.Time{}, ErrForbidden
	}
	return now, nil
}
