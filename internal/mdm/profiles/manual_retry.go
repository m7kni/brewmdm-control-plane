package profiles

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
)

// DeliveryIssue separates historical refusal evidence from the current action state.
type DeliveryIssue struct {
	ActionID          string    `json:"actionId"`
	ProfileIdentifier string    `json:"profileIdentifier"`
	Action            string    `json:"action"`
	State             string    `json:"state"`
	FailedCommandUUID string    `json:"failedCommandUuid"`
	Status            string    `json:"status"`
	ObservedAt        time.Time `json:"observedAt"`
	ErrorCode         *int64    `json:"errorCode,omitempty"`
}

// OptionalDeliveryIssue scans the nullable side of a left join against the issues view.
type OptionalDeliveryIssue struct {
	id, identifier, action, state, command, status *string
	observedAt                                     *time.Time
	raw                                            []byte
}

// ScanAfter appends the issue fields to a row's scan destinations.
func (issue *OptionalDeliveryIssue) ScanAfter(columns ...any) []any {
	return append(columns, &issue.id, &issue.identifier, &issue.action, &issue.state, &issue.command, &issue.status, &issue.observedAt, &issue.raw)
}

// Value returns only the safe, value-free refusal projection.
func (issue *OptionalDeliveryIssue) Value() *DeliveryIssue {
	if issue.id == nil {
		return nil
	}
	return &DeliveryIssue{ActionID: *issue.id, ProfileIdentifier: *issue.identifier, Action: *issue.action, State: *issue.state, FailedCommandUUID: *issue.command, Status: *issue.status, ObservedAt: issue.observedAt.UTC(), ErrorCode: deliveryErrorCode(issue.raw)}
}

// deliveryErrorCode returns only an Apple error code, never free text or result bytes.
func deliveryErrorCode(raw []byte) *int64 {
	var result struct {
		ErrorChain []struct{ ErrorCode *int64 }
	}
	if plist.Unmarshal(raw, &result) != nil {
		return nil
	}
	for _, detail := range result.ErrorChain {
		if detail.ErrorCode != nil && *detail.ErrorCode >= math.MinInt32 && *detail.ErrorCode <= math.MaxInt32 {
			return detail.ErrorCode
		}
	}
	return nil
}

type manualRetryStore interface {
	RetryDelivery(context.Context, auth.Session, string, string, string) error
	DeliveryIssues(context.Context, auth.Session, string) ([]DeliveryIssue, error)
}

// RetryDelivery requests one retry of an exact failed command, not a new assignment.
func (service *Service) RetryDelivery(ctx context.Context, session auth.Session, enrolment, action, command string) error {
	store, ok := service.store.(manualRetryStore)
	if !ok {
		return ErrInvalidDelivery
	}
	return store.RetryDelivery(ctx, session, enrolment, action, command)
}

// DeliveryIssues reads current profile route actions with prior device refusals.
func (service *Service) DeliveryIssues(ctx context.Context, session auth.Session, enrolment string) ([]DeliveryIssue, error) {
	store, ok := service.store.(manualRetryStore)
	if !ok {
		return nil, ErrInvalidDelivery
	}
	return store.DeliveryIssues(ctx, session, enrolment)
}

func (store *PostgresStore) DeliveryIssues(ctx context.Context, session auth.Session, enrolmentID string) ([]DeliveryIssue, error) {
	enrolment, err := parseUUID(enrolmentID)
	if err != nil || store == nil || store.pool == nil {
		return nil, ErrInvalidDelivery
	}
	issues := []DeliveryIssue{}
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireCapability(ctx, tx, session, authz.OperationsRead, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT action_id::text,profile_identifier,action,state,failed_command_uuid,status,received_at,raw_payload
FROM mdm_profile_delivery_issues WHERE enrolment_id=$1 ORDER BY profile_identifier,action_id`, enrolment)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var issue DeliveryIssue
			var raw []byte
			if err := rows.Scan(&issue.ActionID, &issue.ProfileIdentifier, &issue.Action, &issue.State, &issue.FailedCommandUUID, &issue.Status, &issue.ObservedAt, &raw); err != nil {
				return err
			}
			issue.ObservedAt = issue.ObservedAt.UTC()
			issue.ErrorCode = deliveryErrorCode(raw)
			issues = append(issues, issue)
		}
		return rows.Err()
	})
	return issues, err
}

func requireProfileRetryAuthority(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant != nil {
		return RequireAgentProfileAuthority(ctx, tx, session)
	}
	return requireCapability(ctx, tx, session, authz.OperationsCreate, true)
}

func (store *PostgresStore) RetryDelivery(ctx context.Context, session auth.Session, enrolmentID, actionID, failedCommandUUID string) error {
	if store == nil || store.pool == nil || store.appender == nil || !canonicalid.Valid(enrolmentID) || !canonicalid.Valid(actionID) || !canonicalid.Valid(failedCommandUUID) {
		return ErrInvalidDelivery
	}
	enrolment, action := mustUUID(enrolmentID), mustUUID(actionID)
	return storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireProfileRetryAuthority(ctx, tx, session); err != nil {
			return err
		}
		if _, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
			return classifyProfileError(err)
		}
		if err := requireProfileRetryAuthority(ctx, tx, session); err != nil {
			return err
		}
		if err := RequireAssignmentScope(ctx, tx, session, enrolment); err != nil {
			return err
		}
		var assignment uuid.UUID
		var route string
		var generation int64
		err := tx.QueryRow(ctx, `SELECT p.id,p.generation,p.desired_route
FROM mdm_profile_route_actions a JOIN mdm_profile_assignments p ON p.id=a.assignment_id AND p.generation=a.generation
JOIN mdm_enrolments e ON e.id=p.enrolment_id AND e.enabled AND NOT e.checked_out
JOIN mdm_profile_intent_receipts r ON r.id=p.authority_receipt_id AND r.assignment_id=p.id AND r.generation=p.generation
 AND r.desired_present=p.desired_present AND r.desired_profile_id IS NOT DISTINCT FROM p.desired_profile_id
WHERE e.id=$1 AND a.id=$2 AND p.transition_state<>'absent' FOR UPDATE OF a,p`, enrolment, action).Scan(&assignment, &generation, &route)
		if err != nil {
			return classifyProfileError(err)
		}
		var state, command string
		var failedPosition int64
		err = tx.QueryRow(ctx, `SELECT state,failed_command_uuid,failed_queue_position FROM mdm_profile_delivery_issues WHERE action_id=$1`, action).Scan(&state, &command, &failedPosition)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if (state != "parked" && state != "failed") || command != failedCommandUUID {
			return ErrConflict
		}
		auditCtx := ctx
		if session.AgentGrant != nil {
			auditCtx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
			if err := auth.RecordAgentResource(ctx, tx, action.String()); err != nil {
				return err
			}
		}
		return armProfileRetryTx(auditCtx, tx, store.appender, session, action, assignment, generation, route, failedPosition)
	})
}

func armProfileRetryTx(ctx context.Context, tx pgx.Tx, appender audit.Appender, session auth.Session, action, assignment uuid.UUID, generation int64, route string, failedPosition int64) error {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	// Record which refusal has been consumed, not the process's clock. The
	// worker still has to recheck the receipt, route, target and issued rights.
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET manual_retry_from_position=$2,retry_count=0,retry_after=NULL,updated_at=$3 WHERE id=$1`, action, failedPosition, now); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=NULL WHERE id=$1`, assignment); err != nil {
		return err
	}
	entry, err := audit.NewMDMProfileIntentEvent(audit.MDMProfileDeliveryRetryRequested, session.UserID, assignment.String(), generation, route, now)
	if err != nil {
		return err
	}
	return appender.Append(ctx, tx, entry)
}
