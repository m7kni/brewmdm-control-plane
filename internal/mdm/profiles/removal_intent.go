package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

func (store *PostgresStore) removeAssignmentTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, current persistedAssignment, enrolment uuid.UUID, identifier, commandUUID string, payload []byte, key, fingerprint [sha256.Size]byte, target schema.Target, now time.Time) (Removal, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return Removal{}, err
	}
	result := Removal{EnrolmentID: enrolment.String(), PayloadIdentifier: identifier, RequestedAt: now, State: "queued"}
	// Assigned profiles use the same fresh authority as profile upload.
	if err := requireProfileRemovalAuthority(ctx, tx, session); err != nil {
		return Removal{}, err
	}
	var oldFingerprint []byte
	var response []byte
	err := tx.QueryRow(ctx, `SELECT request_fingerprint,response FROM mdm_profile_intent_receipts WHERE idempotency_digest=$1`, key[:]).Scan(&oldFingerprint, &response)
	if err == nil {
		if !bytes.Equal(oldFingerprint, fingerprint[:]) {
			return Removal{}, ErrConflict
		}
		if err := json.Unmarshal(response, &result); err != nil || result.EnrolmentID == "" {
			return Removal{}, ErrInvalidDelivery
		}
		return result, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Removal{}, err
	}
	var present bool
	var raw []byte
	var profileID uuid.UUID
	var source string
	err = tx.QueryRow(ctx, `SELECT assignment.desired_present,profile.id,profile.raw_profile,profile.source FROM mdm_profile_assignments assignment
JOIN mdm_profiles profile ON profile.id=COALESCE(assignment.desired_profile_id,assignment.effective_profile_id,(SELECT action.profile_id FROM mdm_profile_route_actions action WHERE action.assignment_id=assignment.id ORDER BY action.generation DESC,action.created_at LIMIT 1)) WHERE assignment.id=$1`, current.id).Scan(&present, &profileID, &raw, &source)
	if err != nil {
		return Removal{}, err
	}
	if source == "editor_filevault" && session.AgentGrant != nil {
		if err := auth.RequireAgentOwnerGrant(ctx, tx, session, authz.OperationsCreate, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return Removal{}, ErrForbidden
			}
			return Removal{}, err
		}
	}
	// The authority union can contain larger immutable versions than this one.
	validator, err := NewValidator(16 << 20)
	if err != nil {
		return Removal{}, err
	}
	profile, err := validator.Validate(raw, target)
	if err != nil {
		return Removal{}, err
	}
	setDigest, err := profileAuthorityForPresentation(ctx, tx, validator, enrolment, profile, target, current.visibleName != "")
	if err != nil {
		return Removal{}, err
	}
	generation := current.generation
	if present {
		generation++
	}
	receiptID := uuid.New()
	// An agent removal is recorded against the credential use, never a browser
	// session: the receipt constraint requires exactly one of the two.
	var agentUse *uuid.UUID
	var sessionID uuid.UUID
	if session.AgentGrant != nil {
		agentUse = &session.AgentGrant.UseID
	} else {
		sessionID = mustUUID(session.ID)
	}
	finish := func() (Removal, error) {
		return result, insertIntentReceipt(ctx, tx, receiptID, key, fingerprint, current.id, generation, mustUUID(session.UserID), sessionID, agentUse, false, setDigest, now, result)
	}
	if !present {
		result.State = current.state
		return finish()
	}
	predecessor, err := retireProfileGenerationTx(ctx, tx, current.id, generation, now)
	if err != nil {
		return Removal{}, err
	}
	state, action, requestType := "imperative_remove_pending", "remove", "RemoveProfile"
	if current.declarationID != uuid.Nil {
		state, action, requestType = "declarative_withdrawal_observation_pending", "withdrawal_observation", "ProfileList"
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET desired_present=false,desired_profile_id=NULL,generation=$2,transition_state=$3,authority_receipt_id=$4,blocking_predecessor_queue_id=$5,retry_after=NULL,updated_at=$6 WHERE id=$1`, current.id, generation, state, receiptID, predecessor, now); err != nil {
		return Removal{}, err
	}
	if err := recordProfileRouteAuditTx(ctx, tx, "mdm.profile.intent-saved", mustUUID(session.UserID), current.id, generation, current.route); err != nil {
		return Removal{}, err
	}
	if predecessor.Valid {
		result.State = state
		return finish()
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolment, requestType, action == "withdrawal_observation"); err != nil {
		if errors.Is(err, ErrForbidden) && action == "withdrawal_observation" {
			result.State = state
			return finish()
		}
		return Removal{}, err
	}
	if action == "withdrawal_observation" {
		profileID, err = profileForDeclarationTx(ctx, tx, current.declarationID, identifier)
		if err != nil {
			return Removal{}, err
		}
		payload, err = profileListCommand(commandUUID)
		if err != nil {
			return Removal{}, err
		}
	}
	actionID := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,state) VALUES($1,$2,$3,$4,$5,$6,'pending')`, actionID, current.id, generation, action, profileID, nullableUUID(current.declarationID)); err != nil {
		return Removal{}, err
	}
	queueID, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("standing profile assignment"), enrolment, current.id, generation, actionID, profileID, current.declarationID, commandUUID, requestType, payload, now)
	if err != nil {
		return Removal{}, err
	}
	if action == "withdrawal_observation" {
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET pre_observation_queue_id=$2 WHERE id=$1`, actionID, queueID); err != nil {
			return Removal{}, err
		}
	}
	result.CommandUUID = commandUUID
	result.State = state
	if action == "remove" {
		entry, err := audit.NewMDMProfileRemovalRequested(session.UserID, enrolment.String(), identifier, commandUUID, now)
		if err != nil {
			return Removal{}, err
		}
		if err := store.appender.Append(ctx, tx, entry); err != nil {
			return Removal{}, err
		}
	}
	return finish()
}

// recordQueuedRemovalTx records a removal that could not be queued when it was
// asked for, now that its command is. It names the person or the agent use that
// asked. A layer or patcher assignment has no such request, and records none.
func (store *PostgresStore) recordQueuedRemovalTx(ctx context.Context, tx pgx.Tx, enrolment, assignment uuid.UUID, identifier, commandUUID string) error {
	var actor, use uuid.NullUUID
	err := tx.QueryRow(ctx, `SELECT receipt.actor_user_id,receipt.agent_use_id FROM mdm_profile_assignments assignment JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id WHERE assignment.id=$1 AND assignment.owner='direct'`, assignment).Scan(&actor, &use)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !actor.Valid {
		return nil
	}
	if err != nil {
		return err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	entry, err := audit.NewMDMProfileRemovalRequested(actor.UUID.String(), enrolment.String(), identifier, commandUUID, now)
	if err != nil {
		return err
	}
	if use.Valid {
		ctx = audit.WithAgentUse(ctx, use.UUID)
	}
	return store.appender.Append(ctx, tx, entry)
}

func retireProfileGenerationTx(ctx context.Context, tx pgx.Tx, assignment uuid.UUID, generation int64, now time.Time) (pgtype.UUID, error) {
	predecessors, err := retireProfileGenerationsTx(ctx, tx, []uuid.UUID{assignment}, []int64{generation}, now)
	return predecessors[assignment], err
}

// retireProfileGenerationsTx ends the work of every generation before the given
// one of each assignment, and returns the commands that the new generations must
// wait for. Its statements do not grow with the assignments.
func retireProfileGenerationsTx(ctx context.Context, tx pgx.Tx, assignments []uuid.UUID, generations []int64, now time.Time) (map[uuid.UUID]pgtype.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT assignment.id,assignment.generation,assignment.desired_route,assignment.blocking_predecessor_queue_id FROM mdm_profile_assignments assignment
JOIN unnest($1::uuid[],$2::bigint[]) AS next(id,generation) ON next.id=assignment.id WHERE assignment.generation<next.generation ORDER BY assignment.enrolment_id,assignment.id FOR UPDATE OF assignment`, assignments, generations)
	if err != nil {
		return nil, err
	}
	predecessors, retired := map[uuid.UUID]pgtype.UUID{}, []routeAuditSubject{}
	var id uuid.UUID
	var generation int64
	var route string
	var predecessor pgtype.UUID
	if _, err := pgx.ForEachRow(rows, []any{&id, &generation, &route, &predecessor}, func() error {
		retired = append(retired, routeAuditSubject{assignment: id, generation: generation, route: Route(route)})
		// Only releasePredecessorTx may clear this device-effect barrier. A new
		// authorized intent cannot replace it merely because its queue is terminal.
		if predecessor.Valid {
			predecessors[id] = predecessor
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := recordProfileRouteAuditsTx(ctx, tx, "mdm.profile.generation-retired", uuid.Nil, retired); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_enrolment_queue queue SET state='parked',parked_at=$3,park_reason='profile_generation_superseded',updated_at=$3 FROM mdm_profile_command_ownership ownership JOIN unnest($1::uuid[],$2::bigint[]) AS next(id,generation) ON next.id=ownership.assignment_id WHERE ownership.queue_id=queue.id AND ownership.generation<next.generation AND queue.state='queued'`, assignments, generations, now); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions action SET state='parked',updated_at=$3 FROM unnest($1::uuid[],$2::bigint[]) AS next(id,generation) WHERE action.assignment_id=next.id AND action.generation<next.generation AND action.state='pending' AND NOT EXISTS(SELECT 1 FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id WHERE ownership.action_id=action.id AND queue.state='in_flight')`, assignments, generations, now); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT ON (ownership.assignment_id) ownership.assignment_id,queue.id FROM mdm_enrolment_queue queue JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=queue.id JOIN unnest($1::uuid[],$2::bigint[]) AS next(id,generation) ON next.id=ownership.assignment_id WHERE ownership.generation<next.generation AND queue.state='in_flight' ORDER BY ownership.assignment_id,ownership.generation DESC`, assignments, generations)
	if err != nil {
		return nil, err
	}
	_, err = pgx.ForEachRow(rows, []any{&id, &predecessor}, func() error {
		if !predecessors[id].Valid {
			predecessors[id] = predecessor
		}
		return nil
	})
	return predecessors, err
}
