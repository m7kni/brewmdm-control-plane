package profiles

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type persistedAssignment struct {
	visibleName   string
	id            uuid.UUID
	generation    int64
	profileID     uuid.UUID
	route         Route
	state         string
	declarationID uuid.UUID
	owner         string
}

// persistValidatedIntentTx is the single write boundary for a validated
// profile intent. Route selection, immutable profile persistence, assignment
// generation, native command ownership and the authority receipt commit in
// the caller's one transaction.
func (store *PostgresStore) persistValidatedIntentTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, profile Profile, profileID, enrolment uuid.UUID, commandUUID string, installPayload []byte, idempotencyDigest, requestFingerprint, authorisedSetDigest [sha256.Size]byte, input RouteInputs, decision RouteDecision, now time.Time, source string) (Delivery, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return Delivery{}, err
	}
	actor, err := canonicalid.Read(session.UserID)
	if err != nil {
		return Delivery{}, ErrForbidden
	}
	var sessionID uuid.UUID
	var agentUse *uuid.UUID
	if session.AgentGrant != nil {
		agentUse = &session.AgentGrant.UseID
	} else {
		sessionID, err = canonicalid.Read(session.ID)
		if err != nil {
			return Delivery{}, ErrForbidden
		}
	}

	current, exists, err := loadProfileAssignment(ctx, tx, enrolment, profile.ProfileIdentifier)
	if err != nil {
		return Delivery{}, err
	}
	// A live automatic assignment may hold an installed native profile or a
	// predecessor command even without a declaration. It cannot become an offer.
	if exists && (current.visibleName == "") != (input.VisibleName == "") {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT `+activeProfileAssignment+` FROM mdm_profile_assignments a WHERE a.id=$1`, current.id).Scan(&active); err != nil {
			return Delivery{}, err
		}
		if active || current.declarationID != uuid.Nil {
			return Delivery{}, ErrConflict
		}
	}
	sameIntent := exists && current.visibleName == input.VisibleName && current.profileID == profileID && current.route == decision.Route
	if sameIntent && current.declarationID != uuid.Nil && decision.Route == RouteDeclarative {
		changed, err := profileTransportChanged(ctx, tx, current.declarationID, input)
		if err != nil {
			return Delivery{}, err
		}
		sameIntent = !changed
	}
	if exists && !sameIntent && session.AgentGrant != nil {
		if err := RequireAgentProfileAuthority(ctx, tx, session); err != nil {
			return Delivery{}, err
		}
	}
	if sameIntent {
		result := deliveryProjection(profile, profileID, current, "", now)
		result.Source = source
		if err := insertIntentReceipt(ctx, tx, uuid.New(), idempotencyDigest, requestFingerprint, current.id, current.generation, actor, sessionID, agentUse, false, authorisedSetDigest, now, result); err != nil {
			return Delivery{}, err
		}
		return result, nil
	}

	assignmentID, generation := uuid.New(), int64(1)
	var predecessor pgtype.UUID
	if exists {
		assignmentID, generation = current.id, current.generation+1
		// Superseded commands which have not reached the device are terminally
		// parked. Served commands remain a barrier until an accepted observation,
		// even after the native command itself has reached a terminal state.
		predecessor, err = retireProfileGenerationTx(ctx, tx, assignmentID, generation, now)
		if err != nil {
			return Delivery{}, fmt.Errorf("park superseded profile commands: %w", err)
		}
	}

	state := "imperative_install_pending"
	if decision.Route == RouteDeclarative {
		state = "declarative_apply_pending"
	} else if exists && current.declarationID != uuid.Nil {
		state = "declarative_withdrawal_observation_pending"
	}
	digest := RouteInputDigest(input, decision)
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_assignments
(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,blocking_predecessor_queue_id,retry_after,presentation,visible_name)
VALUES($1,$2,$3,$4,true,$5,$6,$7,$8,$9,$10,NULL,CASE WHEN $12::text='' THEN 'automatic' ELSE 'interactive' END,NULLIF($12,''))
ON CONFLICT (enrolment_id,profile_identifier) DO UPDATE SET presentation=EXCLUDED.presentation,visible_name=EXCLUDED.visible_name,desired_profile_id=EXCLUDED.desired_profile_id,desired_present=true,desired_route=EXCLUDED.desired_route,route_reason=EXCLUDED.route_reason,route_input_digest=EXCLUDED.route_input_digest,generation=EXCLUDED.generation,transition_state=EXCLUDED.transition_state,authority_receipt_id=NULL,blocking_predecessor_queue_id=EXCLUDED.blocking_predecessor_queue_id,retry_after=NULL,updated_at=$11`, assignmentID, enrolment, profile.ProfileIdentifier, profileID, string(decision.Route), string(decision.Reason), digest[:], generation, state, predecessor, now, input.VisibleName); err != nil {
		return Delivery{}, fmt.Errorf("persist profile assignment: %w", err)
	}

	receiptID := uuid.New()
	finish := func(result Delivery) (Delivery, error) {
		result.Source = source
		return result, insertIntentReceipt(ctx, tx, receiptID, idempotencyDigest, requestFingerprint, assignmentID, generation, actor, sessionID, agentUse, false, authorisedSetDigest, now, result)
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET authority_receipt_id=$2 WHERE id=$1`, assignmentID, receiptID); err != nil {
		return Delivery{}, fmt.Errorf("bind profile authority receipt: %w", err)
	}
	for _, event := range []string{"mdm.profile.intent-saved", "mdm.profile.route-selected"} {
		if err := recordProfileRouteAuditTx(ctx, tx, event, actor, assignmentID, generation, decision.Route); err != nil {
			return Delivery{}, fmt.Errorf("record profile route audit: %w", err)
		}
	}

	assignment := persistedAssignment{id: assignmentID, generation: generation, profileID: profileID, route: decision.Route, state: state}
	if predecessor.Valid {
		return finish(deliveryProjection(profile, profileID, assignment, "", now))
	}

	actionID := uuid.New()
	action := "install"
	requestType := "InstallProfile"
	payload := installPayload
	declarationID := uuid.Nil
	actionProfileID := profileID
	if state == "declarative_withdrawal_observation_pending" {
		if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolment, "ProfileList", true); err != nil {
			if errors.Is(err, ErrForbidden) {
				return finish(deliveryProjection(profile, profileID, assignment, "", now))
			}
			return Delivery{}, err
		}
		action, requestType = "withdrawal_observation", "ProfileList"
		declarationID = current.declarationID
		actionProfileID, err = profileForDeclarationTx(ctx, tx, declarationID, profile.ProfileIdentifier)
		if err != nil {
			return Delivery{}, err
		}
		commandUUID = uuid.NewString()
		payload, err = profileListCommand(commandUUID)
		if err != nil {
			return Delivery{}, err
		}
	} else if decision.Route == RouteDeclarative {
		if store.routing.ProfileOrigin == "" {
			return Delivery{}, ErrProfileHostUnavailable
		}
		declarationID, err = store.publishProfile(ctx, tx, scope, enrolment, assignmentID, profileID, current.declarationID, input, profile.Raw, false)
		if err != nil {
			return Delivery{}, fmt.Errorf("save legacy profile declaration: %w", err)
		}
		var token string
		if err := tx.QueryRow(ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolment).Scan(&token); err != nil {
			return Delivery{}, fmt.Errorf("read profile declaration token: %w", err)
		}
		payload, err = declarative.DeclarativeManagementCommand(commandUUID, token, now)
		if err != nil {
			return Delivery{}, err
		}
		action, requestType = "declarative_apply", "DeclarativeManagement"
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET profile_declaration_id=$2 WHERE id=$1`, assignmentID, declarationID); err != nil {
			return Delivery{}, fmt.Errorf("bind profile declaration: %w", err)
		}
		assignment.declarationID = declarationID
	}

	if _, err := tx.Exec(ctx, insertProfileRouteAction, actionID, assignmentID, generation, action, actionProfileID, nullableUUID(declarationID)); err != nil {
		return Delivery{}, fmt.Errorf("persist profile route action: %w", err)
	}
	right := authz.OperationsCreate
	if source == "raw_upload" && (input.VisibleName != "" || !FromSettingsForm(profile.Raw)) {
		right = authz.SoftwareManage
	}
	queueID, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Personal(actor, session.AgentUseID(), right), enrolment, assignmentID, generation, actionID, actionProfileID, declarationID, commandUUID, requestType, payload, now)
	if err != nil {
		return Delivery{}, err
	}
	_ = queueID
	if action == "withdrawal_observation" {
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET pre_observation_queue_id=$2 WHERE id=$1`, actionID, queueID); err != nil {
			return Delivery{}, err
		}
	}

	deliveryID := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_deliveries(id,profile_id,enrolment_id,command_uuid,source,requested_at,assignment_generation,selected_route,profile_declaration_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, deliveryID, profileID, enrolment, commandUUID, source, now, generation, string(decision.Route), nullableUUID(declarationID)); err != nil {
		return Delivery{}, fmt.Errorf("persist profile delivery: %w", err)
	}
	result := deliveryProjection(profile, profileID, assignment, commandUUID, now)
	result.Source = source
	result.ID = deliveryID.String()
	return finish(result)
}

func loadProfileAssignment(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, identifier string) (persistedAssignment, bool, error) {
	var result persistedAssignment
	var id, profileID, declarationID pgtype.UUID
	var route string
	err := tx.QueryRow(ctx, `SELECT id,generation,desired_profile_id,desired_route,transition_state,profile_declaration_id,owner,COALESCE(visible_name,'') FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2 FOR UPDATE`, enrolment, identifier).Scan(&id, &result.generation, &profileID, &route, &result.state, &declarationID, &result.owner, &result.visibleName)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, false, nil
	}
	if err != nil {
		return result, false, fmt.Errorf("load profile assignment: %w", err)
	}
	if result.owner != "direct" {
		return result, false, ErrConflict
	}
	result.id, result.profileID, result.route = fromPGUUID(id), fromPGUUID(profileID), Route(route)
	if declarationID.Valid {
		result.declarationID = fromPGUUID(declarationID)
	}
	return result, true, nil
}

func insertIntentReceipt(ctx context.Context, tx pgx.Tx, id uuid.UUID, idempotencyDigest, requestFingerprint [sha256.Size]byte, assignment uuid.UUID, generation int64, actor, session uuid.UUID, agentUse *uuid.UUID, owner bool, setDigest [sha256.Size]byte, now time.Time, response ...any) error {
	authority := "operations.create"
	if owner {
		authority = "native_owner"
	}
	encoded := []byte(`{}`)
	if len(response) == 1 {
		var err error
		encoded, err = json.Marshal(response[0])
		if err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,actor_user_id,actor_session_id,authority,authorised_profile_set_digest,created_at,desired_profile_id,desired_present,response,agent_use_id,presentation,visible_name) SELECT $1,$2,$3,$4,$5,$6,NULLIF($7::uuid,'00000000-0000-0000-0000-000000000000'::uuid),$8,$9,$10,desired_profile_id,desired_present,$11,$12,presentation,visible_name FROM mdm_profile_assignments WHERE id=$4`, id, idempotencyDigest[:], requestFingerprint[:], assignment, generation, actor, session, authority, setDigest[:], now, encoded, agentUse)
	if err != nil {
		return fmt.Errorf("persist profile intent receipt: %w", err)
	}
	return nil
}

func enqueueProfileCommand(ctx context.Context, store *PostgresStore, tx pgx.Tx, scope *mdm.TargetMutationScope, origin commandorigin.Origin, enrolment, assignment uuid.UUID, generation int64, actionID, profileID, declarationID uuid.UUID, commandUUID, requestType string, payload []byte, now time.Time) (uuid.UUID, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return uuid.Nil, err
	}
	if err := userenrollment.RefuseCommand(ctx, tx, enrolment, requestType); err != nil {
		return uuid.Nil, err
	}
	queries := mdmdb.New(store.pool).WithTx(tx)
	if _, err := queries.LockMDMEnrolmentQueuePosition(ctx, toPGUUID(enrolment)); err != nil {
		return uuid.Nil, err
	}
	position, err := queries.NextMDMQueuePosition(ctx, toPGUUID(enrolment))
	if err != nil {
		return uuid.Nil, err
	}
	commandID, queueID := uuid.New(), uuid.New()
	if err := commandorigin.Insert(ctx, tx, origin, commandID, commandUUID, requestType, payload, now.Add(7*24*time.Hour)); err != nil {
		return uuid.Nil, err
	}
	if err := queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: toPGUUID(queueID), EnrolmentID: toPGUUID(enrolment), CommandID: toPGUUID(commandID), QueuePosition: int64(position)}); err != nil {
		return uuid.Nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_command_ownership(queue_id,assignment_id,generation,action_id,profile_id,declaration_id,command_uuid) VALUES($1,$2,$3,$4,$5,$6,$7)`, queueID, assignment, generation, actionID, profileID, nullableUUID(declarationID), commandUUID); err != nil {
		return uuid.Nil, err
	}
	return queueID, nil
}

func deliveryProjection(profile Profile, profileID uuid.UUID, assignment persistedAssignment, commandUUID string, now time.Time) Delivery {
	result := Delivery{ProfileID: profileID.String(), ProfileIdentifier: profile.ProfileIdentifier, ProfileUUID: profile.ProfileUUID, DisplayName: profile.DisplayName, PayloadTypes: append([]string(nil), profile.PayloadTypes...), CommandUUID: commandUUID, Source: "raw_upload", RequestedAt: now, State: "queued", AssignmentID: assignment.id.String(), Generation: assignment.generation, SelectedRoute: string(assignment.route), TransitionState: assignment.state}
	if assignment.declarationID != uuid.Nil {
		result.DeclarationID = assignment.declarationID.String()
	}
	if commandUUID == "" {
		result.State = ""
	}
	return result
}

func nullableUUID(value uuid.UUID) any {
	if value == uuid.Nil {
		return nil
	}
	return value
}

// A pending desired replacement is not evidence of which immutable bytes the
// declaration installed. Witnesses always identify the declaration's version.
// The match ignores the host on purpose: a declaration stored under an earlier
// asset origin must still be withdrawable after the configured origin changes.
func profileForDeclarationTx(ctx context.Context, tx pgx.Tx, declaration uuid.UUID, identifier string) (uuid.UUID, error) {
	found, err := profilesForDeclarationsTx(ctx, tx, []uuid.UUID{declaration}, identifier)
	if err != nil {
		return uuid.Nil, err
	}
	profile, ok := found[declaration]
	if !ok {
		return uuid.Nil, pgx.ErrNoRows
	}
	return profile, nil
}

func profilesForDeclarationsTx(ctx context.Context, tx pgx.Tx, declarations []uuid.UUID, identifier string) (map[uuid.UUID]uuid.UUID, error) {
	found := make(map[uuid.UUID]uuid.UUID, len(declarations))
	if len(declarations) == 0 {
		return found, nil
	}
	rows, err := tx.Query(ctx, `SELECT declaration.id,profile.id FROM mdm_declarations declaration JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id LEFT JOIN mdm_declarations asset ON asset.identifier=revision.payload->>'ProfileAssetReference' AND asset.origin='profile_route' AND asset.declaration_type='com.apple.asset.data'
 LEFT JOIN mdm_declaration_revisions ar ON ar.id=asset.current_revision_id
 JOIN mdm_profiles profile ON profile.id=substring(COALESCE(revision.payload->>'ProfileURL',ar.payload#>>'{Reference,DataURL}') FROM '^https://[^/]+/mdm/v1/profiles/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')::uuid
 WHERE declaration.id=ANY($1::uuid[]) AND declaration.origin='profile_route' AND profile.profile_identifier=$2`, declarations, identifier)
	if err != nil {
		return nil, err
	}
	var declaration, profile uuid.UUID
	_, err = pgx.ForEachRow(rows, []any{&declaration, &profile}, func() error {
		found[declaration] = profile
		return nil
	})
	return found, err
}

var _ = storepkg.DatabaseNow

// profileActionOrigin follows the action across reconciliation. A manual
// retry has its own actor. Direct changes inherit the intent receipt and
// layer changes are owned by the published assignment.
func profileActionOrigin(ctx context.Context, tx pgx.Tx, action uuid.UUID) (commandorigin.Origin, error) {
	var retry, retryUse, actor, use uuid.NullUUID
	var assigned, present, visible bool
	var source string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT a.retry_requested_by,a.retry_agent_use_id,p.owner IN ('layer','patcher'),r.actor_user_id,r.agent_use_id,
 p.desired_present,COALESCE(p.visible_name,'')<>'',f.source,f.raw_profile
 FROM mdm_profile_route_actions a JOIN mdm_profile_assignments p ON p.id=a.assignment_id AND p.generation=a.generation
 JOIN mdm_profile_intent_receipts r ON r.id=p.authority_receipt_id
 JOIN mdm_profiles f ON f.id=a.profile_id WHERE a.id=$1`, action).Scan(&retry, &retryUse, &assigned, &actor, &use, &present, &visible, &source, &raw)
	if err != nil {
		return commandorigin.Origin{}, err
	}
	if retry.Valid {
		return commandorigin.Personal(retry.UUID, retryUse, authz.OperationsCreate), nil
	}
	if assigned {
		return commandorigin.Automatic("profile assignment"), nil
	}
	right := authz.OperationsCreate
	if present && source == "raw_upload" && (visible || !FromSettingsForm(raw)) {
		right = authz.SoftwareManage
	}
	return commandorigin.Personal(actor.UUID, use, right), nil
}
