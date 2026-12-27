package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// ErrReconcileDeferred means the locked assignment was deferred durably after
// rolling back its reconcile work. It carries no assignment or failure detail.
var ErrReconcileDeferred = errors.New("MDM profile reconcile deferred assignment")

// IsReconcileDeferred accepts only the bare committed outcome. A wrapped or
// joined error belongs to the ordinary failure path even if it contains it.
func IsReconcileDeferred(err error) bool {
	if _, wraps := err.(interface{ Unwrap() error }); wraps {
		return false
	}
	if _, joins := err.(interface{ Unwrap() []error }); joins {
		return false
	}
	if _, matches := err.(interface{ Is(error) bool }); matches {
		return false
	}
	return errors.Is(err, ErrReconcileDeferred)
}

const profileReconcileDelay = 30 * time.Second

// reconcilableAssignment leaves out an absent assignment, which needs nothing,
// except a direct one that is still wanted: an erase removed its effect. The
// composer owns the same recovery for its own assignments.
const reconcilableAssignment = `(assignment.transition_state<>'absent' OR (assignment.desired_present AND assignment.owner='direct'))`

// Reconcile reevaluates one assignment from locked current target facts. It
// preserves authorised bytes/presence and retains the device-observation barrier.
func (store *PostgresStore) Reconcile(ctx context.Context) error {
	if store == nil || store.pool == nil {
		return ErrInvalidDelivery
	}
	var deferred bool
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) (reconcileErr error) {
		var candidateAssignment, candidateEnrolment uuid.UUID
		var candidateChannel string
		err := tx.QueryRow(ctx, `SELECT assignment.id,assignment.enrolment_id,enrolment.device_channel_id FROM mdm_profile_assignments assignment JOIN mdm_enrolments enrolment ON enrolment.id=assignment.enrolment_id AND enrolment.enabled AND NOT enrolment.checked_out JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id AND receipt.assignment_id=assignment.id AND receipt.generation=assignment.generation AND receipt.desired_present=assignment.desired_present AND receipt.desired_profile_id IS NOT DISTINCT FROM assignment.desired_profile_id JOIN mdm_profiles profile ON profile.id=COALESCE(assignment.desired_profile_id,assignment.effective_profile_id,(SELECT action.profile_id FROM mdm_profile_route_actions action WHERE action.assignment_id=assignment.id ORDER BY action.generation DESC,action.created_at LIMIT 1)) WHERE `+reconcilableAssignment+` AND (assignment.retry_after IS NULL OR assignment.retry_after<=clock_timestamp()) ORDER BY assignment.updated_at,assignment.id LIMIT 1`).Scan(&candidateAssignment, &candidateEnrolment, &candidateChannel)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		acquired, err := mdm.TryLockDeviceChannel(ctx, tx, candidateChannel)
		if err != nil {
			return err
		}
		if !acquired {
			return nil
		}
		var stillBound bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1 AND device_channel_id=$2 AND enabled AND NOT checked_out)`, candidateEnrolment, candidateChannel).Scan(&stillBound); err != nil {
			return err
		}
		if !stillBound {
			return nil
		}
		scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{candidateEnrolment}})
		if err != nil {
			return err
		}
		var assignmentID, enrolmentID, receiptID uuid.UUID
		var priorPredecessor *uuid.UUID
		var priorRetryAfter pgtype.Timestamptz
		var generation int64
		var present bool
		var route, authority, owner, transition string
		var raw, rawDigest, capabilities, authorisedSet []byte
		input := RouteInputs{DeclarativeRouteEnabled: store.routing.DeclarativeEnabled, ProfileHostReady: store.routing.ProfileHostReady}
		err = tx.QueryRow(ctx, `SELECT assignment.id,assignment.enrolment_id,assignment.generation,assignment.desired_present,assignment.desired_route,receipt.id,receipt.authority,assignment.owner,profile.raw_profile,profile.raw_sha256,
EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state ddm WHERE ddm.enrolment_id=enrolment.id),`+statusfacts.CurrentCapabilitiesExpression("enrolment")+`,receipt.authorised_profile_set_digest,assignment.blocking_predecessor_queue_id,assignment.retry_after,assignment.transition_state
FROM mdm_profile_assignments assignment
JOIN mdm_enrolments enrolment ON enrolment.id=assignment.enrolment_id AND enrolment.enabled AND NOT enrolment.checked_out
JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id AND receipt.assignment_id=assignment.id AND receipt.generation=assignment.generation AND receipt.desired_present=assignment.desired_present AND receipt.desired_profile_id IS NOT DISTINCT FROM assignment.desired_profile_id
JOIN mdm_profiles profile ON profile.id=COALESCE(assignment.desired_profile_id,assignment.effective_profile_id,(SELECT action.profile_id FROM mdm_profile_route_actions action WHERE action.assignment_id=assignment.id ORDER BY action.generation DESC,action.created_at LIMIT 1))
WHERE assignment.id=$1 AND enrolment.id=$2 AND enrolment.device_channel_id=$3 AND `+reconcilableAssignment+` AND (assignment.retry_after IS NULL OR assignment.retry_after<=clock_timestamp())
FOR UPDATE OF assignment SKIP LOCKED`, candidateAssignment, candidateEnrolment, candidateChannel).Scan(&assignmentID, &enrolmentID, &generation, &present, &route, &receiptID, &authority, &owner, &raw, &rawDigest, &input.DDMEnabled, &capabilities, &authorisedSet, &priorPredecessor, &priorRetryAfter, &transition)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// Keep the existing transaction handle for scope.Require and keep all
		// three locks outside the savepoint, including on rollback to it.
		if _, err := tx.Exec(ctx, `SAVEPOINT profile_reconcile`); err != nil {
			return err
		}
		defer func() {
			deferred, reconcileErr = finishProfileReconcileTx(ctx, tx, assignmentID, priorRetryAfter, reconcileErr)
		}()
		// A device that was erased before the server recognised it at check-in
		// recovers here. The next pass works from the restored state.
		if restored, err := declarative.RestoreAfterEraseTx(ctx, tx, scope, enrolmentID); err != nil || restored {
			return err
		}
		input.Target, err = validationtarget.Read(ctx, mdmdb.New(tx), enrolmentID)
		if err != nil {
			return err
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET updated_at=$2 WHERE id=$1`, assignmentID, now); err != nil {
			return err
		}
		validator, err := NewValidator(16 << 20)
		if err != nil {
			return err
		}
		// Current target support gates new presence, never completion of an
		// already accepted desired-absent withdrawal of old installed bytes.
		var profile Profile
		if owner != "layer" || present {
			profile, err = validator.Validate(raw, input.Target)
			if err != nil || !bytes.Equal(profile.RawSHA256[:], rawDigest) {
				return nil
			}
		}
		input.Capabilities = declarative.ParseClientCapabilities(capabilities)
		if err := loadPresentation(ctx, tx, assignmentID, &input); err != nil {
			return err
		}
		if present {
			input.Templated = configvariable.HasXMLMarker(raw)
		}
		switch owner {
		case "layer":
			decision, err := SelectRoute(input)
			if present && (err != nil || !decision.Persistable) {
				return nil
			}
			if present && route != string(decision.Route) {
				_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) SELECT 'route',$1 WHERE NOT EXISTS(SELECT 1 FROM mdm_layer_triggers WHERE kind='route' AND enrolment_id=$1)`, enrolmentID)
				return err
			}
			valid, err := store.LayerDelayedAuthorityTx(ctx, tx, scope, enrolmentID, assignmentID)
			if err != nil {
				return err
			}
			if !valid {
				return nil
			}
		case "patcher":
			valid, err := store.patcherDelayedAuthorityTx(ctx, tx, scope, enrolmentID, assignmentID)
			if err != nil {
				return err
			}
			if !valid {
				return nil
			}
		case "direct":
			currentSet, err := delayedProfileAuthorityUnion(ctx, tx, validator, enrolmentID, assignmentID, profile, input.Target, input.VisibleName != "")
			if err != nil {
				return nil
			}
			if (authority != "operations.create" && authority != "native_owner") || !bytes.Equal(authorisedSet, currentSet[:]) {
				return nil
			}
		default:
			return nil
		}
		if present {
			decision, err := SelectRoute(input)
			if err != nil {
				return nil
			}
			if !decision.Persistable {
				return nil
			}
			digest := RouteInputDigest(input, decision)
			// A pre-activation-link assignment may already have a completed
			// apply action. Give its repair a fresh generation so retired
			// commands and observations cannot establish the repaired effect.
			needsRepair := transition == "absent"
			if !needsRepair && decision.Route == RouteDeclarative {
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments assignment JOIN mdm_declarations configuration ON configuration.id=assignment.profile_declaration_id
JOIN mdm_declaration_revisions revision ON revision.id=configuration.current_revision_id
WHERE assignment.id=$1 AND ((revision.payload ? 'ProfileAssetReference')<>$2 OR NOT EXISTS(SELECT 1 FROM mdm_declarations activation JOIN mdm_declaration_assignments assigned ON assigned.declaration_id=activation.id AND assigned.enrolment_id=assignment.enrolment_id WHERE activation.identifier=configuration.identifier||'.activation' AND activation.origin='profile_route' AND activation.declaration_type='com.apple.activation.simple')))`, assignmentID, input.profileAsset()).Scan(&needsRepair); err != nil {
					return err
				}
			}
			if route != string(decision.Route) || needsRepair {
				if owner == "layer" {
					// Only the composer may allocate a selected evaluation and
					// receipt for a damaged layer projection. A copied legacy
					// receipt lacks that authority and violates the layer fence.
					_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) SELECT 'route',$1 WHERE NOT EXISTS(SELECT 1 FROM mdm_layer_triggers WHERE kind='route' AND enrolment_id=$1)`, enrolmentID)
					return err
				}
				// The set was just proven against this receipt. The next generation
				// has no observation of its own, so it binds to the live set.
				nextSet, err := profileAuthorityForPresentation(ctx, tx, validator, enrolmentID, profile, input.Target, input.VisibleName != "")
				if err != nil {
					return nil
				}
				generation++
				predecessor, err := retireProfileGenerationTx(ctx, tx, assignmentID, generation, now)
				if err != nil {
					return err
				}
				// A terminal command is not a cleared device-effect barrier.
				// Carry unresolved predecessors into the reselected generation.
				if priorPredecessor != nil {
					predecessor = pgconv.UUID(*priorPredecessor)
				}
				newReceipt := uuid.New()
				key := sha256.Sum256([]byte("brewmdm.profile-route-generation.v1\x00" + newReceipt.String()))
				if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,actor_user_id,actor_session_id,authority,desired_profile_id,desired_present,authorised_profile_set_digest,created_at,agent_use_id,presentation,visible_name)
SELECT $2,$3,request_fingerprint,assignment_id,$4,actor_user_id,actor_session_id,authority,desired_profile_id,desired_present,$6,$5,agent_use_id,presentation,visible_name FROM mdm_profile_intent_receipts WHERE id=$1`, receiptID, newReceipt, key[:], generation, now, nextSet[:]); err != nil {
					return err
				}
				state := "imperative_install_pending"
				if decision.Route == RouteDeclarative {
					state = "declarative_apply_pending"
				}
				if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET generation=$2,desired_route=$3,route_reason=$4,route_input_digest=$5,authority_receipt_id=$6,blocking_predecessor_queue_id=$7,transition_state=CASE WHEN profile_declaration_id IS NOT NULL AND $3='imperative' THEN 'declarative_withdrawal_observation_pending' ELSE $8 END,updated_at=$9 WHERE id=$1`, assignmentID, generation, string(decision.Route), string(decision.Reason), digest[:], newReceipt, predecessor, state, now); err != nil {
					return err
				}
				if err := recordProfileRouteAuditTx(ctx, tx, "mdm.profile.route-reselected", uuid.Nil, assignmentID, generation, decision.Route); err != nil {
					return err
				}
			} else if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET route_reason=$2,route_input_digest=$3 WHERE id=$1`, assignmentID, string(decision.Reason), digest[:]); err != nil {
				return err
			}
		}
		if err := store.observePredecessorTx(ctx, tx, scope, enrolmentID, assignmentID); err != nil {
			return err
		}
		if err := store.refreshWithdrawalSyncTx(ctx, tx, scope, enrolmentID, assignmentID); err != nil {
			return err
		}
		if err := store.resumeAcknowledgedActionsTx(ctx, tx, scope, enrolmentID, assignmentID); err != nil {
			return err
		}
		if err := store.retryObservationActionsTx(ctx, tx, scope, enrolmentID, assignmentID); err != nil {
			return err
		}
		return store.scheduleAssignmentTx(ctx, tx, scope, enrolmentID, assignmentID)
	})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if deferred {
		return ErrReconcileDeferred
	}
	return nil
}

func finishProfileReconcileTx(ctx context.Context, tx pgx.Tx, assignmentID uuid.UUID, priorRetryAfter pgtype.Timestamptz, workErr error) (bool, error) {
	const release = `RELEASE SAVEPOINT profile_reconcile`
	if err := ctx.Err(); err != nil {
		return false, err
	}
	// Some authority checks return nil on a query failure. RELEASE detects
	// the aborted transaction in that case, before we try any scheduling write.
	if workErr == nil {
		_, workErr = tx.Exec(ctx, release)
		if workErr == nil {
			if err := ctx.Err(); err != nil || !priorRetryAfter.Valid {
				return false, err
			}
			// Clear only the expired deadline seen under the assignment lock,
			// not a retry scheduled during this pass.
			_, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=NULL WHERE id=$1 AND retry_after=$2 AND retry_after<=clock_timestamp()`, assignmentID, priorRetryAfter)
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT profile_reconcile`); err != nil {
		return false, errors.Join(workErr, err)
	}
	if _, err := tx.Exec(ctx, release); err != nil {
		return false, errors.Join(workErr, err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	updated, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=$2,updated_at=$3 WHERE id=$1`, assignmentID, now.Add(profileReconcileDelay), now)
	if err != nil {
		return false, err
	}
	if updated.RowsAffected() != 1 {
		return false, errors.New("MDM profile reconcile deferral not recorded")
	}
	// WithTx still has to commit before this can be reported as a deferral.
	return true, ctx.Err()
}

func (store *PostgresStore) resumeAcknowledgedActionsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT action.id,action.generation,action.action,action.profile_id,action.declaration_id FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id AND assignment.generation=action.generation WHERE assignment.id=$1 AND action.action IN('install','remove','withdrawal_sync') AND EXISTS(SELECT 1 FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id WHERE ownership.action_id=action.id AND queue.state='acknowledged') AND NOT EXISTS(SELECT 1 FROM mdm_profile_route_actions followup WHERE followup.assignment_id=assignment.id AND followup.generation=assignment.generation AND followup.action=CASE action.action WHEN 'withdrawal_sync' THEN 'withdrawal_probe' ELSE action.action||'_observation' END)`, assignment)
	if err != nil {
		return err
	}
	var actions []ownedProfileResult
	for rows.Next() {
		var owned ownedProfileResult
		var declaration *uuid.UUID
		owned.assignmentID = assignment
		if err := rows.Scan(&owned.actionID, &owned.generation, &owned.action, &owned.profileID, &declaration); err != nil {
			rows.Close()
			return err
		}
		if declaration != nil {
			owned.declarationID = *declaration
		}
		actions = append(actions, owned)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, owned := range actions {
		if owned.action == "withdrawal_sync" {
			if err := store.advanceWithdrawalSync(ctx, tx, scope, enrolment, owned); err != nil {
				return err
			}
		} else if err := store.enqueueEffectObservation(ctx, tx, scope, enrolment, owned, owned.action+"_observation"); err != nil {
			return err
		}
	}
	return nil
}
