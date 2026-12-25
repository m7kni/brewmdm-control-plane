package layercompose

import (
	"context"
	"errors"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// GroupProfileTx pins one library profile to one static group for a fleet
// configuration apply. A nil AssignmentID creates the assignment. Otherwise it
// moves that assignment from ExpectedRevision, or claims it again after it was
// removed. The caller has admitted the API token and holds its minter's lock.
type GroupProfileTx struct {
	ActorUserID uuid.UUID
	// ActorSessionID names a person in the console, TokenUseID a token or agent
	// credential. Exactly one is set.
	ActorSessionID, TokenUseID uuid.UUID
	AssignmentID               uuid.UUID
	ExpectedRevision           int64
	GroupID, ProfileID         uuid.UUID
	IdempotencyKey             string
}

// ApplyGroupProfileTx reruns the console's group and library checks in the
// caller's transaction. The revision records the session or the token use.
func (a *Authoring) ApplyGroupProfileTx(ctx context.Context, tx pgx.Tx, input GroupProfileTx) (uuid.UUID, error) {
	created := input.AssignmentID == uuid.Nil
	if a == nil || tx == nil || input.ActorUserID == uuid.Nil || (input.ActorSessionID == uuid.Nil) == (input.TokenUseID == uuid.Nil) || input.GroupID == uuid.Nil || input.ProfileID == uuid.Nil ||
		input.IdempotencyKey == "" || created != (input.ExpectedRevision == 0) || input.ExpectedRevision < 0 || input.ExpectedRevision == math.MaxInt64 {
		return uuid.Nil, ErrInvalid
	}
	if err := requireApplyAuthor(ctx, tx, input.ActorUserID); err != nil {
		return uuid.Nil, err
	}
	if err := lockAssignmentGroup(ctx, tx, input.GroupID, true); err != nil {
		return uuid.Nil, err
	}
	var priority int
	if err := tx.QueryRow(ctx, `SELECT priority FROM mdm_layer_group_priorities WHERE group_id=$1 FOR KEY SHARE`, input.GroupID).Scan(&priority); errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrGroupPriorityUnset
	} else if err != nil {
		return uuid.Nil, err
	}
	id, next := input.AssignmentID, input.ExpectedRevision+1
	if created {
		id = uuid.New()
	} else {
		var current int64
		var group, workload *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT current_revision,group_id,cohort_workload_id FROM mdm_layer_assignments
WHERE id=$1 AND authoring_kind='profile' AND selector_kind='group' FOR UPDATE`, id).Scan(&current, &group, &workload); errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, ErrNotFound
		} else if err != nil {
			return uuid.Nil, err
		}
		if group == nil || *group != input.GroupID || workload != nil {
			return uuid.Nil, ErrConflict
		}
		if current != input.ExpectedRevision {
			return uuid.Nil, ErrStaleRevision
		}
	}
	if _, err := a.readLayerLibraryProfile(ctx, tx, input.ProfileID, input.GroupID); err != nil {
		return uuid.Nil, err
	}
	if err := guardGroupProfileIdentity(ctx, tx, input.GroupID, input.ProfileID, id); err != nil {
		return uuid.Nil, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, err
	}
	if created {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)
SELECT $1,'profile','group',$2,left(coalesce(nullif(btrim(display_name),''),profile_identifier),1024),$3,$4,$5 FROM mdm_profiles WHERE id=$6`, id, input.GroupID, next, input.ActorUserID, now, input.ProfileID); err != nil {
			return uuid.Nil, err
		}
	}
	digest, fingerprint, err := mutationDigests("assignment-fleet-apply", input.IdempotencyKey, input.ActorUserID, input)
	if err != nil {
		return uuid.Nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,agent_use_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,$2,'claim',$3,$4,nullif($5,'00000000-0000-0000-0000-000000000000'::uuid),nullif($6,'00000000-0000-0000-0000-000000000000'::uuid),$7,$8,$9)`, id, next, input.ProfileID, input.ActorUserID, input.ActorSessionID, input.TokenUseID, digest[:], fingerprint[:], now); err != nil {
		return uuid.Nil, err
	}
	if !created {
		if _, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=$2 WHERE id=$1`, id, next); err != nil {
			return uuid.Nil, err
		}
	}
	return id, queueAssignmentExpansion(ctx, tx, "group", nil, &input.GroupID, id)
}

// GroupPriorityTx sets one static group's layer priority for a fleet
// configuration apply, on the same terms as GroupProfileTx.
type GroupPriorityTx struct {
	ActorUserID uuid.UUID
	// ActorSessionID names a person in the console, TokenUseID a token or agent
	// credential. Exactly one is set.
	ActorSessionID, TokenUseID uuid.UUID
	GroupID                    uuid.UUID
	Priority                   int32
	IdempotencyKey             string
}

// ApplyGroupPriorityTx writes the priority the console's own writer would. The
// revision records the person's session, or the token use in its place.
func (a *Authoring) ApplyGroupPriorityTx(ctx context.Context, tx pgx.Tx, input GroupPriorityTx) error {
	if a == nil || tx == nil || input.ActorUserID == uuid.Nil || (input.ActorSessionID == uuid.Nil) == (input.TokenUseID == uuid.Nil) || input.GroupID == uuid.Nil || input.IdempotencyKey == "" {
		return ErrInvalid
	}
	if err := validateGroupLayerPriority(int(input.Priority)); err != nil {
		return err
	}
	if err := requireApplyAuthor(ctx, tx, input.ActorUserID); err != nil {
		return err
	}
	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE id=$1 FOR UPDATE`, input.GroupID).Scan(&locked); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(ctx, `SELECT priority_revision FROM mdm_layer_group_priorities WHERE group_id=$1 FOR UPDATE`, input.GroupID).Scan(&current); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	digest, _, err := mutationDigests("group-priority-fleet-apply", input.IdempotencyKey, input.ActorUserID, input)
	if err != nil {
		return err
	}
	return saveGroupPriority(ctx, tx, input.GroupID, int(input.Priority), current+1, priorityAuthor{user: input.ActorUserID, session: uuid.NullUUID{UUID: input.ActorSessionID, Valid: input.ActorSessionID != uuid.Nil}, use: uuid.NullUUID{UUID: input.TokenUseID, Valid: input.TokenUseID != uuid.Nil}}, digest, now)
}

// requireApplyAuthor checks what the console requires of a person who assigns.
// The apply scope does not by itself carry that authority.
func requireApplyAuthor(ctx context.Context, tx pgx.Tx, actor uuid.UUID) error {
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockShare)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.CapabilityOperation("mdm.layercompose.apply", authz.OperationsCreate, authz.FleetRead))
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}
