package layercompose

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// StandingDeclarationInput assigns a saved native declaration to every
// eligible device enrolment, now and later, optionally limited to one platform
// and less the current members of excluded groups (#3057). Device and group
// assignments of the same declaration take precedence. The declaration
// delivers its current revision, as every native assignment does; the
// revision recorded here is the one current when the assignment was made.
type StandingDeclarationInput struct {
	Platform        *string     `json:"platform,omitempty"`
	ExcludeGroupIDs []uuid.UUID `json:"excludeGroupIds,omitempty"`
	DisplayName     string      `json:"displayName"`
	DeclarationID   uuid.UUID   `json:"declarationId"`
}

func validStandingDeclaration(input StandingDeclarationInput) bool {
	if input.DeclarationID == uuid.Nil || !validDisplayName(input.DisplayName) {
		return false
	}
	if input.Platform != nil && !platform.Known(*input.Platform) {
		return false
	}
	return len(input.ExcludeGroupIDs) == 0 || validExclusionGroups(input.ExcludeGroupIDs)
}

// CreateStandingDeclaration records the claim. It sends nothing itself: each
// enrolment's next manifest evaluation, at the latest the maintenance sweep,
// materialises the assignment and tells the device to synchronise.
func (a *Authoring) CreateStandingDeclaration(ctx context.Context, session auth.Session, input StandingDeclarationInput, key string) (AssignmentRevision, error) {
	if a == nil || a.pool == nil || !validKey(key) || !validStandingDeclaration(input) {
		return AssignmentRevision{}, ErrInvalid
	}
	input.ExcludeGroupIDs = canonicalExclusionGroups(input.ExcludeGroupIDs)
	actor, sessionID, err := authorIDs(session)
	if err != nil {
		return AssignmentRevision{}, err
	}
	key = agentScopedKey(session, key)
	digest, fingerprint, err := mutationDigests("standing-declaration-create", key, actor, input)
	if err != nil {
		return AssignmentRevision{}, err
	}
	var result AssignmentRevision
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := requireAuthor(ctx, tx, session, actor, sessionID); err != nil {
			return err
		}
		if err := requireLayerScopeTx(ctx, tx, session, "all-devices", uuid.Nil, uuid.Nil, input.ExcludeGroupIDs); err != nil {
			return err
		}
		if err := lockDigest(ctx, tx, digest); err != nil {
			return err
		}
		if err := checkStandingExclusionGroups(ctx, tx, session, input.ExcludeGroupIDs, true); err != nil {
			return err
		}
		replay, err := readRevisionReceipt(ctx, tx, digest, fingerprint)
		if err == nil {
			result = replay
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		revision, err := declarative.StandingAssignableTx(ctx, tx, input.DeclarationID)
		switch {
		case errors.Is(err, declarative.ErrDeclarationNotFound):
			return ErrNotFound
		case errors.Is(err, declarative.ErrStandingDeclarationRefused):
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		case err != nil:
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		id := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,display_name,current_revision,created_by_user_id,created_at,selector_platform) VALUES($1,'native-declaration','all-devices',$2,1,$3,$4,$5)`, id, input.DisplayName, actor, now, input.Platform); err != nil {
			return err
		}
		if len(input.ExcludeGroupIDs) > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_standing_profile_exclusions(assignment_id,group_id) SELECT $1,unnest($2::uuid[])`, id, input.ExcludeGroupIDs); err != nil {
				return err
			}
		}
		if err := insertDeclarationRevision(ctx, tx, session, id, 1, "claim", &revision, actor, sessionID, digest, fingerprint, now); err != nil {
			return err
		}
		result = AssignmentRevision{id, 1, "claim"}
		return auth.RecordAgentResource(ctx, tx, id.String())
	})
	return result, err
}

// retractStandingDeclarationTx retracts a native all-devices claim. Its rows
// leave each enrolment at that enrolment's next evaluation. A native claim
// has no other revision through this path: assign the edited declaration, or
// retract and create, as with any library item.
func (a *Authoring) retractStandingDeclarationTx(ctx context.Context, tx pgx.Tx, session auth.Session, id uuid.UUID, input RevisionInput, key string, recordEffect bool) (AssignmentRevision, error) {
	if input.State != "retracted" || len(input.ProfileRaw) > 0 || input.ProfileDocumentID != uuid.Nil || len(input.AbsentKeys) > 0 || input.LibraryProfileID != nil || !validKey(key) {
		return AssignmentRevision{}, ErrInvalid
	}
	actor, sessionID, err := authorIDs(session)
	if err != nil {
		return AssignmentRevision{}, err
	}
	key = agentScopedKey(session, key)
	digest, fingerprint, err := mutationDigests("assignment-revise", key, actor, struct {
		ID    uuid.UUID
		Input RevisionInput
	}{id, input})
	if err != nil {
		return AssignmentRevision{}, err
	}
	if err := requireAuthor(ctx, tx, session, actor, sessionID); err != nil {
		return AssignmentRevision{}, err
	}
	if err := requireLayerScopeTx(ctx, tx, session, "all-devices", uuid.Nil, uuid.Nil, nil); err != nil {
		return AssignmentRevision{}, err
	}
	if err := lockDigest(ctx, tx, digest); err != nil {
		return AssignmentRevision{}, err
	}
	replay, err := readRevisionReceipt(ctx, tx, digest, fingerprint)
	if err == nil {
		return replay, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return AssignmentRevision{}, err
	}
	var revision int64
	if err := tx.QueryRow(ctx, `SELECT current_revision FROM mdm_layer_assignments WHERE id=$1 AND authoring_kind='native-declaration' AND selector_kind='all-devices' FOR UPDATE`, id).Scan(&revision); errors.Is(err, pgx.ErrNoRows) {
		return AssignmentRevision{}, ErrNotFound
	} else if err != nil {
		return AssignmentRevision{}, err
	}
	var state string
	if err := tx.QueryRow(ctx, `SELECT state FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2`, id, revision).Scan(&state); err != nil {
		return AssignmentRevision{}, err
	}
	if state == "retracted" {
		return AssignmentRevision{}, ErrConflict
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return AssignmentRevision{}, err
	}
	next := revision + 1
	if err := insertDeclarationRevision(ctx, tx, session, id, next, "retracted", nil, actor, sessionID, digest, fingerprint, now); err != nil {
		return AssignmentRevision{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=$2 WHERE id=$1`, id, next); err != nil {
		return AssignmentRevision{}, err
	}
	result := AssignmentRevision{id, next, "retracted"}
	if recordEffect {
		return result, auth.RecordAgentResource(ctx, tx, id.String())
	}
	return result, nil
}

// nativeStandingAssignment reports whether id names a native all-devices claim.
func nativeStandingAssignment(ctx context.Context, tx pgx.Tx, id uuid.UUID) (bool, error) {
	var native bool
	err := tx.QueryRow(ctx, `SELECT authoring_kind='native-declaration' AND selector_kind='all-devices' FROM mdm_layer_assignments WHERE id=$1`, id).Scan(&native)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return native, err
}

// insertDeclarationRevision writes a native claim revision with the browser
// session or the exact agent credential use that admitted it.
func insertDeclarationRevision(ctx context.Context, tx pgx.Tx, session auth.Session, id uuid.UUID, revision int64, state string, declarationRevision *uuid.UUID, actor, sessionID uuid.UUID, digest, fingerprint [32]byte, now time.Time) error {
	if session.AgentGrant == nil {
		_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,declaration_revision_id,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,$2,$3,$4,'{}',$5,$6,$7,$8,$9)`, id, revision, state, declarationRevision, actor, sessionID, digest[:], fingerprint[:], now)
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,declaration_revision_id,absent_keys,actor_user_id,agent_use_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,$2,$3,$4,'{}',$5,$6,$7,$8,$9)`, id, revision, state, declarationRevision, actor, session.AgentGrant.UseID, digest[:], fingerprint[:], now)
	return err
}
