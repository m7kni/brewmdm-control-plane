package declarative

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// RevisionRestore references immutable content. The client never receives
// the stored document. Targets are a precondition, never new assignments.
type RevisionRestore struct {
	Source  string   `json:"restoreRevisionId"`
	Current string   `json:"expectedRevisionId"`
	Targets []string `json:"expectedEnrolmentIds"`
}

func (service *OperatorService) hydrateRestore(ctx context.Context, session auth.Session, request *OperatorSaveRequest) error {
	r := request.Restore
	if r == nil || len(request.Payload) > 0 || len(request.EnrolmentIDs) > 0 || len(request.ProtectedValues) > 0 || request.Asset != nil || r.Targets == nil || len(r.Targets) > 64 || r.Source == r.Current {
		return ErrOperatorInvalidRequest
	}
	for _, value := range append([]string{r.Source, r.Current, request.DeclarationID}, r.Targets...) {
		if _, err := parseOperatorUUID(value); err != nil {
			return ErrOperatorInvalidRequest
		}
	}
	if err := service.AuthorizeMutation(ctx, session); err != nil {
		return err
	}
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil || session.AgentGrant != nil {
		return ErrOperatorForbidden
	}
	return storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrOperatorUnavailable
		}
		if auth.RequireFreshNativeAdministrativeSession(ctx, tx, actor, sid, now) != nil {
			return ErrOperatorForbidden
		}
		err = tx.QueryRow(ctx, `SELECT d.identifier,d.declaration_type,d.declaration_class,r.payload::text
 FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.declaration_id=d.id
 WHERE d.id=$1 AND r.id=$2 AND d.origin='operator' AND d.archived_at IS NULL`, request.DeclarationID, r.Source).Scan(&request.Identifier, &request.DeclarationType, &request.DeclarationClass, &request.Payload)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOperatorConflict
		}
		if err != nil {
			return ErrOperatorUnavailable
		}
		// Hosted files and separately sealed credentials require their own custody flow.
		if hasProtectedHeaders(request.DeclarationType, request.Payload) || request.DeclarationClass == "asset" && !InlineAssetType(request.DeclarationType) && !RequestsPublicDataAsset(request.DeclarationClass, request.DeclarationType, request.Payload) {
			return ErrOperatorInvalidRequest
		}
		return nil
	})
}

func (r RevisionRestore) matches(current uuid.UUID, ids []uuid.UUID) bool {
	if current.String() != r.Current || len(ids) != len(r.Targets) {
		return false
	}
	for _, id := range ids {
		if !slices.Contains(r.Targets, id.String()) {
			return false
		}
	}
	return true
}

// The declaration lock is held. The reviewed empty set is not authority to
// change a pinned standing claim, publish a pending cohort, or touch a manifest.
func restoreUnassignedDeclaration(ctx context.Context, tx pgx.Tx, declaration, actor uuid.UUID, request OperatorSaveRequest) error {
	// Standing authoring takes a key-share row lock before recording a claim.
	// Wait for that writer before inspecting the deployment authorities.
	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM mdm_declarations WHERE id=$1 FOR UPDATE`, declaration).Scan(&locked); err != nil {
		return classifyOperatorMutation(err)
	}
	revision := uuid.New()
	if err := copyRestoredDeclarationRevision(ctx, tx, request.Restore, declaration, revision, actor, request.Payload, true); err != nil {
		return err
	}
	updated, err := mdmdb.New(tx).SetMDMDeclarationCurrentRevision(ctx, mdmdb.SetMDMDeclarationCurrentRevisionParams{
		DeclarationID: pgconv.ZeroToNullUUID(declaration), RevisionID: pgconv.ZeroToNullUUID(revision),
	})
	if err != nil || updated != 1 {
		return ErrOperatorUnavailable
	}
	return nil
}

func copyRestoredDeclarationRevision(ctx context.Context, tx pgx.Tx, restore *RevisionRestore, declaration, revision, actor uuid.UUID, payload []byte, unassigned bool) error {
	tag, err := tx.Exec(ctx, `
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,payload_digest,server_token,author_user_id,restored_from)
SELECT $1,r.declaration_id,r.payload,r.payload_digest,r.server_token,$2,r.id FROM mdm_declaration_revisions r
JOIN mdm_declarations d ON d.id=r.declaration_id JOIN mdm_declaration_revisions active ON active.id=d.current_revision_id
WHERE r.id=$3 AND r.declaration_id=$4 AND r.payload=$5::jsonb AND r.payload<>active.payload AND active.id=$6
  AND d.origin='operator' AND d.archived_at IS NULL
  AND (NOT $7 OR (
      NOT EXISTS(SELECT 1 FROM mdm_declaration_assignments a WHERE a.declaration_id=d.id)
      AND NOT EXISTS(
          SELECT 1 FROM mdm_layer_assignment_revisions claim
          JOIN mdm_layer_assignments a ON a.id=claim.assignment_id AND a.current_revision=claim.revision
          JOIN mdm_declaration_revisions pinned ON pinned.id=claim.declaration_revision_id
          WHERE pinned.declaration_id=d.id AND claim.state='claim')
      AND NOT EXISTS(
          SELECT 1 FROM mdm_cohort_desired_heads h
          JOIN mdm_cohort_desired_revisions accepted ON accepted.id=h.revision_id
          WHERE accepted.body->>'declarationId'=d.id::text
            AND NOT EXISTS(SELECT 1 FROM mdm_configuration_withdrawal_receipts w WHERE w.publication_id=h.publication_id))
  ))`, revision, actor, restore.Source, declaration, payload, restore.Current, unassigned)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrOperatorConflict
	}
	return nil
}
