package profiles

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// Another assignment may change the manifest before the device fetches this
// withdrawal. Bind a new sync challenge to the newer still-absent manifest;
// never manufacture a served witness for a manifest the device did not see.
func (store *PostgresStore) refreshWithdrawalSyncTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	var action, profile, declaration uuid.UUID
	var generation, manifestGeneration int64
	var token string
	var manifest []byte
	err := tx.QueryRow(ctx, `SELECT action.id,action.profile_id,action.declaration_id,action.generation,manifest.manifest_generation,manifest.declarations_token,manifest.manifest
FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id AND assignment.generation=action.generation
JOIN mdm_enrolment_declaration_manifests manifest ON manifest.enrolment_id=assignment.enrolment_id
WHERE assignment.id=$1 AND action.action='withdrawal_sync' AND action.state='pending' AND action.manifest_witness_id IS NULL
AND action.withdrawal_manifest_generation<>manifest.manifest_generation
AND NOT EXISTS(SELECT 1 FROM mdm_enrolment_queue cancelled WHERE cancelled.id=action.sync_queue_id AND cancelled.state='cancelled' AND cancelled.closed_reason IS DISTINCT FROM 'requester-ended')
AND NOT EXISTS(SELECT 1 FROM mdm_declaration_assignments present WHERE present.declaration_id=action.declaration_id AND present.enrolment_id=assignment.enrolment_id)
FOR UPDATE OF action`, assignment).Scan(&action, &profile, &declaration, &generation, &manifestGeneration, &token, &manifest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolment, "DeclarativeManagement", false); err != nil {
		if errors.Is(err, ErrForbidden) {
			return nil
		}
		return err
	}
	commandUUID := uuid.NewString()
	payload, err := declarative.DeclarativeManagementCommand(commandUUID, token, nowUTC())
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_enrolment_queue queue SET state='parked',parked_at=clock_timestamp(),park_reason='profile_manifest_superseded',updated_at=clock_timestamp() FROM mdm_profile_command_ownership ownership WHERE ownership.queue_id=queue.id AND ownership.action_id=$1 AND queue.state='queued'`, action); err != nil {
		return err
	}
	queue, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("standing profile assignment"), enrolment, assignment, generation, action, profile, declaration, commandUUID, "DeclarativeManagement", payload, nowUTC())
	if err != nil {
		return err
	}
	digest := sha256.Sum256(manifest)
	_, err = tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET withdrawal_manifest_generation=$2,withdrawal_declarations_token=$3,withdrawal_manifest_digest=$4,sync_queue_id=$5,updated_at=clock_timestamp() WHERE id=$1`, action, manifestGeneration, token, digest[:], queue)
	return err
}
