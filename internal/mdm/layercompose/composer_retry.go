package layercompose

import (
	"bytes"
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// A rejected unit is retried against the accepted generation, without
// allocating another layered generation. Probe in a savepoint because a
// still-blocked unit must not append identical evaluation or audit rows every
// 30 seconds. A changed rejection set is reapplied in the outer transaction
// after the new evaluation exists.
func (w *Worker) unchangedRetryStillRejected(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, accepted, latest uuid.UUID, generation int64, winners []layering.Selected, sources map[string]layerClaim, input profiles.RouteInputs, decision profiles.RouteDecision, replayUnits map[string]bool) (bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return false, err
	}
	var prior []byte
	if err := tx.QueryRow(ctx, `SELECT unit_rejections FROM mdm_layer_evaluations WHERE id=$1`, latest).Scan(&prior); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT layer_retry_probe`); err != nil {
		return false, err
	}
	// Rejection evidence on a committed evaluation is immutable. The probe
	// needs its own provisional evaluation row, rolled back with the savepoint.
	probe := uuid.New()
	_, attemptErr := tx.Exec(ctx, `INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,candidate_digest,adapter_version,generation,retained_generation,desired_route,route_reason,claim_inputs,causing_revisions,withheld_changes,rejection_claimants,trigger_kinds,evaluated_at) SELECT $1,enrolment_id,sequence+1,'unchanged',targeting,candidate_digest,adapter_version,NULL,retained_generation,desired_route,route_reason,claim_inputs,causing_revisions,withheld_changes,rejection_claimants,trigger_kinds,evaluated_at FROM mdm_layer_evaluations WHERE id=$2 AND enrolment_id=$3`, probe, latest, enrolment)
	ignored := compositionMetrics{}
	if attemptErr == nil {
		attemptErr = w.prepareUnits(ctx, tx, scope, enrolment, accepted, probe, generation, winners, sources, input, decision, replayUnits, nil, &ignored)
	}
	var after []byte
	if attemptErr == nil {
		attemptErr = tx.QueryRow(ctx, `SELECT unit_rejections FROM mdm_layer_evaluations WHERE id=$1`, probe).Scan(&after)
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT layer_retry_probe`); err != nil {
		return false, errors.Join(attemptErr, err)
	}
	if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT layer_retry_probe`); err != nil {
		return false, errors.Join(attemptErr, err)
	}
	if attemptErr != nil {
		return false, attemptErr
	}
	return bytes.Equal(prior, after), nil
}
