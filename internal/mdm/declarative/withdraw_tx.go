package declarative

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// UnassignInWithdrawalTx removes one declaration's direct assignment from every
// given enrolment, in the caller's transaction and under the caller's target
// mutation scope. Its statements do not grow with the enrolments. For each it
// writes what a single operator unassign writes: the operator receipt (keyed per
// enrolment from the withdrawal's operation key) and the
// mdm.declaration.unassigned audit entry. The caller has already proved fresh
// authority; the withdrawal's own receipt and event cover the whole operation.
//
// Each stored manifest loses the declaration here, so no device is served it
// again. Anything else that is due in a manifest stays with the maintenance
// sweep and the device's next read, which evaluate the whole of it.
//
// Contract: this function skips the update-deadline read, compare and commit
// that a standalone unassign performs. The caller MUST hold the outer bracket in
// the same transaction: read the effective deadlines of every affected
// enrolment before the first target mutation, compare them with the after-state
// once every target is removed, and commit that comparison (refusing or
// spending the presented acknowledgements) before the transaction commits.
// Calling it without that bracket would remove an update-deadline declaration
// with no deadline check at all. The only permitted caller is the cohort
// withdraw-all operation (internal/mdm/cohort), which holds that bracket;
// TestUnassignInWithdrawalTxIsCalledOnlyFromTheCohortWithdrawal (package withdrawcallers) enforces it.
func (service *OperatorService) UnassignInWithdrawalTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, actor, declaration uuid.UUID, enrolments []uuid.UUID, operationKey string, now time.Time) error {
	if service == nil || service.pool == nil || service.appender == nil || tx == nil || scope == nil || actor == uuid.Nil || declaration == uuid.Nil || len(enrolments) == 0 || slices.Contains(enrolments, uuid.Nil) || !adminapi.MDMIdempotencyKeyLongEnough(len(operationKey)) {
		return ErrOperatorInvalidRequest
	}
	if err := scope.Require(tx, enrolments); err != nil {
		return classifyOperatorMutation(err)
	}
	queries := mdmdb.New(service.pool).WithTx(tx)
	if err := queries.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(declaration)); err != nil {
		return classifyOperatorMutation(err)
	}
	origin, err := queries.GetMDMDeclarationOrigin(ctx, pgconv.ZeroToNullUUID(declaration))
	if err != nil {
		return classifyOperatorMutation(err)
	}
	current, err := queries.GetMDMDeclarationOperatorRevision(ctx, pgconv.ZeroToNullUUID(declaration))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrOperatorConflict
	} else if err != nil {
		return ErrOperatorUnavailable
	}
	switch {
	case origin == "status_subscription":
		return ErrOperatorInvalidRequest
	case origin == "agent_package":
		return classifyOperatorMutation(ErrAgentPackageReserved)
	case origin == "profile_route" || serverOwnedPair(current.Identifier):
		return classifyOperatorMutation(ErrProfileRouteDeclarationReserved)
	}
	// An enrolment that can no longer receive commands has no delivery target
	// to validate; its assignment is still removed.
	var unknown bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_validation_target WHERE enrolment_id=ANY($1::uuid[]) AND enabled AND NOT checked_out AND (COALESCE(operating_system,'')='' OR COALESCE(os_version,'')=''))`, enrolments).Scan(&unknown); err != nil {
		return ErrOperatorUnavailable
	}
	if unknown {
		return ErrOperatorInvalidRequest
	}
	removed, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=ANY($2::uuid[]) AND cohort_workload_id IS NULL AND standing_assignment_id IS NULL`, declaration, enrolments)
	if err != nil {
		return classifyOperatorMutation(err)
	}
	if removed.RowsAffected() != int64(len(enrolments)) {
		return ErrOperatorConflict
	}
	if err := unlistDeclarationTx(ctx, tx, current, enrolments); err != nil {
		return classifyOperatorMutation(err)
	}
	digests, fingerprints := make([][]byte, len(enrolments)), make([][]byte, len(enrolments))
	bodies, entries := make([][]byte, len(enrolments)), make([]audit.Entry, len(enrolments))
	for i, enrolment := range enrolments {
		derived := operatorDigest("brewmdm.ddm.operator-withdrawal-key/v1", []byte(operationKey+"\x00"+declaration.String()+"\x00"+enrolment.String()))
		digest := operatorIdempotencyDigest(actor, "withdraw-"+hex.EncodeToString(derived[:]))
		fingerprint, err := assignmentFingerprint("unassign", declaration.String(), enrolment.String())
		if err != nil {
			return ErrOperatorInvalidRequest
		}
		body, err := json.Marshal(struct {
			DeclarationID string `json:"declarationId"`
			EnrolmentID   string `json:"enrolmentId"`
			State         string `json:"state"`
		}{declaration.String(), enrolment.String(), "unassigned"})
		if err != nil {
			return ErrOperatorUnavailable
		}
		digests[i], fingerprints[i], bodies[i] = digest[:], fingerprint[:], body
		if entries[i], err = audit.NewMDMDeclarationUnassigned(actor.String(), enrolment.String(), declaration.String(), now); err != nil {
			return ErrOperatorInvalidRequest
		}
	}
	if err := audit.NewPostgresAppender().AppendSet(ctx, tx, entries); err != nil {
		return ErrOperatorUnavailable
	}
	// The withdrawal's receipt answers a replay. A receipt that is here already
	// belongs to an operation that this one must not repeat.
	stored, err := tx.Exec(ctx, `INSERT INTO mdm_declaration_operator_receipts(idempotency_digest,actor_user_id,operation,request_fingerprint,response_status,response_json,created_at)
SELECT receipt.digest,$1,'unassign',receipt.fingerprint,200,receipt.body,$2 FROM unnest($3::bytea[],$4::bytea[],$5::bytea[]) AS receipt(digest,fingerprint,body)
ON CONFLICT DO NOTHING`, actor, now, digests, fingerprints, bodies)
	if err != nil {
		return err
	}
	if stored.RowsAffected() != int64(len(enrolments)) {
		return ErrOperatorConflict
	}
	return nil
}

// unlistDeclarationTx takes a declaration, and the activation the server derives
// from it, out of the stored manifest of each enrolment. The caller holds every
// manifest's lock.
func unlistDeclarationTx(ctx context.Context, tx pgx.Tx, declaration mdmdb.GetMDMDeclarationOperatorRevisionRow, enrolments []uuid.UUID) error {
	gone := map[string]bool{declaration.Identifier: true}
	if activation, ok := latestUpdateActivation(mdmdb.GetMDMDeclarativeManifestRow{DeclarationType: declaration.DeclarationType, Identifier: declaration.Identifier}); ok {
		gone[activation.Identifier] = true
	}
	kept := func(items []Item) []Item {
		return slices.DeleteFunc(items, func(item Item) bool { return gone[item.Identifier] })
	}
	rows, err := tx.Query(ctx, `SELECT enrolment_id,declarations_token,manifest FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=ANY($1::uuid[])`, enrolments)
	if err != nil {
		return err
	}
	changed, tokens, manifests := []uuid.UUID{}, []string{}, []string{}
	var enrolment uuid.UUID
	var token string
	var raw []byte
	if _, err := pgx.ForEachRow(rows, []any{&enrolment, &token, &raw}, func() error {
		var listed Manifest
		if err := json.Unmarshal(raw, &listed); err != nil {
			return err
		}
		next := BuildManifest(Snapshot{Activations: kept(listed.Declarations.Activations), Configurations: kept(listed.Declarations.Configurations), Assets: kept(listed.Declarations.Assets), Management: kept(listed.Declarations.Management)})
		if next.DeclarationsToken == token {
			return nil
		}
		encoded, err := json.Marshal(next)
		if err != nil {
			return err
		}
		changed, tokens, manifests = append(changed, enrolment), append(tokens, next.DeclarationsToken), append(manifests, string(encoded))
		return nil
	}); err != nil {
		return err
	}
	if len(changed) == 0 {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_enrolment_declaration_manifests stored SET declarations_token=next.token,manifest=next.manifest::jsonb,manifest_generation=stored.manifest_generation+1,computed_at=clock_timestamp()
FROM unnest($1::uuid[],$2::text[],$3::text[]) AS next(enrolment_id,token,manifest) WHERE stored.enrolment_id=next.enrolment_id`, changed, tokens, manifests)
	return err
}
