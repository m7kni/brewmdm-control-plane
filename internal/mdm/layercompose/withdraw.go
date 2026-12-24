package layercompose

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ClaimRetraction names one claim to retract and the idempotency key of its new
// revision.
type ClaimRetraction struct {
	Assignment uuid.UUID
	Key        string
}

// RetractClaimsTx retracts profile layer claims (device, group or all-devices)
// and native-declaration all-devices claims, in the caller's transaction. Each
// profile claim gets the revision and composer trigger that a single retraction
// writes, under the same authority, FileVault custody, code ownership and
// reserved-identity guards. Its statements do not grow with the profile claims.
// Native all-devices claims, of which a declaration has few whatever the fleet,
// each take the standing declaration retraction path; their rows leave each
// enrolment at its next evaluation. A device claim must sit inside the caller's
// target mutation scope; a group or all-devices claim has no single device,
// needs no scope, and reconciles asynchronously.
//
// Each revision keeps the admitted agent use. The outer withdrawal receipt, not
// an arbitrary one of its claims, occupies the use's effect link.
func (a *Authoring) RetractClaimsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, claims []ClaimRetraction) error {
	if a == nil || a.pool == nil || tx == nil || len(claims) == 0 {
		return ErrInvalid
	}
	ids, keys := make([]uuid.UUID, len(claims)), make(map[uuid.UUID]string, len(claims))
	for i, claim := range claims {
		if claim.Assignment == uuid.Nil || !validKey(claim.Key) || keys[claim.Assignment] != "" {
			return ErrInvalid
		}
		ids[i], keys[claim.Assignment] = claim.Assignment, claim.Key
	}
	rows, err := tx.Query(ctx, `SELECT id,authoring_kind,selector_kind,COALESCE(enrolment_id,'00000000-0000-0000-0000-000000000000'::uuid) FROM mdm_layer_assignments WHERE id=ANY($1::uuid[]) ORDER BY id`, ids)
	if err != nil {
		return err
	}
	var native, profile, enrolments []uuid.UUID
	devices := map[uuid.UUID]uuid.UUID{}
	var id, enrolment uuid.UUID
	var authoring, selector string
	if _, err := pgx.ForEachRow(rows, []any{&id, &authoring, &selector, &enrolment}, func() error {
		switch {
		case authoring == "native-declaration" && selector == "all-devices":
			native = append(native, id)
		case authoring == "profile":
			profile = append(profile, id)
			if enrolment != uuid.Nil {
				devices[id], enrolments = enrolment, append(enrolments, enrolment)
			}
		default:
			return ErrNotFound
		}
		return nil
	}); err != nil {
		return err
	}
	if len(native)+len(profile) != len(ids) {
		return ErrNotFound
	}
	if len(enrolments) > 0 {
		if scope == nil {
			return ErrInvalid
		}
		if err := scope.Require(tx, enrolments); err != nil {
			return err
		}
	}
	for _, id := range native {
		if _, err := a.retractStandingDeclarationTx(ctx, tx, session, id, RevisionInput{State: "retracted"}, keys[id], false); err != nil {
			return err
		}
	}
	if len(profile) == 0 {
		return nil
	}
	return retractProfileClaimsTx(ctx, tx, session, profile, devices, keys)
}

// retractProfileClaimsTx takes the claims in id order, and the device of each
// claim that has one. The caller holds the scope of every device.
func retractProfileClaimsTx(ctx context.Context, tx pgx.Tx, session auth.Session, claims []uuid.UUID, devices map[uuid.UUID]uuid.UUID, keys map[uuid.UUID]string) error {
	actor, sessionID, err := authorIDs(session)
	if err != nil {
		return err
	}
	if err := requireAuthor(ctx, tx, session, actor, sessionID); err != nil {
		return err
	}
	if err := authorizeFileVaultRetractionsTx(ctx, tx, actor, sessionID, claims, devices); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id,current_revision,cohort_workload_id FROM mdm_layer_assignments WHERE id=ANY($1::uuid[]) AND authoring_kind='profile' ORDER BY id FOR UPDATE`, claims)
	if err != nil {
		return err
	}
	revisions := make([]int64, 0, len(claims))
	var id uuid.UUID
	var revision int64
	var workload *uuid.UUID
	var published *publishedClaim
	if _, err := pgx.ForEachRow(rows, []any{&id, &revision, &workload}, func() error {
		if len(revisions) == len(claims) || id != claims[len(revisions)] {
			return ErrNotFound
		}
		revisions = append(revisions, revision)
		if workload != nil && published == nil {
			published = &publishedClaim{assignment: id, workload: *workload, revision: revision}
		}
		return nil
	}); err != nil {
		return err
	}
	if len(revisions) != len(claims) {
		return ErrNotFound
	}
	// Apply and suspension take these same row locks, so the answer holds until
	// this change commits.
	if err := codeownership.RequireAllBrowserMutableTx(ctx, tx, "profile_assignment", claims); err != nil {
		return err
	}
	if published != nil {
		var device *uuid.UUID
		if enrolment, ok := devices[published.assignment]; ok {
			device = &enrolment
		}
		return publishedClaimError(profiles.RefusePublishedProfileClaim(ctx, tx, session, &published.workload, device, published.assignment, published.revision, func() error {
			return requireAuthor(ctx, tx, session, actor, sessionID)
		}))
	}
	if err := requireAuthor(ctx, tx, session, actor, sessionID); err != nil {
		return err
	}
	if err := refuseReservedClaims(ctx, tx, claims, revisions); err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	digests, fingerprints := make([][]byte, len(claims)), make([][]byte, len(claims))
	for i, claim := range claims {
		digest, fingerprint, err := mutationDigests("assignment-revise", agentScopedKey(session, keys[claim]), actor, struct {
			ID    uuid.UUID
			Input RevisionInput
		}{claim, RevisionInput{State: "retracted"}})
		if err != nil {
			return err
		}
		digests[i], fingerprints[i] = digest[:], fingerprint[:]
	}
	// The caller's own receipt answers a replay. A revision that is here already
	// belongs to an operation that this one must not repeat.
	stored, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,absent_keys,actor_user_id,actor_session_id,agent_use_id,idempotency_digest,request_fingerprint,created_at)
SELECT next.id,next.revision+1,'retracted','{}',$1,$2,$3,next.digest,next.fingerprint,$4 FROM unnest($5::uuid[],$6::bigint[],$7::bytea[],$8::bytea[]) AS next(id,revision,digest,fingerprint)
ON CONFLICT (idempotency_digest) DO NOTHING`, actor, nullableUUID(sessionID), session.AgentUseID(), now, claims, revisions, digests, fingerprints)
	if err != nil {
		return err
	}
	if stored.RowsAffected() != int64(len(claims)) {
		return ErrConflict
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=current_revision+1 WHERE id=ANY($1::uuid[])`, claims); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id,group_id,assignment_id)
SELECT CASE WHEN selector_kind='all-devices' THEN 'standing_profile' ELSE 'assignment' END,enrolment_id,group_id,id FROM mdm_layer_assignments WHERE id=ANY($1::uuid[]) ORDER BY id`, claims)
	return err
}

// publishedClaim is a claim that a cohort publication owns.
type publishedClaim struct {
	assignment, workload uuid.UUID
	revision             int64
}

// authorizeFileVaultRetractionsTx applies to every claim that a FileVault
// document owns what authorizeFileVaultClaimTx applies to one.
func authorizeFileVaultRetractionsTx(ctx context.Context, tx pgx.Tx, actor, session uuid.UUID, claims []uuid.UUID, devices map[uuid.UUID]uuid.UUID) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT layer_assignment_id FROM mdm_profile_documents WHERE layer_assignment_id=ANY($1::uuid[]) AND editor_kind='filevault' ORDER BY layer_assignment_id`, claims)
	if err != nil {
		return err
	}
	linked, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(linked) == 0 {
		return err
	}
	if err := requireFileVaultOwnerTx(ctx, tx, actor, session); err != nil {
		return err
	}
	enrolments := make([]uuid.UUID, len(linked))
	for i, claim := range linked {
		enrolments[i] = devices[claim]
	}
	if slices.Contains(enrolments, uuid.Nil) {
		return ErrInvalid
	}
	if err := requireFileVaultTargetsTx(ctx, tx, enrolments); err != nil {
		return err
	}
	return guardFileVaultSingletonsTx(ctx, tx, enrolments, linked)
}

// refuseReservedClaims keeps a historical claim that was authored before its
// identity was reserved from being retracted into another winner over BrewMDM's
// MDM enrolment identity.
func refuseReservedClaims(ctx context.Context, tx pgx.Tx, claims []uuid.UUID, revisions []int64) error {
	rows, err := tx.Query(ctx, `SELECT profile.profile_identifier,profile.payload_types,revision.absent_keys FROM unnest($1::uuid[],$2::bigint[]) AS claim(id,revision)
JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=claim.id AND revision.revision=claim.revision LEFT JOIN mdm_profiles profile ON profile.id=revision.profile_id`, claims, revisions)
	if err != nil {
		return err
	}
	var identifier *string
	var types, absent []string
	found, err := pgx.ForEachRow(rows, []any{&identifier, &types, &absent}, func() error {
		return refuseReservedClaim(identifier, types, absent)
	})
	if err != nil {
		return err
	}
	if found.RowsAffected() != int64(len(claims)) {
		return ErrNotFound
	}
	return nil
}
