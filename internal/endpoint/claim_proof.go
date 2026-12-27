package endpoint

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
)

// ClaimProofRequest carries only a pre-derived claim-secret digest. Raw claim
// credentials and proof bytes remain outside the persistence boundary.
type ClaimProofRequest struct {
	ClaimID      string
	SecretDigest ClaimSecretDigest
	UnsignedBody []byte
}

// VerifyPendingClaimProof locks the exact pending claim and its server-owned
// challenge before invoking the request-local protocol verifier. A successful
// verification consumes that challenge and makes the claim owner-approvable.
func VerifyPendingClaimProof(ctx context.Context, tx pgx.Tx, request ClaimProofRequest, verifier ProofVerifier) error {
	refused, err := VerifyPendingClaimProofTransition(ctx, tx, request, verifier)
	if refused && err == nil {
		return ErrClaimUnavailable
	}
	return err
}

// VerifyPendingClaimProofTransition returns refused=true only after a
// pre-authorized terminal refusal has been durably recorded in the caller's
// transaction. The HTTP adapter can therefore commit that audit/state change
// and still return the single opaque public refusal.
func VerifyPendingClaimProofTransition(ctx context.Context, tx pgx.Tx, request ClaimProofRequest, verifier ProofVerifier) (bool, error) {
	if tx == nil || len(request.SecretDigest) == 0 || verifier == nil {
		return false, ErrClaimUnavailable
	}
	claimID, err := parseUUID(request.ClaimID)
	if err != nil {
		return false, ErrClaimUnavailable
	}
	queries := endpointdb.New(tx)
	preauthorizedPersistence, err := preauthorizedEnrollmentPersistenceAvailable(ctx, tx)
	if err != nil {
		return false, err
	}
	var mapping *lockedPreauthorizedClaimMapping
	if preauthorizedPersistence {
		mapping, err = lockPreauthorizedClaimMapping(ctx, tx, claimID)
		if err != nil {
			return false, err
		}
	}
	if mapping != nil && mapping.useState == "consumed" && len(request.UnsignedBody) != 0 {
		var storedSecret, storedFingerprint []byte
		var status string
		replayErr := tx.QueryRow(ctx, `SELECT secret_digest,status FROM device_enrollment_claims WHERE id=$1 FOR UPDATE`, claimID).Scan(&storedSecret, &status)
		if replayErr == nil {
			replayErr = tx.QueryRow(ctx, `SELECT request_fingerprint FROM device_enrollment_approvals WHERE claim_id=$1 AND decision='approved' FOR UPDATE`, claimID).Scan(&storedFingerprint)
		}
		if replayErr == nil {
			fingerprint := sha256.Sum256(request.UnsignedBody)
			if (status == "approved" || status == "consumed") && hmac.Equal(storedSecret, request.SecretDigest) && hmac.Equal(storedFingerprint, fingerprint[:]) {
				return false, nil
			}
			return false, ErrClaimUnavailable
		}
		if !errors.Is(replayErr, pgx.ErrNoRows) {
			return false, replayErr
		}
	}
	locked, err := lockPendingClaimForProofSequential(ctx, tx, claimID, request.SecretDigest)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrClaimUnavailable
		}
		return false, err
	}
	if preauthorizedPersistence && mapping == nil {
		if err := verifyAbsentPreauthorizedClaimMapping(ctx, tx, claimID); err != nil {
			return false, err
		}
	}
	if !locked.ID.Valid || !locked.ReservedDeviceID.Valid || !locked.ReservedKeyID.Valid || !locked.ClaimExpiresAt.Valid || !locked.ChallengeID.Valid || !locked.InstanceID.Valid || !locked.IssuedAt.Valid || !locked.ExpiresAt.Valid {
		return false, ErrClaimUnavailable
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return false, err
	}
	var preauthorized preauthorizedProofAuthority
	preauthorizedErr := pgx.ErrNoRows
	if mapping != nil {
		preauthorized = preauthorizedProofAuthority{
			authorizationID: mapping.authorizationID, authorizationState: mapping.authorizationState,
			authorizationExpiresAt: mapping.authorizationExpiresAt,
			useID:                  mapping.useID, useState: mapping.useState,
			useKeyFingerprint: mapping.useKeyFingerprint,
		}
		preauthorizedErr = tx.QueryRow(ctx, `SELECT key_fingerprint FROM device_enrollment_claims WHERE id=$1`, claimID).Scan(&preauthorized.claimFingerprint)
	}
	if preauthorizedErr != nil && !errors.Is(preauthorizedErr, pgx.ErrNoRows) {
		return false, preauthorizedErr
	}
	var agentIssuer agentIssuerCheck
	if preauthorizedErr == nil {
		reason := ""
		// A token stays active while uses remain; consumed means every use has
		// been spent. Each use is bound to its own key.
		switch {
		case preauthorized.authorizationState == "consumed" || preauthorized.useState == "exhausted":
			reason = "exhausted"
		case preauthorized.authorizationState == "revoked":
			reason = "revoked"
		case preauthorized.authorizationState == "expired" || !preauthorized.authorizationExpiresAt.Time.After(now) || !locked.ClaimExpiresAt.Time.After(now) || !locked.ExpiresAt.Time.After(now):
			reason = "expired"
		case preauthorized.authorizationState != "active" || preauthorized.useState != "reserved" || len(preauthorized.useKeyFingerprint) != sha256.Size || !hmac.Equal(preauthorized.useKeyFingerprint, preauthorized.claimFingerprint):
			return false, ErrClaimUnavailable
		}
		// A sign-in's authorisation approves the claim only while the person who
		// signed in is still active; otherwise it ends here, audited. An
		// agent-issued authorisation similarly approves only while its issuing
		// credential and Owner still hold the grant.
		if reason == "" && !mapping.targetGroupID.Valid {
			signIn, err := lockUserSignIn(ctx, tx, preauthorized.authorizationID)
			if err != nil {
				return false, err
			}
			now, err = store.DatabaseNow(ctx, tx)
			if err != nil {
				return false, err
			}
			if !portalClaimDeadlinesLive(now, preauthorized.authorizationExpiresAt, locked.ClaimExpiresAt, locked.ExpiresAt) {
				reason = "expired"
			} else if !signIn.active {
				if err := refuseInactiveUserSignIn(ctx, tx, signIn, now); err != nil {
					return false, err
				}
				reason = "expired"
			}
		} else if reason == "" {
			// A one-device token may be agent-issued.
			agentIssuer, err = checkAgentAuthorizationIssuer(ctx, tx, preauthorized.authorizationID, true)
			if err != nil {
				return false, err
			}
			if agentIssuer.agentIssued {
				now, err = store.DatabaseNow(ctx, tx)
				if err != nil {
					return false, err
				}
				if !portalClaimDeadlinesLive(now, preauthorized.authorizationExpiresAt, locked.ClaimExpiresAt, locked.ExpiresAt) {
					reason = "expired"
				} else if !agentIssuer.live || !agentIssuer.tokenExpiresAt.After(now) {
					reason = "revoked"
				}
			}
			if reason == "" {
				admitted, err := admitManagedDelivery(ctx, tx, mapping.managedDeliveryID, mapping.authorizationID)
				if err != nil {
					return false, err
				}
				if !admitted {
					reason = "revoked"
				}
			}
		}
		if reason == "exhausted" && mapping.managedDeliveryID.Valid {
			// Each use is bound to its own key, so another key spent this
			// delivery's token first. Either of them could be the Mac.
			if err := agentrollout.Contest(ctx, tx, uuid.UUID(mapping.managedDeliveryID.Bytes)); err != nil {
				return false, err
			}
		}
		if reason != "" {
			return terminalizePreauthorizedProofRefusal(ctx, tx, queries, preauthorized, reason, now)
		}
	}
	if !locked.ClaimExpiresAt.Time.After(now) || !locked.ExpiresAt.Time.After(now) {
		return false, ErrClaimUnavailable
	}
	expected := ProofExpectation{
		InstanceID:      uuid.UUID(locked.InstanceID.Bytes).String(),
		Purpose:         "claim-possession",
		DeviceID:        uuid.UUID(locked.ReservedDeviceID.Bytes).String(),
		KeyID:           uuid.UUID(locked.ReservedKeyID.Bytes).String(),
		PublicKey:       locked.PublicKey,
		ChallengeID:     uuid.UUID(locked.ChallengeID.Bytes).String(),
		ChallengeDigest: locked.ChallengeDigest,
		BodyDigest:      locked.BodyDigest,
		Method:          "POST",
		Route:           "/agent/v1/enrollment/complete",
		IssuedAtUnix:    locked.IssuedAt.Time.Unix(),
		ExpiresAtUnix:   locked.ExpiresAt.Time.Unix(),
	}
	if VerifyLockedProof(ctx, verifier, expected) != nil {
		return false, ErrClaimUnavailable
	}
	if preauthorizedErr == nil && (!mapping.targetGroupID.Valid || agentIssuer.agentIssued) {
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return false, claimFailure(err)
		}
		if !portalClaimDeadlinesLive(now, preauthorized.authorizationExpiresAt, locked.ClaimExpiresAt, locked.ExpiresAt) {
			return terminalizePreauthorizedProofRefusal(ctx, tx, queries, preauthorized, "expired", now)
		}
		if agentIssuer.agentIssued && !agentIssuer.tokenExpiresAt.After(now) {
			return terminalizePreauthorizedProofRefusal(ctx, tx, queries, preauthorized, "revoked", now)
		}
	}
	if rows, err := queries.MarkClaimProofVerified(ctx, endpointdb.MarkClaimProofVerifiedParams{ID: claimID, VerifiedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
		return false, err
	} else if rows != 1 {
		return false, ErrClaimUnavailable
	}
	if rows, err := queries.ConsumeDeviceAuthenticationChallenge(ctx, endpointdb.ConsumeDeviceAuthenticationChallengeParams{ID: locked.ChallengeID, ConsumedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
		return false, err
	} else if rows != 1 {
		return false, ErrClaimUnavailable
	}
	if preauthorizedErr == nil {
		stamp := pgconv.Timestamptz(now.UTC())
		if command, err := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorization_uses SET state='proof-verified',key_possession_verified_at=$2 WHERE id=$1 AND state='reserved'`, preauthorized.useID, now); err != nil || command.RowsAffected() != 1 {
			return false, claimFailure(err)
		}
		if err := insertPrepareAudit(ctx, queries, uuid.UUID(preauthorized.authorizationID.Bytes), preauthorized.useID, "key-possession-verified", now); err != nil {
			return false, err
		}
		fingerprint := sha256.Sum256(request.UnsignedBody)
		idempotency := sha256.Sum256(append([]byte("brewmdm.pre-authorisation-approval.v1\x00"), preauthorized.useID.Bytes[:]...))
		if _, err := tx.Exec(ctx, `INSERT INTO device_enrollment_approvals (receipt_id,claim_id,owner_user_id,approval_source,authorization_use_id,decision,decided_at,idempotency_digest,request_fingerprint) VALUES ($1,$2,NULL,'preauthorized',$3,'approved',$4,$5,$6)`, pgconv.UUID(uuid.New()), claimID, preauthorized.useID, stamp, idempotency[:], fingerprint[:]); err != nil {
			return false, claimFailure(err)
		}
		if rows, err := queries.SetEnrollmentClaimDecision(ctx, endpointdb.SetEnrollmentClaimDecisionParams{ID: claimID, Status: "approved"}); err != nil || rows != 1 {
			return false, claimFailure(err)
		}
		// The debit is the committed enrolment. The authorisation row lock
		// taken with the mapping serialises concurrent proofs, so exactly
		// maximum_uses of them can succeed. A one-device token's schema
		// rules record its spent use as reserved and consumed together.
		if command, err := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorizations
			SET use_count=use_count+1,
			    state=CASE WHEN use_count+1=maximum_uses THEN 'consumed' ELSE 'active' END,
			    consumed_at=CASE WHEN use_count+1=maximum_uses THEN $2::timestamptz ELSE consumed_at END,
			    reserved_at=CASE WHEN maximum_uses=1 THEN $2::timestamptz ELSE reserved_at END,
			    generation=generation+1
			WHERE id=$1 AND state='active' AND bound_device_key_fingerprint IS NULL AND use_count<maximum_uses`, preauthorized.authorizationID, now); err != nil || command.RowsAffected() != 1 {
			return false, claimFailure(err)
		}
		if command, err := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorization_uses SET state='consumed',consumed_at=$2 WHERE id=$1 AND state='proof-verified'`, preauthorized.useID, now); err != nil || command.RowsAffected() != 1 {
			return false, claimFailure(err)
		}
		if err := insertPrepareAudit(ctx, queries, uuid.UUID(preauthorized.authorizationID.Bytes), preauthorized.useID, "consumed", now); err != nil {
			return false, err
		}
	}
	return false, nil
}

// terminalizePreauthorizedProofRefusal returns true only when the caller can
// commit the terminal transition and its closed audit fact together.
func terminalizePreauthorizedProofRefusal(ctx context.Context, tx pgx.Tx, queries *endpointdb.Queries, preauthorized preauthorizedProofAuthority, reason string, now time.Time) (bool, error) {
	if command, err := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorization_uses SET state=$2,terminal_at=$3 WHERE id=$1 AND state='reserved'`, preauthorized.useID, reason, now); err != nil || command.RowsAffected() != 1 {
		return false, claimFailure(err)
	}
	// Only the token's own clock ends the token. A lapsed claim or challenge
	// ends just this use; the token stays usable.
	if reason == "expired" && preauthorized.authorizationState == "active" && !preauthorized.authorizationExpiresAt.Time.After(now) {
		if command, err := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET state='expired',expired_at=COALESCE(expired_at,$2),generation=generation+1 WHERE id=$1 AND state='active'`, preauthorized.authorizationID, now); err != nil || command.RowsAffected() != 1 {
			return false, claimFailure(err)
		}
	}
	if err := insertPrepareAudit(ctx, queries, uuid.UUID(preauthorized.authorizationID.Bytes), preauthorized.useID, reason, now); err != nil {
		return false, err
	}
	return true, nil
}

type lockedPendingClaimProof struct {
	ID, ReservedDeviceID, ReservedKeyID, ChallengeID, InstanceID pgtype.UUID
	PublicKey, ChallengeDigest, BodyDigest                       []byte
	ClaimExpiresAt, IssuedAt, ExpiresAt                          pgtype.Timestamptz
}

func lockPendingClaimForProofSequential(ctx context.Context, tx pgx.Tx, claimID pgtype.UUID, secretDigest ClaimSecretDigest) (lockedPendingClaimProof, error) {
	var locked lockedPendingClaimProof
	if err := tx.QueryRow(ctx, `SELECT id,reserved_device_id,reserved_key_id,public_key,expires_at FROM device_enrollment_claims WHERE id=$1 AND secret_digest=$2 AND status='pending' FOR UPDATE`, claimID, secretDigest).Scan(
		&locked.ID, &locked.ReservedDeviceID, &locked.ReservedKeyID, &locked.PublicKey, &locked.ClaimExpiresAt,
	); err != nil {
		return locked, err
	}
	if err := tx.QueryRow(ctx, `SELECT id,challenge_digest,body_digest,issued_at,expires_at FROM device_authentication_challenges WHERE device_id=$1 AND key_id=$2 AND purpose='preapproval' AND status='pending' FOR UPDATE`, locked.ReservedDeviceID, locked.ReservedKeyID).Scan(
		&locked.ChallengeID, &locked.ChallengeDigest, &locked.BodyDigest, &locked.IssuedAt, &locked.ExpiresAt,
	); err != nil {
		return lockedPendingClaimProof{}, err
	}
	if err := tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&locked.InstanceID); err != nil {
		return lockedPendingClaimProof{}, err
	}
	return locked, nil
}

type preauthorizedProofAuthority struct {
	authorizationID, useID              pgtype.UUID
	authorizationState, useState        string
	authorizationExpiresAt              pgtype.Timestamptz
	useKeyFingerprint, claimFingerprint []byte
}
