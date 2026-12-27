package endpoint

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// initiateReusable admits one device key to a token redeemed on the claim
// route: a reusable enrolment token, or a one-device token with a limit of one
// (#4331). The caller holds the token's row lock, so admissions for one token
// run one at a time.
//
// Each distinct key gets its own use, claim and preapproval challenge, and the
// same key replays its live reservation, under a new device name too: the name
// is a label, not the claimant. Nothing is spent here: the proof that
// commits an enrolment debits one use (VerifyPendingClaimProofTransition), so
// an abandoned reservation costs nothing. A refusal of the token itself
// records its distinct reason (revoked, expired or exhausted) with no use, and
// the device still sees the one opaque public refusal.
func (service *PreauthorizedEnrollmentPrepareService) initiateReusable(ctx context.Context, tx pgx.Tx, authorization preauthorizedClaimAuthorization, input PreauthorizedClaimInitiationInput, capability, publicKey, fingerprint []byte, variant updatevariant.Variant) (PreauthorizedClaimInitiationResult, bool, error) {
	var result PreauthorizedClaimInitiationResult
	// The retired signed prepare flow bound a one-device token to one key. Such
	// a token is spent: its Mac enrols again with a new one (#259).
	//
	// The token's platform and custody must be the claim's. A version 2 claim
	// names neither and means macOS.
	claim := input.claimCustody()
	lookupVersion := uint16(authorization.lookupKeyVersion) //nolint:gosec // schema requires a positive smallint.
	lookupKey := service.lookupKeys[lookupVersion]
	if len(lookupKey) != sha256.Size || !hmac.Equal(authorization.lookupMAC, PreauthorizedEnrollmentLookupMAC(lookupKey, lookupVersion, capability)) ||
		authorization.variant != input.EndpointUpdateVariant || authorization.platform != claim.platform || authorization.custody != claim.custody || len(authorization.boundFingerprint) != 0 {
		return result, false, ErrPreauthorizedEnrollmentForbidden
	}
	now, err := service.databaseNow(ctx, tx)
	if err != nil {
		return result, false, fmt.Errorf("%w: database clock: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	authorizationID := uuid.UUID(authorization.id.Bytes)
	queries := endpointdb.New(tx)
	refuse := func(reason string) (PreauthorizedClaimInitiationResult, bool, error) {
		if auditErr := insertPrepareAudit(ctx, queries, authorizationID, pgtype.UUID{}, reason, now); auditErr != nil {
			return PreauthorizedClaimInitiationResult{}, false, fmt.Errorf("%w: refusal audit: %w", ErrPreauthorizedEnrollmentUnavailable, auditErr)
		}
		return PreauthorizedClaimInitiationResult{}, true, nil
	}
	switch {
	case authorization.state == "revoked":
		return refuse("revoked")
	case authorization.state == "consumed":
		if err := contestManagedDelivery(ctx, tx, authorization, fingerprint); err != nil {
			return result, false, fmt.Errorf("%w: contest delivery: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		return refuse("exhausted")
	case authorization.state == "expired":
		return refuse("expired")
	case authorization.state == "active" && !authorization.expiresAt.Time.After(now):
		command, expireErr := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET state='expired',expired_at=$2,generation=generation+1 WHERE id=$1 AND state='active' AND bound_device_key_fingerprint IS NULL`, authorization.id, now)
		if expireErr != nil || command.RowsAffected() != 1 {
			return result, false, ErrPreauthorizedEnrollmentUnavailable
		}
		return refuse("expired")
	case authorization.state != "active":
		return result, false, ErrPreauthorizedEnrollmentForbidden
	}
	// A sign-in's token has no group. The proof and completion each check that
	// the person who signed in is still active.
	//
	// An agent credential mints only one-device tokens. Such a token admits a
	// device only while its issuing credential, grant and Owner stay live.
	issuer, err := checkAgentAuthorizationIssuer(ctx, tx, authorization.id, true)
	if err != nil {
		return result, false, fmt.Errorf("%w: check agent issuer: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	if !issuer.live {
		return result, true, nil
	}
	if issuer.agentIssued {
		if now, err = service.databaseNow(ctx, tx); err != nil {
			return result, false, fmt.Errorf("%w: database clock: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		if !authorization.expiresAt.Time.After(now) || !issuer.tokenExpiresAt.After(now) {
			return result, true, nil
		}
	}
	// A token the server sent to a Mac works only while that Mac still
	// qualifies for automatic agent rollout, and only for a claim that names
	// that Mac (#4139).
	if admitted, err := admitManagedDeliveryClaim(ctx, tx, authorization, input); err != nil {
		return result, false, fmt.Errorf("%w: check delivery: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	} else if !admitted {
		return refuse("revoked")
	}

	// An Owner repair, before that route was retired (#259), named the device
	// key its successor is for. No other key may reserve an unspent successor.
	if authorization.repairFingerprint != nil && !hmac.Equal(authorization.repairFingerprint, fingerprint) {
		return result, true, nil
	}

	// The claim secret and challenge derive from the presenting key, so a
	// replay reconstructs exactly what the first admission returned.
	authorization.publicKey = publicKey
	authorization.proposedName = input.ProposedName
	var use preauthorizedClaimUse
	var claimName, claimStatus string
	var stored claimCustody
	var claimExpiresAt pgtype.Timestamptz
	// Lock the use row alone, then read its claim, so no row lock spans a join.
	scanErr := tx.QueryRow(ctx, `SELECT id,claim_id,device_id,key_id,state,reserved_at
		FROM preauthorized_enrollment_authorization_uses
		WHERE authorization_id=$1 AND key_fingerprint=$2
		  AND state IN ('reserved','proof-verified','consumed') AND claim_id IS NOT NULL
		FOR UPDATE`, authorization.id, fingerprint).Scan(
		&use.id, &use.claimID, &use.deviceID, &use.keyID, &use.state, &use.reservedAt,
	)
	if scanErr == nil {
		scanErr = tx.QueryRow(ctx, `SELECT proposed_name,status,expires_at,initiation_version,platform,device_identity_custody FROM device_enrollment_claims WHERE id=$1`, use.claimID).Scan(&claimName, &claimStatus, &claimExpiresAt, &stored.version, &stored.platform, &stored.custody)
	}
	switch {
	case errors.Is(scanErr, pgx.ErrNoRows):
	case scanErr != nil:
		return result, false, fmt.Errorf("%w: lock key use: %w", ErrPreauthorizedEnrollmentUnavailable, scanErr)
	case use.state == "reserved" && (claimStatus == "expired" ||
		claimStatus == "pending" && (!claimExpiresAt.Valid || !claimExpiresAt.Time.After(now))):
		// The reservation lapsed before proof, and retention may have cleared
		// its claim since. End that use so the same key can reserve again; it
		// never spent anything.
		command, lapseErr := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorization_uses SET state='expired',terminal_at=$2 WHERE id=$1 AND state='reserved'`, use.id, now)
		if lapseErr != nil || command.RowsAffected() != 1 {
			return result, false, ErrPreauthorizedEnrollmentUnavailable
		}
		if auditErr := insertPrepareAudit(ctx, queries, authorizationID, use.id, "expired", now); auditErr != nil {
			return result, false, fmt.Errorf("%w: lapse audit: %w", ErrPreauthorizedEnrollmentUnavailable, auditErr)
		}
	case use.state != "reserved" || claimStatus != "pending" ||
		!use.claimID.Valid || !use.deviceID.Valid || !use.keyID.Valid:
		// This key already enrolled through the token. A replay never re-spends
		// or widens a use. An exact retry of a committed proof or completion
		// replays on those routes instead.
		return result, true, nil
	case stored != claim:
		// The first message fixed the revision, platform and custody. A repeat
		// that changes one is another claim, not a replay of this one.
		return result, true, nil
	default:
		if claimName != input.ProposedName {
			if renameErr := renamePendingPreauthorizedClaim(ctx, tx, use, input); renameErr != nil {
				return result, false, fmt.Errorf("%w: rename pending claim: %w", ErrPreauthorizedEnrollmentUnavailable, renameErr)
			}
		}
		message, messageErr := service.preauthorizedClaimCreated(ctx, tx, authorization, use)
		if messageErr != nil {
			return result, false, fmt.Errorf("%w: reconstruct created response: %w", ErrPreauthorizedEnrollmentUnavailable, messageErr)
		}
		result.Message = message
		return result, false, nil
	}

	// The whole reservation must fit inside the token's lifetime.
	if !preauthorizedReservationFits(now, authorization.expiresAt.Time) {
		return result, true, nil
	}
	reservationExpiry := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2PreauthorizationReservationLifetimeSeconds) * time.Second)
	useID, claimID, deviceID, keyID, challengeID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	use = preauthorizedClaimUse{id: pgconv.UUID(useID), claimID: pgconv.UUID(claimID), deviceID: pgconv.UUID(deviceID), keyID: pgconv.UUID(keyID), state: "reserved", reservedAt: pgconv.Timestamptz(now.UTC())}
	secret := service.derivePreauthorizedValue(preauthorizedClaimSecretDomain, lookupVersion, authorization.id, use.id, use.claimID, use.deviceID, use.keyID, fingerprint)
	challenge := service.derivePreauthorizedValue(preauthorizedChallengeDomain, lookupVersion, authorization.id, use.id, use.claimID, use.deviceID, use.keyID, fingerprint)
	locator := service.derivePreauthorizedValue(preauthorizedLocatorDomain, lookupVersion, authorization.id, use.id, use.claimID, use.deviceID, use.keyID, fingerprint)
	secretDigest, challengeDigest := sha256.Sum256(secret), sha256.Sum256(challenge)
	bodyDigest, err := preauthorizedProofBodyDigest(input, useID, claimID, challengeID, deviceID, keyID)
	if err != nil {
		return result, false, ErrPreauthorizedEnrollmentUnavailable
	}
	challengeExpiry := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2PreApprovalChallengeLifetimeSeconds) * time.Second)
	placement := ""
	if authorization.placement.Valid {
		placement = authorization.placement.String
	}
	if err := createPendingClaim(ctx, tx, claimRecord{
		ClaimID: claimID.String(), DeviceID: deviceID.String(), KeyID: keyID.String(), SecretDigest: secretDigest[:], LocatorDigest: locator,
		PublicKey: publicKey, Fingerprint: fingerprint, ProposedName: input.ProposedName, ProposedPlacement: placement,
		EndpointUpdateVariant: variant, Custody: claim,
		ChallengeID: challengeID.String(), ChallengePurpose: "preapproval", ChallengeDigest: challengeDigest[:], BodyDigest: bodyDigest[:],
		ExpiresAt: reservationExpiry, ChallengeExpiresAt: challengeExpiry,
	}, now); err != nil {
		return result, false, fmt.Errorf("%w: create claim: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO preauthorized_enrollment_authorization_uses
		(id,authorization_id,claim_id,device_id,key_id,key_fingerprint,target_group_id,state,reserved_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'reserved',$8)`,
		use.id, authorization.id, use.claimID, use.deviceID, use.keyID, fingerprint, authorization.targetGroupID, now); err != nil {
		return result, false, fmt.Errorf("%w: create authorization use: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	if err := insertPrepareAudit(ctx, queries, authorizationID, use.id, "reservation-created", now); err != nil {
		return result, false, fmt.Errorf("%w: create reservation audit: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	message, err := service.preauthorizedClaimCreated(ctx, tx, authorization, use)
	if err != nil {
		return result, false, fmt.Errorf("%w: reconstruct created response: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	result.Message = message
	result.Created = true
	return result, false, nil
}

// renamePendingPreauthorizedClaim gives an unproved claim the name its Mac has
// now. The proof covers the name, so the challenge must expect the new one. The
// caller holds the token and use locks that a proof also takes first.
func renamePendingPreauthorizedClaim(ctx context.Context, tx pgx.Tx, use preauthorizedClaimUse, input PreauthorizedClaimInitiationInput) error {
	command, err := tx.Exec(ctx, `UPDATE device_enrollment_claims SET proposed_name=$2 WHERE id=$1 AND status='pending'`, use.claimID, input.ProposedName)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrClaimUnavailable
	}
	var challengeID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM device_authentication_challenges
		WHERE device_id=$1 AND key_id=$2 AND purpose='preapproval' AND status='pending' FOR UPDATE`, use.deviceID, use.keyID).Scan(&challengeID); err != nil {
		return err
	}
	bodyDigest, err := preauthorizedProofBodyDigest(input, uuid.UUID(use.id.Bytes), uuid.UUID(use.claimID.Bytes), uuid.UUID(challengeID.Bytes), uuid.UUID(use.deviceID.Bytes), uuid.UUID(use.keyID.Bytes))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE device_authentication_challenges SET body_digest=$2 WHERE id=$1`, challengeID, bodyDigest[:])
	return err
}
