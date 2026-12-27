package endpoint

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

type ClaimConsumptionChallengeRequest struct {
	ClaimID      string
	SecretDigest ClaimSecretDigest
	UnsignedBody []byte
}

type ClaimConsumptionChallenge struct {
	ClaimID                string
	InstanceID             string
	DeviceID               string
	KeyID                  string
	ChallengeID            string
	Challenge              string
	ChallengeDigest        ChallengeDigest
	BodyDigest             BodyDigest
	Platform               string
	HomebrewPrefix         string
	DeviceIdentityCustody  string // Set only for a commitment v2 challenge.
	DeviceAuthorityVersion int64
	ExpectedPolicyKeyEpoch *int64
	IssuedAt               time.Time
	ExpiresAt              time.Time
}

type ClaimConsumptionChallengeService struct {
	pool        *pgxpool.Pool
	policy      EnrollmentPolicyRecorder
	random      io.Reader
	databaseNow TransactionClock
}

func NewClaimConsumptionChallengeService(pool *pgxpool.Pool, policy EnrollmentPolicyRecorder, random io.Reader) *ClaimConsumptionChallengeService {
	if random == nil {
		random = rand.Reader
	}
	return &ClaimConsumptionChallengeService{pool: pool, policy: policy, random: random, databaseNow: postgresTransactionClock}
}

// WithTransactionClockForTest returns an isolated copy with a deterministic clock.
func (service *ClaimConsumptionChallengeService) WithTransactionClockForTest(clock TransactionClock) *ClaimConsumptionChallengeService {
	if service == nil || clock == nil {
		return nil
	}
	clone := *service
	clone.databaseNow = clock
	return &clone
}

func (service *ClaimConsumptionChallengeService) Issue(ctx context.Context, request ClaimConsumptionChallengeRequest) (ClaimConsumptionChallenge, error) {
	if service == nil || service.pool == nil || service.policy == nil || service.random == nil || request.ClaimID == "" || len(request.SecretDigest) == 0 || len(request.UnsignedBody) == 0 || uint64(len(request.UnsignedBody)) > deviceauthv2.DeviceAuthenticationV2UnsignedRequestBodyBytes {
		return ClaimConsumptionChallenge{}, ErrClaimUnavailable
	}
	var result ClaimConsumptionChallenge
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentClaimConsumptionChallenge)
	err := store.WithTx(txCtx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		claimID, err := parseUUID(request.ClaimID)
		if err != nil {
			return ErrClaimUnavailable
		}
		queries := endpointdb.New(tx)
		var preauthorizedMapping *lockedPreauthorizedClaimMapping
		preauthorizedPersistence, err := preauthorizedEnrollmentPersistenceAvailable(ctx, tx)
		if err != nil {
			return claimFailure(err)
		}
		if preauthorizedPersistence {
			preauthorizedMapping, err = lockPreauthorizedClaimMapping(ctx, tx, claimID)
			if err != nil {
				return claimFailure(err)
			}
		}
		locked, err := lockApprovedClaimForConsumptionChallengeSequential(ctx, tx, claimID, request.SecretDigest)
		if err != nil || !locked.ID.Valid || !locked.ReservedDeviceID.Valid || !locked.ReservedKeyID.Valid || !locked.ExpiresAt.Valid || !locked.InstanceID.Valid {
			return claimFailure(err)
		}
		proposal, err := locked.Custody.proposal(request.ClaimID, request.UnsignedBody)
		if err != nil {
			return err
		}
		pair := proposal.pair
		if preauthorizedPersistence && preauthorizedMapping == nil {
			if err := verifyAbsentPreauthorizedClaimMapping(ctx, tx, claimID); err != nil {
				return err
			}
		}
		now, err := service.databaseNow(ctx, tx)
		if err != nil || !locked.ExpiresAt.Time.After(now) {
			return claimFailure(err)
		}
		if preauthorizedMapping != nil && (!preauthorizedMapping.authorizationExpiresAt.Valid || !preauthorizedAuthorizationLive(now, preauthorizedMapping.authorizationExpiresAt.Time)) {
			return ErrClaimUnavailable
		}
		policyEpoch, err := service.policy.LockEnrollmentPolicyCommitment(ctx, tx)
		if err != nil || locked.ProposedDeviceAuthorityVersion <= 0 || policyEpoch == nil || *policyEpoch <= 0 {
			return claimFailure(err)
		}
		now, err = service.databaseNow(ctx, tx)
		if err != nil || !locked.ExpiresAt.Time.After(now) {
			return claimFailure(err)
		}
		// Do not replace a challenge if the portal authorisation expired
		// while waiting for the policy state lock.
		if preauthorizedMapping != nil && !preauthorizedMapping.targetGroupID.Valid &&
			!preauthorizedAuthorizationLive(now, preauthorizedMapping.authorizationExpiresAt.Time) {
			return ErrClaimUnavailable
		}
		challengeID, err := uuid.NewRandomFromReader(service.random)
		if err != nil {
			return ErrClaimUnavailable
		}
		bodyDigest := sha256.Sum256(request.UnsignedBody)
		preauthorized := preauthorizedMapping != nil
		var challenge []byte
		if preauthorized {
			challenge = deterministicPreauthorizedCompletionChallenge(request.SecretDigest, challengeID, uuid.UUID(locked.ReservedDeviceID.Bytes), uuid.UUID(locked.ReservedKeyID.Bytes), bodyDigest[:])
		} else {
			challenge, err = randomBytes(service.random, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1ChallengeBytes))
			if err != nil {
				return ErrClaimUnavailable
			}
		}
		challengeDigest := sha256.Sum256(challenge)
		expiresAt := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2ClaimConsumptionChallengeLifetimeSeconds) * time.Second)
		challengePG, err := parseUUID(challengeID.String())
		if err != nil {
			return ErrClaimUnavailable
		}
		if _, err := queries.SupersedePendingDeviceAuthenticationChallenges(ctx, endpointdb.SupersedePendingDeviceAuthenticationChallengesParams{
			DeviceID: locked.ReservedDeviceID, KeyID: locked.ReservedKeyID, Now: pgconv.Timestamptz(now.UTC()),
		}); err != nil {
			return claimFailure(err)
		}
		paired, err := hasReaderConfirmation(ctx, tx, claimID)
		if err != nil || paired != (pair.ClaimID != "") {
			return claimFailure(err)
		}
		if paired {
			var occurrence pgtype.UUID
			if preauthorized {
				return ErrClaimUnavailable
			}
			if err := tx.QueryRow(ctx, `SELECT reader_occurrence_id FROM device_enrollment_approvals WHERE claim_id=$1 AND reader_withdrawn_at IS NULL`, claimID).Scan(&occurrence); err != nil || !occurrence.Valid {
				return claimFailure(err)
			}
			channel, err := lockPinnedReaderChannel(ctx, tx, claimID, occurrence)
			if err != nil {
				return claimFailure(err)
			}
			var issued bool
			if err := tx.QueryRow(ctx, `WITH selection AS MATERIALIZED (SELECT reader_pair_pin($1,NULL) AS pin)
			SELECT issue_reader_pair_challenge($1,(pin).occurrence_id,$2,$3,$4,$5,$6)
			FROM selection JOIN device_enrollment_claims c ON c.id=$1 WHERE (pin).instance_id=$7 AND c.reserved_device_id=$8
			AND c.reserved_key_id=$9 AND (pin).enrolment_id=$10 AND (pin).authentication_generation=$11
			AND (pin).occurrence_id=$12 AND EXISTS(SELECT 1 FROM mdm_enrolments e WHERE e.id=(pin).enrolment_id AND e.device_channel_id=$13)
			AND NOT EXISTS(SELECT 1 FROM mdm_agent_device_correlations m WHERE m.device_channel_id=$13 AND m.status='verified')`,
				claimID, challengePG, challengeDigest[:], bodyDigest[:], now, expiresAt, pair.InstanceID, pair.DeviceID, pair.KeyID, pair.EnrolmentID, pair.AuthenticationGeneration, occurrence, channel).Scan(&issued); err != nil || !issued {
				return readerPairFailure(err)
			}
		} else if _, err := tx.Exec(ctx, `
			INSERT INTO device_authentication_challenges (
				id, device_id, key_id, challenge_digest, body_digest, platform, homebrew_prefix,
				purpose, status, issued_at, expires_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, 'claim-consumption', 'pending', $8, $9)`,
			challengePG, locked.ReservedDeviceID, locked.ReservedKeyID, challengeDigest[:], bodyDigest[:],
			proposal.platform, proposal.homebrewPrefix, pgconv.Timestamptz(now.UTC()), pgconv.Timestamptz(expiresAt.UTC())); err != nil {
			return claimFailure(err)
		}
		result = ClaimConsumptionChallenge{
			ClaimID: request.ClaimID, InstanceID: uuid.UUID(locked.InstanceID.Bytes).String(),
			DeviceID: uuid.UUID(locked.ReservedDeviceID.Bytes).String(), KeyID: uuid.UUID(locked.ReservedKeyID.Bytes).String(),
			ChallengeID: challengeID.String(), Challenge: base64.RawURLEncoding.EncodeToString(challenge),
			ChallengeDigest: challengeDigest[:], BodyDigest: bodyDigest[:], DeviceAuthorityVersion: locked.ProposedDeviceAuthorityVersion,
			Platform: proposal.platform, HomebrewPrefix: proposal.homebrewPrefix, DeviceIdentityCustody: locked.Custody.commitmentCustody(),
			ExpectedPolicyKeyEpoch: cloneInt64(policyEpoch), IssuedAt: now.UTC(), ExpiresAt: expiresAt.UTC(),
		}
		return nil
	})
	if err != nil {
		return ClaimConsumptionChallenge{}, err
	}
	return result, nil
}

type lockedApprovedClaimForConsumptionChallenge struct {
	ID, ReservedDeviceID, ReservedKeyID, InstanceID pgtype.UUID
	ProposedDeviceAuthorityVersion                  int64
	Custody                                         claimCustody
	ExpiresAt                                       pgtype.Timestamptz
}

func lockApprovedClaimForConsumptionChallengeSequential(ctx context.Context, tx pgx.Tx, claimID pgtype.UUID, secretDigest ClaimSecretDigest) (lockedApprovedClaimForConsumptionChallenge, error) {
	var locked lockedApprovedClaimForConsumptionChallenge
	if err := tx.QueryRow(ctx, `SELECT id,reserved_device_id,reserved_key_id,proposed_device_authority_version,initiation_version,platform,device_identity_custody,expires_at FROM device_enrollment_claims WHERE id=$1 AND secret_digest=$2 AND status='approved' FOR UPDATE`, claimID, secretDigest).Scan(
		&locked.ID, &locked.ReservedDeviceID, &locked.ReservedKeyID, &locked.ProposedDeviceAuthorityVersion, &locked.Custody.version, &locked.Custody.platform, &locked.Custody.custody, &locked.ExpiresAt,
	); err != nil {
		return locked, err
	}
	var approvalClaimID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT claim_id FROM device_enrollment_approvals WHERE claim_id=$1 AND decision='approved' FOR UPDATE`, claimID).Scan(&approvalClaimID); err != nil || approvalClaimID != claimID {
		return lockedApprovedClaimForConsumptionChallenge{}, claimFailure(err)
	}
	if err := tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&locked.InstanceID); err != nil {
		return lockedApprovedClaimForConsumptionChallenge{}, err
	}
	return locked, nil
}

func deterministicPreauthorizedCompletionChallenge(secretDigest []byte, challengeID, deviceID, keyID uuid.UUID, bodyDigest []byte) []byte {
	mac := hmac.New(sha256.New, secretDigest)
	_, _ = mac.Write([]byte("brewmdm.pre-authorisation-completion-challenge.v1"))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(challengeID[:])
	_, _ = mac.Write(deviceID[:])
	_, _ = mac.Write(keyID[:])
	_, _ = mac.Write(bodyDigest)
	return mac.Sum(nil)
}
