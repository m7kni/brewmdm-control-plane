package device

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupbinding"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceadmission"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

var ErrDeviceAuthenticationConflict = errors.New("device authentication conflicts")

type AuthenticationSessionRequest struct {
	DeviceID          string
	KeyID             string
	ChallengeID       string
	IdempotencyDigest endpoint.IdempotencyDigest
	UnsignedBody      []byte
}

type AuthenticationSessionReceipt struct {
	InstanceID        string    `json:"instanceId"`
	DeviceID          string    `json:"deviceId"`
	KeyID             string    `json:"keyId"`
	ChallengeID       string    `json:"challengeId"`
	SessionID         string    `json:"sessionId"`
	IssuedAt          time.Time `json:"issuedAt"`
	IdleExpiresAt     time.Time `json:"idleExpiresAt"`
	AbsoluteExpiresAt time.Time `json:"absoluteExpiresAt"`
}

type AuthenticationSessionResult struct {
	Receipt         AuthenticationSessionReceipt
	CredentialState endpoint.CredentialState
	SessionToken    string
}

type AuthenticationSessionService struct {
	pool     *pgxpool.Pool
	appender audit.Appender
	random   io.Reader
}

func NewAuthenticationSessionService(pool *pgxpool.Pool, appender audit.Appender, random io.Reader) *AuthenticationSessionService {
	if random == nil {
		random = rand.Reader
	}
	return &AuthenticationSessionService{pool: pool, appender: appender, random: random}
}

func (service *AuthenticationSessionService) Complete(ctx context.Context, request AuthenticationSessionRequest, verifier endpoint.ProofVerifier) (AuthenticationSessionResult, error) {
	if service == nil || service.pool == nil || service.appender == nil || service.random == nil || verifier == nil || len(request.IdempotencyDigest) == 0 || len(request.UnsignedBody) == 0 || uint64(len(request.UnsignedBody)) > deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes {
		return AuthenticationSessionResult{}, ErrDeviceAuthenticationUnavailable
	}
	presentedDeviceID, err := parseCanonicalUUID(request.DeviceID)
	if err != nil {
		return AuthenticationSessionResult{}, ErrDeviceAuthenticationUnavailable
	}
	presentedKeyID, err := parseCanonicalUUID(request.KeyID)
	if err != nil {
		return AuthenticationSessionResult{}, ErrDeviceAuthenticationUnavailable
	}
	presentedChallengeID, err := parseCanonicalUUID(request.ChallengeID)
	if err != nil {
		return AuthenticationSessionResult{}, ErrDeviceAuthenticationUnavailable
	}
	fingerprint := sha256.Sum256(request.UnsignedBody)
	var result AuthenticationSessionResult
	rejected := false
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		deviceQueries := devicedb.New(tx)
		instanceRecord, err := deviceQueries.LockDeviceAdmissionInstance(ctx)
		if err != nil || !instanceRecord.Valid {
			return ErrDeviceAuthenticationUnavailable
		}
		instanceID := uuid.UUID(instanceRecord.Bytes)
		pre, err := derivePreResolutionAdmissionDigest(instanceID, request.DeviceID, request.KeyID)
		if err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		post := derivePostResolutionAdmissionDigest(instanceID, presentedDeviceID, presentedKeyID)
		if err := lockAdmissionKeys(ctx, deviceQueries, pre[:], post[:]); err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		lockedKey, err := deviceQueries.LockActiveDeviceKeyForAuthentication(ctx, devicedb.LockActiveDeviceKeyForAuthenticationParams{DeviceID: pgconv.UUID(presentedDeviceID), KeyID: pgconv.UUID(presentedKeyID)})
		if err != nil || !lockedKey.DeviceID.Valid || !lockedKey.KeyID.Valid {
			if err := checkSessionFailureBudget(ctx, deviceQueries, now, pre[:]); err != nil {
				return err
			}
			if err := recordAdmissionFailure(ctx, deviceQueries, pre[:], "pre-resolution", now); err != nil {
				return ErrDeviceAuthenticationUnavailable
			}
			rejected = true
			return nil
		}
		if stored, err := deviceQueries.GetAuthorityReceipt(ctx, request.IdempotencyDigest); err == nil {
			if stored.Operation != "device-session" || stored.ClaimID.Valid || stored.DeviceID != lockedKey.DeviceID || stored.KeyID != lockedKey.KeyID || !bytes.Equal(stored.RequestFingerprint, fingerprint[:]) {
				return ErrDeviceAuthenticationConflict
			}
			var receipt AuthenticationSessionReceipt
			if json.Unmarshal(stored.Receipt, &receipt) != nil || receipt.DeviceID != request.DeviceID || receipt.KeyID != request.KeyID || receipt.ChallengeID != request.ChallengeID {
				return ErrDeviceAuthenticationUnavailable
			}
			result = AuthenticationSessionResult{Receipt: receipt, CredentialState: endpoint.CredentialNotReissued}
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceAuthenticationUnavailable
		}
		challenge, err := deviceQueries.LockDeviceAuthenticationChallengeForSession(ctx, devicedb.LockDeviceAuthenticationChallengeForSessionParams{ID: pgconv.UUID(presentedChallengeID), DeviceID: lockedKey.DeviceID, KeyID: lockedKey.KeyID})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceAuthenticationUnavailable
		}
		if err == nil && challenge.Status == "replaced" {
			return store.ExpectedRollback(ErrDeviceAuthenticationUnavailable)
		}
		if err != nil || !challenge.ID.Valid || challenge.Status != "pending" || !challenge.IssuedAt.Valid || !challenge.ExpiresAt.Valid || !challenge.ExpiresAt.Time.After(now) {
			anomalyClass := audit.DeviceAuthenticationSessionChallengeUnbound
			challengePending := false
			switch {
			case err == nil && challenge.ID.Valid && challenge.Status != "pending":
				anomalyClass = audit.DeviceAuthenticationSessionChallengeTerminal
			case err == nil && challenge.ID.Valid && (!challenge.IssuedAt.Valid || !challenge.ExpiresAt.Valid):
				anomalyClass = audit.DeviceAuthenticationSessionChallengeStateInvalid
			case err == nil && challenge.ID.Valid && !challenge.ExpiresAt.Time.After(now):
				anomalyClass = audit.DeviceAuthenticationSessionChallengeExpired
				challengePending = true
			}
			return service.rejectKnownProof(ctx, tx, deviceQueries, pre[:], post[:], now, lockedKey.DeviceID, lockedKey.KeyID, pgconv.UUID(presentedChallengeID), challengePending, anomalyClass, &rejected)
		}
		expected := endpoint.ProofExpectation{
			InstanceID: instanceID.String(), Purpose: "device-session",
			DeviceID: request.DeviceID, KeyID: request.KeyID, PublicKey: lockedKey.PublicKey,
			ChallengeID: request.ChallengeID, ChallengeDigest: challenge.ChallengeDigest, BodyDigest: challenge.BodyDigest,
			Method: "POST", Route: "/agent/v1/authentication/session",
			IssuedAtUnix: challenge.IssuedAt.Time.Unix(), ExpiresAtUnix: challenge.ExpiresAt.Time.Unix(),
		}
		if endpoint.VerifyLockedProof(ctx, verifier, expected) != nil {
			return service.rejectKnownProof(ctx, tx, deviceQueries, pre[:], post[:], now, lockedKey.DeviceID, lockedKey.KeyID, challenge.ID, true, audit.DeviceAuthenticationSessionProofVerificationFailed, &rejected)
		}
		sessionID, err := uuid.NewRandomFromReader(service.random)
		if err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		token, err := randomBytes(service.random, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
		if err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		tokenDigest := sha256.Sum256(token)
		idleExpiresAt := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds) * time.Second)
		absoluteExpiresAt := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds) * time.Second)
		if rows, err := deviceQueries.CreateDeviceSessionFromAuthenticationChallenge(ctx, devicedb.CreateDeviceSessionFromAuthenticationChallengeParams{
			ID: pgconv.UUID(sessionID), DeviceID: lockedKey.DeviceID, KeyID: lockedKey.KeyID,
			AuthenticationChallengeID: challenge.ID, TokenDigest: tokenDigest[:], CreatedAt: pgconv.Timestamptz(now.UTC()),
			IdleExpiresAt: pgconv.Timestamptz(idleExpiresAt.UTC()), AbsoluteExpiresAt: pgconv.Timestamptz(absoluteExpiresAt.UTC()),
		}); err != nil || rows != 1 {
			return ErrDeviceAuthenticationUnavailable
		}
		receipt := AuthenticationSessionReceipt{
			InstanceID: instanceID.String(), DeviceID: request.DeviceID, KeyID: request.KeyID, ChallengeID: request.ChallengeID,
			SessionID: sessionID.String(), IssuedAt: now.UTC(), IdleExpiresAt: idleExpiresAt.UTC(), AbsoluteExpiresAt: absoluteExpiresAt.UTC(),
		}
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		if err := deviceQueries.StoreAuthorityReceipt(ctx, devicedb.StoreAuthorityReceiptParams{
			IdempotencyDigest: request.IdempotencyDigest, Operation: "device-session",
			DeviceID: lockedKey.DeviceID, KeyID: lockedKey.KeyID, SessionID: pgconv.UUID(sessionID),
			RequestFingerprint: fingerprint[:], Receipt: receiptJSON, CreatedAt: pgconv.Timestamptz(now.UTC()),
		}); err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		if rows, err := endpointdb.New(tx).ConsumeDeviceAuthenticationChallenge(ctx, endpointdb.ConsumeDeviceAuthenticationChallengeParams{ID: challenge.ID, ConsumedAt: pgconv.Timestamptz(now.UTC())}); err != nil || rows != 1 {
			return ErrDeviceAuthenticationUnavailable
		}
		if err := recordSetupContact(ctx, tx, lockedKey.DeviceID, challenge.ID, now); err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, request.DeviceID); err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		result = AuthenticationSessionResult{Receipt: receipt, CredentialState: endpoint.CredentialIssued, SessionToken: base64.RawURLEncoding.EncodeToString(token)}
		return nil
	})
	if err != nil {
		return AuthenticationSessionResult{}, err
	}
	if rejected {
		return AuthenticationSessionResult{}, ErrDeviceAuthenticationUnavailable
	}
	return result, nil
}

// Only a newly verified proof reaches here. Neither a receipt replay nor a
// challenge from an older enrolment refreshes the latest contact.
func recordSetupContact(ctx context.Context, tx pgx.Tx, deviceID, challengeID pgtype.UUID, at time.Time) error {
	current, err := setupbinding.Current(ctx, tx, deviceID)
	if err != nil || !current.Enrolment.Valid {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_setup_agent_contacts(endpoint_id,enrolment_id,authentication_generation,contacted_at)
 SELECT device_id,setup_enrolment_id,setup_authentication_generation,$5 FROM device_authentication_challenges
 WHERE id=$1 AND device_id=$2 AND setup_enrolment_id=$3 AND setup_authentication_generation=$4
 ON CONFLICT (endpoint_id) DO UPDATE SET
 enrolment_id=EXCLUDED.enrolment_id, authentication_generation=EXCLUDED.authentication_generation, contacted_at=EXCLUDED.contacted_at`,
		challengeID, deviceID, current.Enrolment, current.Generation, at)
	return err
}

func (service *AuthenticationSessionService) rejectKnownProof(ctx context.Context, tx pgx.Tx, queries *devicedb.Queries, pre, post []byte, now time.Time, deviceID, keyID, challengeID pgtype.UUID, challengePending bool, anomalyClass audit.DeviceAuthenticationAnomalyClass, rejected *bool) error {
	if err := checkSessionFailureBudget(ctx, queries, now, pre, post); err != nil {
		return err
	}
	if err := recordAdmissionFailure(ctx, queries, pre, "pre-resolution", now); err != nil {
		return ErrDeviceAuthenticationUnavailable
	}
	if err := recordAdmissionFailure(ctx, queries, post, "post-resolution", now); err != nil {
		return ErrDeviceAuthenticationUnavailable
	}
	if challengePending {
		if rows, err := queries.MarkDeviceAuthenticationChallengeFailed(ctx, devicedb.MarkDeviceAuthenticationChallengeFailedParams{ID: challengeID, FailedAt: pgconv.Timestamptz(now.UTC())}); err != nil || rows != 1 {
			return ErrDeviceAuthenticationUnavailable
		}
	}
	entry, err := audit.NewDeviceSessionAuthenticationAnomaly(
		anomalyClass,
		audit.DeviceAuthenticationAnomalyRefused,
		uuid.UUID(deviceID.Bytes).String(),
		uuid.UUID(keyID.Bytes).String(),
		uuid.UUID(challengeID.Bytes).String(),
	)
	if err != nil || service.appender.Append(ctx, tx, entry) != nil {
		return ErrDeviceAuthenticationUnavailable
	}
	*rejected = true
	return nil
}

func checkSessionFailureBudget(ctx context.Context, queries *devicedb.Queries, now time.Time, digests ...[]byte) error {
	for _, digest := range digests {
		allowed, err := admissionAllowed(ctx, queries, digest, now)
		if err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		if !allowed {
			return ErrDeviceAdmissionExceeded
		}
	}
	return nil
}

func recordAdmissionFailure(ctx context.Context, queries *devicedb.Queries, digest []byte, kind string, now time.Time) error {
	windowEnd := now.Add(time.Duration(deviceadmission.DeviceAdmissionFailedProofWindowSeconds) * time.Second)
	_, err := queries.RecordDeviceAdmissionFailure(ctx, devicedb.RecordDeviceAdmissionFailureParams{
		KeyDigest: digest, KeyKind: kind, Now: pgconv.Timestamptz(now.UTC()), ExpiresAt: pgconv.Timestamptz(windowEnd.UTC()),
		MaxFailures: int32(deviceadmission.DeviceAdmissionFailedProofAttempts),
	})
	return err
}
