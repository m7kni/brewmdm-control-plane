package endpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
)

var (
	ErrClaimCompletionConflict           = errors.New("enrollment completion conflicts")
	ErrClaimCompletionActiveNameConflict = errors.New("enrollment completion active name conflicts")
	ErrPreauthorizedPlacementUnavailable = errors.New("pre-authorized enrollment placement is unavailable")
)

type CredentialState string

const (
	CredentialIssued      CredentialState = "issued"
	CredentialNotReissued CredentialState = "not-reissued"
)

type ClaimCompletionRequest struct {
	ClaimID           string
	SecretDigest      ClaimSecretDigest
	IdempotencyDigest IdempotencyDigest
	UnsignedBody      []byte
}

type EnrollmentReceipt struct {
	InstanceID               string    `json:"instanceId"`
	ClaimID                  string    `json:"claimId"`
	DeviceID                 string    `json:"deviceId"`
	KeyID                    string    `json:"keyId"`
	SessionID                string    `json:"sessionId"`
	DeviceName               string    `json:"deviceName"`
	Placement                *string   `json:"placement"`
	DeviceAuthorityVersion   int64     `json:"deviceAuthorityVersion"`
	ExpectedPolicyKeyEpoch   *int64    `json:"expectedPolicyKeyEpoch"`
	EnrolledAt               time.Time `json:"enrolledAt"`
	SessionIdleExpiresAt     time.Time `json:"sessionIdleExpiresAt"`
	SessionAbsoluteExpiresAt time.Time `json:"sessionAbsoluteExpiresAt"`
}

// EnrollmentPolicyCommitment is the transaction-locked monotonic floor that
// the endpoint signs during enrollment and retains in its immutable binding.
type EnrollmentPolicyCommitment struct {
	DeviceAuthorityVersion int64
	ExpectedPolicyKeyEpoch *int64
}

// ClaimCompletionResult holds one receipt, in the revision the claim fixed.
type ClaimCompletionResult struct {
	// Receipt answers a version 2 claim.
	Receipt EnrollmentReceipt
	// ReceiptV2 answers a version 3 claim. It is nil for any other.
	ReceiptV2       *enrollmentcommitment.ReceiptV2
	CredentialState CredentialState
	SessionToken    string
}

// EnrollmentPolicyRecorder joins policy bootstrap entitlement creation to the
// endpoint-owned enrollment transaction without importing the policy domain.
type EnrollmentPolicyRecorder interface {
	LockEnrollmentPolicyCommitment(context.Context, pgx.Tx) (*int64, error)
	RecordEnrollmentPolicyBootstrap(context.Context, pgx.Tx, string, string, string, EnrollmentPolicyCommitment) (EnrollmentPolicyCommitment, error)
}

type ClaimCompletionService struct {
	pool        *pgxpool.Pool
	appender    audit.Appender
	policy      EnrollmentPolicyRecorder
	random      io.Reader
	databaseNow TransactionClock
}

func NewClaimCompletionService(pool *pgxpool.Pool, appender audit.Appender, policy EnrollmentPolicyRecorder, random ...io.Reader) *ClaimCompletionService {
	source := io.Reader(rand.Reader)
	if len(random) != 0 && random[0] != nil {
		source = random[0]
	}
	return &ClaimCompletionService{pool: pool, appender: appender, policy: policy, random: source, databaseNow: postgresTransactionClock}
}

// WithTransactionClockForTest returns an isolated copy with a deterministic clock.
func (service *ClaimCompletionService) WithTransactionClockForTest(clock TransactionClock) *ClaimCompletionService {
	if service == nil || clock == nil {
		return nil
	}
	clone := *service
	clone.databaseNow = clock
	return &clone
}

func (service *ClaimCompletionService) Complete(ctx context.Context, request ClaimCompletionRequest, verifier EnrollmentCommitmentVerifier) (ClaimCompletionResult, error) {
	if service == nil || service.pool == nil || service.appender == nil || service.policy == nil || service.random == nil || verifier == nil || request.ClaimID == "" || len(request.SecretDigest) == 0 || len(request.IdempotencyDigest) == 0 || len(request.UnsignedBody) == 0 {
		return ClaimCompletionResult{}, ErrClaimUnavailable
	}
	fingerprint := sha256.Sum256(request.UnsignedBody)
	var result ClaimCompletionResult
	var activeNameConflict bool
	var placementFailed bool
	var copiedKey bool
	// Group placement must see target writes committed while it waits for the
	// group row. Use a fresh statement snapshot after taking that lock.
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentClaimComplete)
	err := store.WithTx(txCtx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		claimID, err := parseUUID(request.ClaimID)
		if err != nil {
			return ErrClaimUnavailable
		}
		var preauthorizedMapping *lockedPreauthorizedClaimMapping
		preauthorizedPersistence, availabilityErr := preauthorizedEnrollmentPersistenceAvailable(ctx, tx)
		if availabilityErr != nil {
			return claimFailure(availabilityErr)
		} else if preauthorizedPersistence {
			preauthorizedMapping, err = lockCompletionPreauthorizedMapping(ctx, tx, claimID, request.SecretDigest)
			if err != nil {
				return claimFailure(err)
			}
		}
		endpointQueries := endpointdb.New(tx)
		lockedClaim, err := endpointQueries.LockClaimForCompletionReplay(ctx, endpointdb.LockClaimForCompletionReplayParams{ID: claimID, SecretDigest: request.SecretDigest})
		if err != nil || !lockedClaim.ID.Valid {
			return claimFailure(err)
		}
		if preauthorizedPersistence && preauthorizedMapping == nil {
			if err := verifyAbsentPreauthorizedClaimMapping(ctx, tx, claimID); err != nil {
				return err
			}
		}
		lockedVariant, ok := updatevariant.Parse(lockedClaim.EndpointUpdateVariant)
		if !ok {
			return ErrClaimUnavailable
		}
		deviceQueries := devicedb.New(tx)
		if stored, err := deviceQueries.GetAuthorityReceipt(ctx, request.IdempotencyDigest); err == nil {
			if preauthorizedMapping != nil {
				if err := lockOpenPreauthorizedCompletionReceipt(ctx, tx, preauthorizedMapping); err != nil {
					return err
				}
			}
			if stored.Operation != "claim-consumption" || !stored.ClaimID.Valid || stored.ClaimID != claimID || !stored.DeviceAuthorityVersion.Valid || stored.DeviceAuthorityVersion.Int64 <= 0 || !stored.ExpectedPolicyKeyEpoch.Valid || stored.ExpectedPolicyKeyEpoch.Int64 <= 0 || !bytes.Equal(stored.RequestFingerprint, fingerprint[:]) {
				return ErrClaimCompletionConflict
			}
			if preauthorizedMapping != nil && (stored.DeviceID != preauthorizedMapping.deviceID || stored.KeyID != preauthorizedMapping.keyID) {
				return ErrClaimUnavailable
			}
			if lockedClaim.InitiationVersion == claimInitiationV3 {
				receipt, err := enrollmentcommitment.DecodeReceiptV2(stored.Receipt)
				if err != nil || !receiptV2MatchesStored(receipt, request.ClaimID, lockedClaim, stored) {
					return ErrClaimUnavailable
				}
				result = ClaimCompletionResult{ReceiptV2: &receipt, CredentialState: CredentialNotReissued}
				return nil
			}
			receipt, err := decodeStoredEnrollmentReceipt(stored.Receipt)
			if err != nil || receipt.ClaimID != request.ClaimID || receipt.DeviceID != uuid.UUID(stored.DeviceID.Bytes).String() || receipt.KeyID != uuid.UUID(stored.KeyID.Bytes).String() || !stored.SessionID.Valid || receipt.SessionID != uuid.UUID(stored.SessionID.Bytes).String() || receipt.DeviceAuthorityVersion != stored.DeviceAuthorityVersion.Int64 || !receiptEpochMatchesStored(receipt.ExpectedPolicyKeyEpoch, stored.ExpectedPolicyKeyEpoch) {
				return ErrClaimUnavailable
			}
			result = ClaimCompletionResult{Receipt: receipt, CredentialState: CredentialNotReissued}
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return claimFailure(err)
		}
		locked, err := lockApprovedClaimForConsumptionProof(ctx, tx, claimID, request.SecretDigest, preauthorizedPersistence)
		if err != nil || !locked.ID.Valid || !locked.InstanceID.Valid || locked.ProposedName == "" || !locked.ClaimExpiresAt.Valid || !locked.ExpiresAt.Valid {
			return claimFailure(err)
		}
		if locked.EndpointUpdateVariant != string(lockedVariant) {
			return ErrClaimUnavailable
		}
		lockedPolicyEpoch, err := service.policy.LockEnrollmentPolicyCommitment(ctx, tx)
		if err != nil || locked.ProposedDeviceAuthorityVersion <= 0 || lockedPolicyEpoch == nil || *lockedPolicyEpoch <= 0 {
			return claimFailure(err)
		}
		now, err := service.databaseNow(ctx, tx)
		if err != nil {
			return claimFailure(err)
		}
		if !locked.ClaimExpiresAt.Time.After(now) || !locked.ExpiresAt.Time.After(now) {
			return ErrClaimUnavailable
		}
		if preauthorizedMapping != nil && (!preauthorizedMapping.authorizationExpiresAt.Valid || !preauthorizedAuthorizationLive(now, preauthorizedMapping.authorizationExpiresAt.Time)) {
			return ErrClaimUnavailable
		}
		commitment := EnrollmentPolicyCommitment{DeviceAuthorityVersion: locked.ProposedDeviceAuthorityVersion, ExpectedPolicyKeyEpoch: cloneInt64(lockedPolicyEpoch)}
		if locked.Custody.requireBinding(locked.Platform, locked.HomebrewPrefix) != nil {
			return ErrClaimUnavailable
		}
		expected := EnrollmentCommitmentExpectation{InstanceID: uuid.UUID(locked.InstanceID.Bytes).String(), DeviceID: uuid.UUID(locked.ReservedDeviceID.Bytes).String(), KeyID: uuid.UUID(locked.ReservedKeyID.Bytes).String(), PublicKey: locked.PublicKey, ChallengeID: uuid.UUID(locked.ChallengeID.Bytes).String(), ChallengeDigest: locked.ChallengeDigest, BodyDigest: locked.BodyDigest, Platform: locked.Platform, HomebrewPrefix: locked.HomebrewPrefix, DeviceIdentityCustody: locked.Custody.commitmentCustody(), Commitment: commitment, Method: "POST", Route: "/agent/v1/enrollment/complete", IssuedAtUnix: locked.IssuedAt.Time.Unix(), ExpiresAtUnix: locked.ExpiresAt.Time.Unix()}
		if VerifyLockedEnrollmentCommitment(ctx, verifier, expected) != nil {
			return ErrClaimUnavailable
		}
		preauthorizedPlacement, preauthorized, err := lockPreauthorizedCompletionPlacement(ctx, tx, preauthorizedMapping, locked)
		if err != nil {
			return ErrClaimUnavailable
		}
		portal := preauthorized && !preauthorizedPlacement.groupID.Valid
		checkPortalDeadlines := func() (time.Time, error) {
			current, err := service.databaseNow(ctx, tx)
			if err != nil || !portalClaimDeadlinesLive(current, preauthorizedMapping.authorizationExpiresAt, locked.ClaimExpiresAt, locked.ExpiresAt) {
				return time.Time{}, claimFailure(err)
			}
			return current, nil
		}
		if preauthorized {
			var available bool
			var lockErr error
			if preauthorizedPlacement.groupID.Valid {
				available = true
				if preauthorizedPlacement.managedDeliveryID.Valid {
					available, lockErr = agentrollout.AdmitCompletion(ctx, tx, uuid.UUID(preauthorizedPlacement.managedDeliveryID.Bytes), uuid.UUID(preauthorizedPlacement.authorizationID.Bytes))
				}
				if lockErr == nil && available {
					available, lockErr = lockPreauthorizedTargetGroup(ctx, tx, &preauthorizedPlacement)
				}
			} else {
				preauthorizedPlacement.signIn, lockErr = lockUserSignIn(ctx, tx, preauthorizedPlacement.authorizationID)
				available = preauthorizedPlacement.signIn.active
				if lockErr == nil {
					now, lockErr = checkPortalDeadlines()
				}
				if lockErr == nil && !available {
					lockErr = refuseInactiveUserSignIn(ctx, tx, preauthorizedPlacement.signIn, now)
				}
			}
			if lockErr != nil {
				return claimFailure(lockErr)
			}
			if !available {
				if terminalErr := terminalizePreauthorizedCompletion(ctx, tx, preauthorizedPlacement, claimID, now); terminalErr != nil {
					return claimFailure(terminalErr)
				}
				placementFailed = true
				return nil
			}
		}
		sessionID, err := uuid.NewRandomFromReader(service.random)
		if err != nil {
			return ErrClaimUnavailable
		}
		token, err := randomBytes(service.random, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
		if err != nil {
			return ErrClaimUnavailable
		}
		tokenDigest := sha256.Sum256(token)
		if preauthorized {
			if locked.EnrollmentApprovalSource != "preauthorized" || locked.EnrollmentApprovingOwnerUserID.Valid || !locked.EnrollmentAuthorizationUseID.Valid || locked.EnrollmentAuthorizationUseID != preauthorizedPlacement.useID {
				return ErrClaimUnavailable
			}
		} else if locked.EnrollmentApprovalSource != "interactive" || !locked.EnrollmentApprovingOwnerUserID.Valid || locked.EnrollmentAuthorizationUseID.Valid {
			return ErrClaimUnavailable
		}
		if err := lockEndpointEnrolment(ctx, tx); err != nil {
			return claimFailure(err)
		}
		// A Linux key is a file, so a copied disk image holds the first machine's
		// key. End the copy's claim and token use, and keep the record of it. The
		// first machine keeps its enrolment.
		if locked.Platform == linuxEnrollmentPlatform {
			holder, held, err := activeEndpointHoldingKey(ctx, tx, locked.PublicKey)
			if err != nil || held && !preauthorized {
				return claimFailure(err)
			}
			if held {
				entry, err := audit.NewDeviceEnrolmentKeyHeldAnomaly(holder.deviceID.String(), holder.keyID.String(), uuid.UUID(locked.ChallengeID.Bytes).String())
				if err != nil {
					return ErrClaimUnavailable
				}
				if err := service.appender.Append(ctx, tx, entry); err != nil {
					return claimFailure(err)
				}
				if err := terminalizePreauthorizedCompletion(ctx, tx, preauthorizedPlacement, claimID, now); err != nil {
					return claimFailure(err)
				}
				copiedKey = true
				return nil
			}
		}
		ambiguousName, err := activeEndpointNameExists(ctx, tx, locked.ProposedName)
		if err != nil {
			return claimFailure(err)
		}
		// The lock can wait on other enrolments. Keep the grouped and interactive
		// rules intact, and recheck only the portal's locked deadlines here.
		if portal {
			now, err = checkPortalDeadlines()
			if err != nil {
				return err
			}
		}
		idle := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds) * time.Second)
		absolute := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds) * time.Second)
		stamp := pgconv.Timestamptz(now.UTC())
		if ambiguousName {
			if rows, err := recordActiveNameCompletionRefusal(ctx, tx, claimID, stamp); err != nil || rows != 1 {
				return claimFailure(err)
			}
			activeNameConflict = true
			return nil
		}
		storedAuthorityVersion, err := createEnrolledManagedEndpointWithPlatform(ctx, tx, locked, commitment.DeviceAuthorityVersion, lockedVariant, stamp, preauthorizedPersistence)
		if err != nil || storedAuthorityVersion != commitment.DeviceAuthorityVersion {
			return claimFailure(err)
		}
		// Managed scripts run on Macs only.
		if locked.Platform == PreauthorizedEnrollmentPlatform {
			if err := recordPendingScriptReadiness(ctx, tx, locked); err != nil {
				return err
			}
		}
		if err := deviceQueries.CreateDeviceKey(ctx, devicedb.CreateDeviceKeyParams{ID: locked.ReservedKeyID, DeviceID: locked.ReservedDeviceID, PublicKey: locked.PublicKey, CreatedAt: stamp}); err != nil {
			return claimFailure(err)
		}
		if portal {
			if _, err := checkPortalDeadlines(); err != nil {
				return err
			}
		}
		sessionPG := pgtype.UUID{Bytes: sessionID, Valid: true}
		if err := deviceQueries.CreateDeviceSession(ctx, devicedb.CreateDeviceSessionParams{ID: sessionPG, DeviceID: locked.ReservedDeviceID, KeyID: locked.ReservedKeyID, AuthenticationChallengeID: locked.ChallengeID, TokenDigest: tokenDigest[:], CreatedAt: stamp, IdleExpiresAt: pgconv.Timestamptz(idle.UTC()), AbsoluteExpiresAt: pgconv.Timestamptz(absolute.UTC())}); err != nil {
			return claimFailure(err)
		}
		storedCommitment, err := service.policy.RecordEnrollmentPolicyBootstrap(ctx, tx, uuid.UUID(locked.ReservedDeviceID.Bytes).String(), uuid.UUID(locked.ReservedKeyID.Bytes).String(), sessionID.String(), commitment)
		if err != nil || !equalEnrollmentPolicyCommitment(storedCommitment, commitment) {
			return claimFailure(err)
		}
		if preauthorized && !preauthorizedPlacement.groupID.Valid {
			if err := recordUserSignInCustodian(ctx, tx, service.appender, preauthorizedPlacement.signIn, uuid.UUID(locked.ReservedDeviceID.Bytes), now); err != nil {
				return claimFailure(err)
			}
			if command, updateErr := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorization_uses SET endpoint_id=$2 WHERE id=$1 AND state='consumed' AND target_group_id IS NULL AND endpoint_id IS NULL`, preauthorizedPlacement.useID, locked.ReservedDeviceID); updateErr != nil || command.RowsAffected() != 1 {
				return claimFailure(updateErr)
			}
		}
		if preauthorized && preauthorizedPlacement.groupID.Valid {
			revision, revisionErr := appendPreauthorizedTargetGroupRevision(ctx, tx, preauthorizedPlacement, uuid.UUID(locked.ReservedDeviceID.Bytes), now)
			if revisionErr != nil {
				return claimFailure(revisionErr)
			}
			if command, updateErr := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorization_uses SET target_group_revision=$2,endpoint_id=$3 WHERE id=$1 AND state='consumed' AND target_group_revision IS NULL AND endpoint_id IS NULL`, preauthorizedPlacement.useID, revision, locked.ReservedDeviceID); updateErr != nil || command.RowsAffected() != 1 {
				return claimFailure(updateErr)
			}
			if preauthorizedPlacement.managedDeliveryID.Valid {
				if err := agentrollout.Enrolled(ctx, tx, uuid.UUID(preauthorizedPlacement.managedDeliveryID.Bytes), uuid.UUID(preauthorizedPlacement.authorizationID.Bytes), uuid.UUID(locked.ReservedDeviceID.Bytes)); err != nil {
					return claimFailure(err)
				}
			}
		}
		var placement *string
		if locked.ProposedPlacement.Valid {
			value := locked.ProposedPlacement.String
			placement = &value
		}
		receipt := EnrollmentReceipt{InstanceID: uuid.UUID(locked.InstanceID.Bytes).String(), ClaimID: request.ClaimID, DeviceID: uuid.UUID(locked.ReservedDeviceID.Bytes).String(), KeyID: uuid.UUID(locked.ReservedKeyID.Bytes).String(), SessionID: sessionID.String(), DeviceName: locked.ProposedName, Placement: placement, DeviceAuthorityVersion: commitment.DeviceAuthorityVersion, ExpectedPolicyKeyEpoch: cloneInt64(commitment.ExpectedPolicyKeyEpoch), EnrolledAt: now.UTC(), SessionIdleExpiresAt: idle.UTC(), SessionAbsoluteExpiresAt: absolute.UTC()}
		completed := ClaimCompletionResult{Receipt: receipt, CredentialState: CredentialIssued, SessionToken: base64.RawURLEncoding.EncodeToString(token)}
		var storedReceipt any = receipt
		if locked.Custody.version == claimInitiationV3 {
			receiptV2, err := enrollmentReceiptV2(receipt, locked)
			if err != nil {
				return ErrClaimUnavailable
			}
			completed.Receipt, completed.ReceiptV2, storedReceipt = EnrollmentReceipt{}, &receiptV2, receiptV2
		}
		receiptJSON, err := json.Marshal(storedReceipt)
		if err != nil {
			return ErrClaimUnavailable
		}
		receiptEpoch := pgtype.Int8{Int64: *commitment.ExpectedPolicyKeyEpoch, Valid: true}
		if err := deviceQueries.StoreAuthorityReceipt(ctx, devicedb.StoreAuthorityReceiptParams{IdempotencyDigest: request.IdempotencyDigest, Operation: "claim-consumption", ClaimID: claimID, DeviceID: locked.ReservedDeviceID, KeyID: locked.ReservedKeyID, SessionID: sessionPG, DeviceAuthorityVersion: pgtype.Int8{Int64: commitment.DeviceAuthorityVersion, Valid: true}, ExpectedPolicyKeyEpoch: receiptEpoch, RequestFingerprint: fingerprint[:], Receipt: receiptJSON, CreatedAt: stamp}); err != nil {
			return claimFailure(err)
		}
		paired, err := hasReaderConfirmation(ctx, tx, claimID)
		if err != nil {
			return claimFailure(err)
		}
		if paired {
			if preauthorized {
				return ErrClaimUnavailable
			}
			if err := activateReaderPair(ctx, tx, locked, verifier); err != nil {
				return readerPairFailure(err)
			}
		} else if rows, err := consumeApprovedEnrollmentClaim(ctx, tx, claimID, stamp); err != nil || rows != 1 {
			return claimFailure(err)
		}
		if !paired {
			if rows, err := endpointQueries.ConsumeDeviceAuthenticationChallenge(ctx, endpointdb.ConsumeDeviceAuthenticationChallengeParams{ID: locked.ChallengeID, ConsumedAt: stamp}); err != nil || rows != 1 {
				return claimFailure(err)
			}
		}
		entry, err := audit.NewDeviceEnrollmentCompleted(audit.Server(), receipt.DeviceID)
		if err != nil {
			return ErrClaimUnavailable
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return claimFailure(err)
		}
		result = completed
		return nil
	})
	if err != nil {
		return ClaimCompletionResult{}, err
	}
	if copiedKey {
		return ClaimCompletionResult{}, ErrClaimUnavailable
	}
	if activeNameConflict {
		return ClaimCompletionResult{}, ErrClaimCompletionActiveNameConflict
	}
	if placementFailed {
		return ClaimCompletionResult{}, ErrPreauthorizedPlacementUnavailable
	}
	return result, nil
}

// Group placement writes a roster revision with the token minter as author.
// Take the roster lease, then pin the author's foreign-key row, then lock the
// pre-authorisation aggregate. Target writers obtain the lease before actor
// locks; revoke obtains actor locks before the aggregate. Waiting
// for the lease with the aggregate locked would close that cycle.
func lockCompletionPreauthorizedMapping(ctx context.Context, tx pgx.Tx, claimID pgtype.UUID, digest ClaimSecretDigest) (*lockedPreauthorizedClaimMapping, error) {
	var authorization, use, group, minter pgtype.UUID
	// Use the exact claim binding only to route lock acquisition. The existing
	// locked mapping and claim checks still decide completion and replay.
	err := tx.QueryRow(ctx, `SELECT a.id,u.id,u.target_group_id,a.minted_by_user_id
		FROM preauthorized_enrollment_authorization_uses u
		JOIN preauthorized_enrollment_authorizations a ON a.id=u.authorization_id
		JOIN device_enrollment_claims c ON c.id=u.claim_id
		WHERE c.id=$1 AND c.secret_digest=$2`, claimID, digest).Scan(&authorization, &use, &group, &minter)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, claimFailure(err)
	}
	if group.Valid {
		if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
			return nil, claimFailure(err)
		}
		// Pin the row, not the minter's authority. Do not re-authorise the
		// token: a later role or state change does not change this admission.
		var pinned pgtype.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 FOR KEY SHARE`, minter).Scan(&pinned); err != nil {
			return nil, claimFailure(err)
		}
	}
	mapping, err := lockPreauthorizedClaimMapping(ctx, tx, claimID)
	if err != nil {
		return nil, err
	}
	if mapping == nil || mapping.authorizationID != authorization || mapping.useID != use ||
		mapping.targetGroupID != group || mapping.mintedByUserID != minter {
		return nil, ErrClaimUnavailable
	}
	return mapping, nil
}

// Retirement and first authoritative activity lock the same endpoint and
// end exact receipt recovery. Revocation alone is not retirement and the
// historical receipt never reissues the revoked credential.
func lockOpenPreauthorizedCompletionReceipt(ctx context.Context, tx pgx.Tx, mapping *lockedPreauthorizedClaimMapping) error {
	if mapping.useState != "consumed" || !mapping.endpointID.Valid || mapping.endpointID != mapping.deviceID || !mapping.keyID.Valid {
		return ErrClaimUnavailable
	}
	// The completed use, not the state of a shared token, is what binds the
	// stored receipt.
	var open bool
	if err := tx.QueryRow(ctx, `SELECT true FROM managed_endpoints
		WHERE id=$1 AND enrollment_authorization_use_id=$2 AND enrollment_approval_source='preauthorized'
			AND retired_at IS NULL AND first_authoritative_activity_at IS NULL
		FOR SHARE`, mapping.endpointID, mapping.useID).Scan(&open); err != nil {
		return claimFailure(err)
	}
	return nil
}

type preauthorizedCompletionPlacement struct {
	authorizationID, useID, groupID, actorID pgtype.UUID
	groupRevision                            int64
	groupEligible                            bool
	groupName                                string
	groupDescription                         pgtype.Text
	members                                  []uuid.UUID
	agentlessMembers                         []uuid.UUID
	// managedDeliveryID is set for a token automatic agent rollout sent.
	managedDeliveryID pgtype.UUID
	// signIn is set, and groupID is not, for a user sign-in's authorisation.
	signIn lockedUserSignIn
}

func lockPreauthorizedCompletionPlacement(_ context.Context, _ pgx.Tx, mapping *lockedPreauthorizedClaimMapping, locked lockedClaimConsumptionProof) (preauthorizedCompletionPlacement, bool, error) {
	var result preauthorizedCompletionPlacement
	if mapping == nil {
		return result, false, nil
	}
	result.authorizationID = mapping.authorizationID
	result.actorID = mapping.mintedByUserID
	result.useID = mapping.useID
	result.groupID = mapping.targetGroupID
	result.managedDeliveryID = mapping.managedDeliveryID
	// The use was debited at proof. Later uses, revocation or expiry of the
	// token do not undo an enrolment it already admitted. A sign-in's token has
	// no group; completion checks its person instead.
	if mapping.useState != "consumed" || !result.actorID.Valid {
		return preauthorizedCompletionPlacement{}, false, ErrClaimUnavailable
	}
	if mapping.deviceID != locked.ReservedDeviceID || mapping.keyID != locked.ReservedKeyID {
		return preauthorizedCompletionPlacement{}, false, ErrClaimUnavailable
	}
	return result, true, nil
}

func lockPreauthorizedTargetGroup(ctx context.Context, tx pgx.Tx, placement *preauthorizedCompletionPlacement) (bool, error) {
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return false, err
	}
	var dynamic bool
	err = tx.QueryRow(ctx, `SELECT current_revision,name,description,EXISTS(SELECT 1 FROM device_group_rules WHERE group_id=device_groups.id) FROM device_groups WHERE id=$1 FOR UPDATE`, placement.groupID).Scan(&placement.groupRevision, &placement.groupName, &placement.groupDescription, &dynamic)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || placement.groupRevision <= 0 || placement.groupName == "" {
		return false, err
	}
	// Check the minter's scope at placement, when membership changes.
	if err := groups.RequireGroupScopeEdit(ctx, tx, uuid.UUID(placement.groupID.Bytes), uuid.UUID(placement.actorID.Bytes)); errors.Is(err, groups.ErrForbidden) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	placement.groupEligible, err = secrettarget.GroupEligible(ctx, tx, uuid.UUID(placement.groupID.Bytes))
	if err != nil {
		return false, err
	}
	// An enrolment token follows ordinary group placement (#1547): devices
	// enrolling with it join the target group and receive its normal
	// configuration, endpoint secrets included, recorded against the token's
	// minter. No person chose the device a rollout delivery enrols, so its
	// token refuses a targeted group (#2297), and closes the delivery with it.
	if placement.managedDeliveryID.Valid {
		err := groups.RequireUntargetedPreauthorizedPlacement(ctx, tx, uuid.UUID(placement.groupID.Bytes))
		if errors.Is(err, groups.ErrForbidden) {
			return false, agentrollout.PlacementRefused(ctx, tx, uuid.UUID(placement.managedDeliveryID.Bytes))
		}
		if err != nil {
			return false, err
		}
	}
	rows, err := tx.Query(ctx, `SELECT endpoint_id FROM device_group_memberships WHERE group_id=$1 AND revision=$2 ORDER BY endpoint_id`, placement.groupID, placement.groupRevision)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var endpointID uuid.UUID
		if err := rows.Scan(&endpointID); err != nil {
			return false, err
		}
		placement.members = append(placement.members, endpointID)
	}
	if rows.Err() != nil {
		return false, rows.Err()
	}
	rows.Close()
	// Placement adds an endpoint; it must keep the group's existing MDM members.
	placement.agentlessMembers, err = groups.CarriedAgentlessEnrolments(ctx, tx, uuid.UUID(placement.groupID.Bytes), placement.groupRevision)
	if err != nil {
		return false, err
	}
	// A static group with one device over its limit could no longer be exported
	// or planned, so a full one is as unavailable as one that is gone. A rule
	// picks the members of a dynamic group, and no limit applies.
	if !dynamic && uint64(len(placement.members)+len(placement.agentlessMembers)) >= limits.StaticGroupMembers {
		return false, nil
	}
	return true, nil
}

func terminalizePreauthorizedCompletion(ctx context.Context, tx pgx.Tx, placement preauthorizedCompletionPlacement, claimID pgtype.UUID, now time.Time) error {
	if command, err := tx.Exec(ctx, `UPDATE device_enrollment_claims SET status='expired' WHERE id=$1 AND status='approved'`, claimID); err != nil || command.RowsAffected() != 1 {
		return claimFailure(err)
	}
	if command, err := tx.Exec(ctx, `UPDATE preauthorized_enrollment_authorization_uses SET state='exhausted',terminal_at=$2 WHERE id=$1 AND state='consumed' AND endpoint_id IS NULL`, placement.useID, now); err != nil || command.RowsAffected() != 1 {
		return claimFailure(err)
	}
	return insertPrepareAudit(ctx, endpointdb.New(tx), uuid.UUID(placement.authorizationID.Bytes), placement.useID, "exhausted", now)
}

func appendPreauthorizedTargetGroupRevision(ctx context.Context, tx pgx.Tx, placement preauthorizedCompletionPlacement, endpointID uuid.UUID, now time.Time) (int64, error) {
	// The roster was read in endpoint order under the group lock. The
	// endpoint was just created, so only this one membership can be new.
	at, _ := slices.BinarySearchFunc(placement.members, endpointID, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	members := slices.Insert(placement.members, at, endpointID)
	digest := groups.MembershipDigest(members, placement.agentlessMembers)
	next := placement.groupRevision + 1
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,description_snapshot,membership_digest,created_by_user_id,created_at,protected_target_eligible,previous_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, placement.groupID, next, placement.groupName, placement.groupDescription, digest, placement.actorID, now, placement.groupEligible, placement.groupRevision); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans (group_id,added_revision,endpoint_id) VALUES ($1,$2,$3)`, placement.groupID, next, endpointID); err != nil {
		return 0, err
	}
	if command, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=$2,updated_at=$3 WHERE id=$1 AND current_revision=$4`, placement.groupID, next, now, placement.groupRevision); err != nil || command.RowsAffected() != 1 {
		return 0, claimFailure(err)
	}
	// The placement writes the revision itself, so it publishes the same
	// join and leave events as the group service's revision writer.
	if err := groups.PublishMembershipChanges(ctx, tx, uuid.UUID(placement.groupID.Bytes), next); err != nil {
		return 0, err
	}
	return next, nil
}

type lockedClaimConsumptionProof struct {
	ID                             pgtype.UUID
	ReservedDeviceID               pgtype.UUID
	ReservedKeyID                  pgtype.UUID
	PublicKey                      []byte
	ProposedName                   string
	ProposedPlacement              pgtype.Text
	EndpointUpdateVariant          string
	Custody                        claimCustody
	ProposedDeviceAuthorityVersion int64
	ClaimExpiresAt                 pgtype.Timestamptz
	EnrollmentApprovingOwnerUserID pgtype.UUID
	EnrollmentApprovalSource       string
	EnrollmentAuthorizationUseID   pgtype.UUID
	ChallengeID                    pgtype.UUID
	ChallengeDigest                []byte
	BodyDigest                     []byte
	Platform                       string
	HomebrewPrefix                 string
	IssuedAt                       pgtype.Timestamptz
	ExpiresAt                      pgtype.Timestamptz
	InstanceID                     pgtype.UUID
}

// Migration 144 must use dynamic SQL because sqlc parses it before the
// endpoint-table migration. These parameterized queries are intentionally the
// only direct access to the resulting authority-binding columns.
func lockApprovedClaimForConsumptionProof(ctx context.Context, tx pgx.Tx, claimID pgtype.UUID, secretDigest ClaimSecretDigest, preauthorizedPersistence bool) (lockedClaimConsumptionProof, error) {
	var locked lockedClaimConsumptionProof
	err := tx.QueryRow(ctx, `SELECT id,reserved_device_id,reserved_key_id,public_key,proposed_name,proposed_placement,endpoint_update_variant,initiation_version,platform,device_identity_custody,proposed_device_authority_version,expires_at FROM device_enrollment_claims WHERE id=$1 AND secret_digest=$2 AND status='approved' FOR UPDATE`, claimID, secretDigest).Scan(
		&locked.ID, &locked.ReservedDeviceID, &locked.ReservedKeyID, &locked.PublicKey, &locked.ProposedName, &locked.ProposedPlacement,
		&locked.EndpointUpdateVariant, &locked.Custody.version, &locked.Custody.platform, &locked.Custody.custody, &locked.ProposedDeviceAuthorityVersion, &locked.ClaimExpiresAt,
	)
	if err != nil {
		return locked, err
	}
	if preauthorizedPersistence {
		err = tx.QueryRow(ctx, `SELECT owner_user_id,approval_source,authorization_use_id FROM device_enrollment_approvals WHERE claim_id=$1 AND decision='approved' FOR UPDATE`, claimID).Scan(
			&locked.EnrollmentApprovingOwnerUserID, &locked.EnrollmentApprovalSource, &locked.EnrollmentAuthorizationUseID,
		)
	} else {
		err = tx.QueryRow(ctx, `SELECT owner_user_id FROM device_enrollment_approvals WHERE claim_id=$1 AND decision='approved' FOR UPDATE`, claimID).Scan(&locked.EnrollmentApprovingOwnerUserID)
		locked.EnrollmentApprovalSource = "interactive"
	}
	if err != nil {
		return lockedClaimConsumptionProof{}, err
	}
	err = tx.QueryRow(ctx, `SELECT id,challenge_digest,body_digest,platform,homebrew_prefix,issued_at,expires_at FROM device_authentication_challenges WHERE device_id=$1 AND key_id=$2 AND purpose='claim-consumption' AND status='pending' FOR UPDATE`, locked.ReservedDeviceID, locked.ReservedKeyID).Scan(
		&locked.ChallengeID, &locked.ChallengeDigest, &locked.BodyDigest,
		&locked.Platform, &locked.HomebrewPrefix, &locked.IssuedAt, &locked.ExpiresAt,
	)
	if err != nil {
		return lockedClaimConsumptionProof{}, err
	}
	err = tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&locked.InstanceID)
	return locked, err
}

// lockEndpointEnrolment lets one completion at a time check the active devices
// and add its own, until its transaction ends. It counts nothing: a server has
// no fixed number of devices.
func lockEndpointEnrolment(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('account-endpoints', 0))`)
	return err
}

// An approved device name is an operator-facing label, not proof that two
// independently keyed claims came from the same machine. Refuse the ambiguous
// enrollment while leaving the existing authority untouched; explicit
// retirement is the only action that frees the name for a fresh authority.
// lockEndpointEnrolment serializes this check and insert with every other claim completion.
func activeEndpointNameExists(ctx context.Context, tx pgx.Tx, name string) (bool, error) {
	var exists bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM managed_endpoints
			WHERE status = 'active' AND name = $1
		)`, name).Scan(&exists)
	return exists, err
}

// enrolledKey is a device key and the endpoint that enrolled with it.
type enrolledKey struct{ deviceID, keyID uuid.UUID }

// activeEndpointHoldingKey finds the active endpoint that already enrolled with
// this public key, in any key generation. lockEndpointEnrolment serializes this
// check with every other completion, so two copies cannot both pass it.
func activeEndpointHoldingKey(ctx context.Context, tx pgx.Tx, publicKey []byte) (enrolledKey, bool, error) {
	var holder enrolledKey
	err := tx.QueryRow(ctx, `
		SELECT device_key.device_id, device_key.id
		FROM device_keys AS device_key
		JOIN managed_endpoints AS endpoint ON endpoint.id = device_key.device_id
		WHERE endpoint.status = 'active' AND device_key.key_fingerprint = sha256($1::bytea)
		ORDER BY device_key.created_at, device_key.id
		LIMIT 1`, publicKey).Scan(&holder.deviceID, &holder.keyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return enrolledKey{}, false, nil
	}
	return holder, err == nil, err
}

func recordActiveNameCompletionRefusal(ctx context.Context, tx pgx.Tx, claimID pgtype.UUID, refusedAt pgtype.Timestamptz) (int64, error) {
	result, err := tx.Exec(ctx, `
		UPDATE device_enrollment_claims
		SET completion_refusal_reason = 'active-name-conflict',
		    completion_refused_at = COALESCE(completion_refused_at, $2)
		WHERE id = $1 AND status = 'approved'`, claimID, refusedAt)
	return result.RowsAffected(), err
}

func consumeApprovedEnrollmentClaim(ctx context.Context, tx pgx.Tx, claimID pgtype.UUID, consumedAt pgtype.Timestamptz) (int64, error) {
	result, err := tx.Exec(ctx, `
		UPDATE device_enrollment_claims
		SET status = 'consumed', consumed_at = $2,
		    completion_refusal_reason = NULL, completion_refused_at = NULL
		WHERE id = $1 AND status = 'approved'`, claimID, consumedAt)
	return result.RowsAffected(), err
}

func createEnrolledManagedEndpointWithPlatform(ctx context.Context, tx pgx.Tx, locked lockedClaimConsumptionProof, authorityVersion int64, variant updatevariant.Variant, createdAt pgtype.Timestamptz, preauthorizedPersistence bool) (int64, error) {
	var storedAuthorityVersion int64
	var err error
	if preauthorizedPersistence {
		// The class comes from the protocol's closed platform and custody pairs.
		record, recordErr := enrollmentrecord.NewDeviceEnrollmentRecordV2(locked.Platform, locked.Custody.custody)
		if recordErr != nil {
			return 0, recordErr
		}
		err = tx.QueryRow(ctx, `
		INSERT INTO managed_endpoints (
			id, name, placement, endpoint_update_variant, platform, homebrew_prefix,
			status, enrollment_approving_owner_user_id, enrollment_approval_source,
			enrollment_authorization_use_id, authority_version, created_at,
			device_identity_custody, device_identity_custody_class
		) VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8, $9, $10, $11, $12, $13)
		RETURNING authority_version`,
			locked.ReservedDeviceID, locked.ProposedName, locked.ProposedPlacement, string(variant), locked.Platform,
			locked.HomebrewPrefix, locked.EnrollmentApprovingOwnerUserID, locked.EnrollmentApprovalSource,
			locked.EnrollmentAuthorizationUseID, authorityVersion, createdAt,
			record.DeviceIdentityCustody, record.DeviceIdentityCustodyClass,
		).Scan(&storedAuthorityVersion)
	} else {
		err = tx.QueryRow(ctx, `
		INSERT INTO managed_endpoints (
			id, name, placement, endpoint_update_variant, platform, homebrew_prefix,
			status, enrollment_approving_owner_user_id, authority_version, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8, $9)
		RETURNING authority_version`,
			locked.ReservedDeviceID, locked.ProposedName, locked.ProposedPlacement, string(variant), locked.Platform,
			locked.HomebrewPrefix, locked.EnrollmentApprovingOwnerUserID, authorityVersion, createdAt,
		).Scan(&storedAuthorityVersion)
	}
	return storedAuthorityVersion, err
}

// recordPendingScriptReadiness runs only on fresh Mac enrolment, never on
// receipt replay. A collision must abort the claim, not replace its history.
func recordPendingScriptReadiness(ctx context.Context, tx pgx.Tx, locked lockedClaimConsumptionProof) error {
	result, err := tx.Exec(ctx, `INSERT INTO managed_script_readiness (device_id, instance_id) VALUES ($1, $2)`, locked.ReservedDeviceID, locked.InstanceID)
	if err != nil || result.RowsAffected() != 1 {
		return claimFailure(err)
	}
	return nil
}

func decodeStoredEnrollmentReceipt(raw []byte) (EnrollmentReceipt, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return EnrollmentReceipt{}, err
	}
	for _, name := range []string{"instanceId", "claimId", "deviceId", "keyId", "sessionId", "deviceName", "placement", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "enrolledAt", "sessionIdleExpiresAt", "sessionAbsoluteExpiresAt"} {
		if _, exists := fields[name]; !exists {
			return EnrollmentReceipt{}, ErrClaimUnavailable
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var receipt EnrollmentReceipt
	if err := decoder.Decode(&receipt); err != nil {
		return EnrollmentReceipt{}, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return EnrollmentReceipt{}, ErrClaimUnavailable
	}
	for _, value := range []string{receipt.InstanceID, receipt.ClaimID, receipt.DeviceID, receipt.KeyID, receipt.SessionID} {
		if !canonicalid.Valid(value) {
			return EnrollmentReceipt{}, ErrClaimUnavailable
		}
	}
	if receipt.DeviceName == "" || receipt.DeviceAuthorityVersion <= 0 || receipt.ExpectedPolicyKeyEpoch == nil || *receipt.ExpectedPolicyKeyEpoch <= 0 || receipt.EnrolledAt.IsZero() || receipt.SessionIdleExpiresAt.IsZero() || receipt.SessionAbsoluteExpiresAt.IsZero() || !receipt.SessionIdleExpiresAt.After(receipt.EnrolledAt) || !receipt.SessionAbsoluteExpiresAt.After(receipt.EnrolledAt) {
		return EnrollmentReceipt{}, ErrClaimUnavailable
	}
	return receipt, nil
}

// enrollmentReceiptV2 is the receipt of a version 3 claim. It repeats the
// platform, custody and prefix, and counts time in whole Unix seconds.
func enrollmentReceiptV2(receipt EnrollmentReceipt, locked lockedClaimConsumptionProof) (enrollmentcommitment.ReceiptV2, error) {
	enrolledAt := receipt.EnrolledAt.Unix()
	if enrolledAt < 0 || receipt.DeviceAuthorityVersion <= 0 || receipt.ExpectedPolicyKeyEpoch == nil || *receipt.ExpectedPolicyKeyEpoch <= 0 {
		return enrollmentcommitment.ReceiptV2{}, ErrClaimUnavailable
	}
	epoch := uint64(*receipt.ExpectedPolicyKeyEpoch)
	value := enrollmentcommitment.ReceiptV2{
		ProtocolVersion: enrollmentcommitment.DeviceEnrollmentReceiptV2ProtocolVersion,
		InstanceID:      receipt.InstanceID, ClaimID: receipt.ClaimID, DeviceID: receipt.DeviceID, KeyID: receipt.KeyID, SessionID: receipt.SessionID,
		DeviceName: receipt.DeviceName, Placement: receipt.Placement,
		DeviceAuthorityVersion: uint64(receipt.DeviceAuthorityVersion), ExpectedPolicyKeyEpoch: &epoch,
		Platform: locked.Platform, DeviceIdentityCustody: locked.Custody.custody, HomebrewPrefix: locked.HomebrewPrefix,
		EnrolledAt:               uint64(enrolledAt),
		SessionIdleExpiresAt:     uint64(enrolledAt) + deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds,
		SessionAbsoluteExpiresAt: uint64(enrolledAt) + deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds,
	}
	return value, value.Validate()
}

// receiptV2MatchesStored checks a stored receipt against its row and its claim.
func receiptV2MatchesStored(receipt enrollmentcommitment.ReceiptV2, claimID string, claim endpointdb.LockClaimForCompletionReplayRow, stored devicedb.GetAuthorityReceiptRow) bool {
	return receipt.ClaimID == claimID && stored.SessionID.Valid &&
		receipt.DeviceID == uuid.UUID(stored.DeviceID.Bytes).String() &&
		receipt.KeyID == uuid.UUID(stored.KeyID.Bytes).String() &&
		receipt.SessionID == uuid.UUID(stored.SessionID.Bytes).String() &&
		receipt.Platform == claim.Platform && receipt.DeviceIdentityCustody == claim.DeviceIdentityCustody &&
		receipt.DeviceAuthorityVersion == uint64(stored.DeviceAuthorityVersion.Int64) && // #nosec G115 -- the caller checked that it is positive.
		receipt.ExpectedPolicyKeyEpoch != nil && *receipt.ExpectedPolicyKeyEpoch == uint64(stored.ExpectedPolicyKeyEpoch.Int64) // #nosec G115 -- as above.
}

func receiptEpochMatchesStored(receipt *int64, stored pgtype.Int8) bool {
	if (receipt != nil) != stored.Valid {
		return false
	}
	return receipt == nil || *receipt == stored.Int64
}

func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	clone := *value
	return &clone
}

func equalEnrollmentPolicyCommitment(left, right EnrollmentPolicyCommitment) bool {
	if left.DeviceAuthorityVersion != right.DeviceAuthorityVersion || (left.ExpectedPolicyKeyEpoch == nil) != (right.ExpectedPolicyKeyEpoch == nil) {
		return false
	}
	return left.ExpectedPolicyKeyEpoch == nil || *left.ExpectedPolicyKeyEpoch == *right.ExpectedPolicyKeyEpoch
}
