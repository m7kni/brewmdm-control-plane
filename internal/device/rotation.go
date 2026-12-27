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
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/devicelifecycle"
)

var (
	ErrDeviceRotationUnauthorized = errors.New("device key rotation is unauthorized")
	ErrDeviceRotationConflict     = errors.New("device key rotation conflicts")
	ErrDeviceRotationUnavailable  = errors.New("device key rotation is unavailable")
)

type RotationChallengeRequest struct {
	SessionTokenDigest []byte
	ProposedPublicKey  string
	UnsignedBody       []byte
}

type RotationChallenges struct {
	Authorize  devicelifecycle.SignedEnvelope
	Possession devicelifecycle.SignedEnvelope
}

type RotationCompletionRequest struct {
	SessionTokenDigest   []byte
	TerminalReplayDigest []byte
	OperationID          string
	IdempotencyDigest    endpoint.IdempotencyDigest
	UnsignedBody         []byte
	AuthorizeProof       devicelifecycle.RotationProof
	PossessionProof      devicelifecycle.RotationProof
}

type RotationReceipt struct {
	SchemaVersion    uint64    `json:"schemaVersion"`
	DeviceID         string    `json:"deviceId"`
	OldKeyID         string    `json:"oldKeyId"`
	NewKeyID         string    `json:"newKeyId"`
	Generation       int32     `json:"generation"`
	AuthorityVersion int64     `json:"authorityVersion"`
	CommittedAt      time.Time `json:"committedAt"`
	PublicState      string    `json:"publicState"`
}

type RotationResult struct {
	Receipt                  RotationReceipt
	CredentialState          endpoint.CredentialState
	SessionToken             string
	SessionIssuedAt          time.Time
	SessionIdleExpiresAt     time.Time
	SessionAbsoluteExpiresAt time.Time
}

type RotationService struct {
	pool         *pgxpool.Pool
	appender     audit.Appender
	random       io.Reader
	terminalizer authorityTerminalizer
}

func NewRotationService(pool *pgxpool.Pool, appender audit.Appender, random io.Reader, terminalizer authorityTerminalizer) *RotationService {
	if random == nil {
		random = rand.Reader
	}
	return &RotationService{pool: pool, appender: appender, random: random, terminalizer: terminalizer}
}

func (s *RotationService) IssueChallenges(ctx context.Context, request RotationChallengeRequest) (RotationChallenges, error) {
	if s == nil || s.pool == nil || s.random == nil || len(request.SessionTokenDigest) == 0 || len(request.UnsignedBody) == 0 || uint64(len(request.UnsignedBody)) > devicelifecycle.DeviceLifecycleV1RotationIngressBytes {
		return RotationChallenges{}, ErrDeviceRotationUnavailable
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(request.ProposedPublicKey)
	if err != nil || uint64(len(publicKey)) != devicelifecycle.DeviceLifecycleV1PublicKeyBytes || base64.RawURLEncoding.EncodeToString(publicKey) != request.ProposedPublicKey {
		return RotationChallenges{}, ErrDeviceRotationUnavailable
	}
	fingerprint := sha256.Sum256(publicKey)
	bodyDigest := sha256.Sum256(request.UnsignedBody)
	var result RotationChallenges
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := devicedb.New(tx)
		candidate, err := q.FindRotationSession(ctx, request.SessionTokenDigest)
		if err != nil {
			return ErrDeviceRotationUnauthorized
		}
		device, err := q.LockRotationDevice(ctx, candidate.DeviceID)
		if err != nil || device.Status != "active" {
			return ErrDeviceRotationUnauthorized
		}
		keys, err := q.LockRotationKeys(ctx, candidate.DeviceID)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		sessions, err := q.LockRotationSessions(ctx, candidate.DeviceID)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		var current *devicedb.LockRotationKeysRow
		for i := range keys {
			if bytes.Equal(keys[i].KeyFingerprint, fingerprint[:]) {
				return ErrDeviceRotationConflict
			}
			if keys[i].ID == candidate.KeyID && keys[i].Status == "active" {
				current = &keys[i]
			}
		}
		validSession := false
		for _, session := range sessions {
			if session.ID == candidate.ID && session.Status == "active" && bytes.Equal(session.TokenDigest, request.SessionTokenDigest) && session.IdleExpiresAt.Time.After(now) && session.AbsoluteExpiresAt.Time.After(now) {
				validSession = true
			}
		}
		if current == nil || !validSession {
			return ErrDeviceRotationUnauthorized
		}
		// The Linux root signer keeps one key and signs no rotation.
		if err := targetplatform.RequireNoLinux(ctx, tx, []uuid.UUID{uuid.UUID(candidate.DeviceID.Bytes)}); errors.Is(err, targetplatform.ErrLinux) {
			return ErrDeviceRotationConflict
		} else if err != nil {
			return ErrDeviceRotationUnavailable
		}
		opID, newKeyID, authID, possessionID, err := s.fourUUIDs()
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		authChallenge, err := randomBytes(s.random, int(devicelifecycle.DeviceLifecycleV1ChallengeBytes))
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		possessionChallenge, err := randomBytes(s.random, int(devicelifecycle.DeviceLifecycleV1ChallengeBytes))
		if err != nil || bytes.Equal(authChallenge, possessionChallenge) {
			return ErrDeviceRotationUnavailable
		}
		expires := now.Add(time.Duration(devicelifecycle.DeviceLifecycleV1ChallengeLifetimeSeconds) * time.Second)
		if err := q.ReplacePendingRotations(ctx, devicedb.ReplacePendingRotationsParams{Now: pgconv.Timestamptz(now.UTC()), DeviceID: candidate.DeviceID}); err != nil {
			return ErrDeviceRotationUnavailable
		}
		if err := q.CreateRotationOperation(ctx, devicedb.CreateRotationOperationParams{ID: pgconv.UUID(opID), DeviceID: candidate.DeviceID, CurrentKeyID: candidate.KeyID, NewKeyID: pgconv.UUID(newKeyID), InitiatingSessionID: candidate.ID, ProposedPublicKey: publicKey, ProposedKeyFingerprint: fingerprint[:], InitiationBodyDigest: bodyDigest[:], ExpectedAuthorityVersion: device.AuthorityVersion, ExpectedGeneration: current.Generation, CreatedAt: pgconv.Timestamptz(now.UTC()), ExpiresAt: pgconv.Timestamptz(expires.UTC())}); err != nil {
			return ErrDeviceRotationConflict
		}
		for _, value := range []struct {
			id        uuid.UUID
			kind      string
			challenge []byte
		}{{authID, "device-key-rotation-authorize", authChallenge}, {possessionID, "device-key-rotation-possession", possessionChallenge}} {
			digest := sha256.Sum256(value.challenge)
			if err := q.CreateRotationChallenge(ctx, devicedb.CreateRotationChallengeParams{ID: pgconv.UUID(value.id), OperationID: pgconv.UUID(opID), ProofKind: value.kind, Challenge: value.challenge, ChallengeDigest: digest[:], IssuedAt: pgconv.Timestamptz(now.UTC()), ExpiresAt: pgconv.Timestamptz(expires.UTC())}); err != nil {
				return ErrDeviceRotationUnavailable
			}
		}
		authorityVersion, generation, issuedAt, expiresAt, valid := rotationEnvelopeNumbers(device.AuthorityVersion, current.Generation, now, expires)
		if !valid {
			return ErrDeviceRotationUnavailable
		}
		base := devicelifecycle.SignedEnvelope{ProtocolVersion: byte(devicelifecycle.DeviceLifecycleV1ProtocolVersion), OperationID: opID.String(), DeviceID: uuid.UUID(candidate.DeviceID.Bytes).String(), CurrentKeyID: uuid.UUID(candidate.KeyID.Bytes).String(), NewKeyID: newKeyID.String(), ExpectedAuthorityVersion: authorityVersion, ExpectedGeneration: generation, ProposedKeyFingerprint: base64.RawURLEncoding.EncodeToString(fingerprint[:]), Method: "POST", RegisteredRoute: "/agent/v1/device-key-rotation/complete", IssuedAt: issuedAt, ExpiresAt: expiresAt, BodyDigest: base64.RawURLEncoding.EncodeToString(bodyDigest[:])}
		result.Authorize = base
		result.Authorize.ProofKind = "device-key-rotation-authorize"
		result.Authorize.Challenge = base64.RawURLEncoding.EncodeToString(authChallenge)
		result.Authorize.ChallengeID = authID.String()
		result.Possession = base
		result.Possession.ProofKind = "device-key-rotation-possession"
		result.Possession.Challenge = base64.RawURLEncoding.EncodeToString(possessionChallenge)
		result.Possession.ChallengeID = possessionID.String()
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, uuid.UUID(candidate.DeviceID.Bytes).String()); err != nil {
			return ErrDeviceRotationUnavailable
		}
		if devicelifecycle.ValidateRotationChallengePair(result.Authorize, result.Possession) != nil {
			return ErrDeviceRotationUnavailable
		}
		return nil
	})
	if err != nil {
		return RotationChallenges{}, classifyRotation(err)
	}
	return result, nil
}

func (s *RotationService) Complete(ctx context.Context, request RotationCompletionRequest) (RotationResult, error) {
	if s == nil || s.pool == nil || s.appender == nil || s.random == nil || s.terminalizer == nil || len(request.SessionTokenDigest) == 0 || len(request.TerminalReplayDigest) != sha256.Size || len(request.IdempotencyDigest) == 0 || len(request.UnsignedBody) == 0 || uint64(len(request.UnsignedBody)) > devicelifecycle.DeviceLifecycleV1RotationIngressBytes {
		return RotationResult{}, ErrDeviceRotationUnavailable
	}
	if request.AuthorizeProof.ProofKind != "device-key-rotation-authorize" || request.PossessionProof.ProofKind != "device-key-rotation-possession" {
		return RotationResult{}, ErrDeviceRotationUnauthorized
	}
	opID, err := parseCanonicalUUID(request.OperationID)
	if err != nil {
		return RotationResult{}, ErrDeviceRotationUnauthorized
	}
	fingerprint := sha256.Sum256(request.UnsignedBody)
	var result RotationResult
	rejected := false
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := devicedb.New(tx)
		if err := q.LockRotationTerminalCandidate(ctx, request.TerminalReplayDigest); err != nil {
			return ErrDeviceRotationUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		terminal, err := q.GetRotationTerminalReplay(ctx, request.TerminalReplayDigest)
		if err == nil {
			if !terminal.ExpiresAt.Time.After(now) {
				return ErrDeviceRotationUnauthorized
			}
			if terminal.OperationKind != "key-rotation" || terminal.OperationID != pgconv.UUID(opID) || !bytes.Equal(terminal.IdempotencyDigest, request.IdempotencyDigest) || !bytes.Equal(terminal.RequestFingerprint, fingerprint[:]) || terminal.State != "completed" {
				return ErrDeviceRotationConflict
			}
			if json.Unmarshal(terminal.Receipt, &result.Receipt) != nil {
				return ErrDeviceRotationUnavailable
			}
			if !validRotationReceipt(result.Receipt) || !result.Receipt.CommittedAt.Equal(terminal.CommittedAt.Time) {
				return ErrDeviceRotationUnavailable
			}
			result.CredentialState = endpoint.CredentialNotReissued
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceRotationUnavailable
		}
		candidate, err := q.FindRotationSession(ctx, request.SessionTokenDigest)
		if err != nil {
			return ErrDeviceRotationUnauthorized
		}
		instanceRecord, err := q.LockDeviceAdmissionInstance(ctx)
		if err != nil || !instanceRecord.Valid {
			return ErrDeviceRotationUnavailable
		}
		instanceID := uuid.UUID(instanceRecord.Bytes)
		candidateDeviceID := uuid.UUID(candidate.DeviceID.Bytes)
		candidateKeyID := uuid.UUID(candidate.KeyID.Bytes)
		pre, err := derivePreResolutionAdmissionDigest(instanceID, candidateDeviceID.String(), candidateKeyID.String())
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		post := derivePostResolutionAdmissionDigest(instanceID, candidateDeviceID, candidateKeyID)
		if err := lockAdmissionKeys(ctx, q, pre[:], post[:]); err != nil {
			return ErrDeviceRotationUnavailable
		}
		allowed, err := admissionAllowed(ctx, q, pre[:], now)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		if !allowed {
			return ErrDeviceAdmissionExceeded
		}
		op, err := q.LockRotationOperation(ctx, pgconv.UUID(opID))
		if err != nil {
			return ErrDeviceRotationUnauthorized
		}
		device, err := q.LockRotationDevice(ctx, op.DeviceID)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		// Proof validation is deliberately read-only. The authority terminalizer
		// must run after the endpoint lock but before any device-key/session child
		// locks or mutations; invalid proofs must not terminalize remote work.
		keys, err := readRotationKeysForValidation(ctx, tx, op.DeviceID)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		challenges, err := q.LockRotationChallenges(ctx, op.ID)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		sessions, err := readRotationSessionsForValidation(ctx, tx, op.DeviceID)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		if candidate.ID != op.InitiatingSessionID {
			return ErrDeviceRotationUnauthorized
		}
		if op.Status == "completed" {
			return ErrDeviceRotationConflict
		}
		allowed, err = admissionAllowed(ctx, q, post[:], now)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		if !allowed {
			return ErrDeviceAdmissionExceeded
		}
		if op.Status != "pending" || device.Status != "active" || device.AuthorityVersion != op.ExpectedAuthorityVersion || !op.ExpiresAt.Time.After(now) {
			return ErrDeviceRotationConflict
		}
		var current *devicedb.LockRotationKeysRow
		for i := range keys {
			if keys[i].ID == op.CurrentKeyID && keys[i].Status == "active" && keys[i].Generation == op.ExpectedGeneration {
				current = &keys[i]
			}
			if bytes.Equal(keys[i].KeyFingerprint, op.ProposedKeyFingerprint) {
				return ErrDeviceRotationConflict
			}
		}
		activeSession := false
		for _, session := range sessions {
			if session.ID == op.InitiatingSessionID && session.Status == "active" && session.IdleExpiresAt.Time.After(now) && session.AbsoluteExpiresAt.Time.After(now) {
				activeSession = true
			}
		}
		if current == nil || !activeSession {
			return ErrDeviceRotationConflict
		}
		var authorize, possession devicelifecycle.SignedEnvelope
		for _, challenge := range challenges {
			if challenge.Status != "pending" || !challenge.ExpiresAt.Time.After(now) {
				return ErrDeviceRotationConflict
			}
			challengeDigest := sha256.Sum256(challenge.Challenge)
			if uint64(len(challenge.Challenge)) != devicelifecycle.DeviceLifecycleV1ChallengeBytes || len(challenge.ChallengeDigest) != sha256.Size || !bytes.Equal(challenge.ChallengeDigest, challengeDigest[:]) {
				return ErrDeviceRotationUnavailable
			}
			envelope, valid := lifecycleEnvelope(op, challenge)
			if !valid {
				return ErrDeviceRotationUnavailable
			}
			switch challenge.ProofKind {
			case "device-key-rotation-authorize":
				if authorize.ProofKind != "" {
					return ErrDeviceRotationUnavailable
				}
				authorize = envelope
			case "device-key-rotation-possession":
				if possession.ProofKind != "" {
					return ErrDeviceRotationUnavailable
				}
				possession = envelope
			default:
				return ErrDeviceRotationUnavailable
			}
		}
		if authorize.ProofKind == "" || possession.ProofKind == "" || devicelifecycle.ValidateRotationChallengePair(authorize, possession) != nil || request.AuthorizeProof.ChallengeID != authorize.ChallengeID || request.PossessionProof.ChallengeID != possession.ChallengeID {
			return ErrDeviceRotationUnauthorized
		}
		currentKey := base64.RawURLEncoding.EncodeToString(current.PublicKey)
		proposedKey := base64.RawURLEncoding.EncodeToString(op.ProposedPublicKey)
		ok1, _ := devicelifecycle.VerifySignature(currentKey, request.AuthorizeProof.Signature, authorize)
		ok2, _ := devicelifecycle.VerifySignature(proposedKey, request.PossessionProof.Signature, possession)
		if !ok1 || !ok2 {
			if err := recordAdmissionFailure(ctx, q, pre[:], "pre-resolution", now); err != nil {
				return ErrDeviceRotationUnavailable
			}
			if err := recordAdmissionFailure(ctx, q, post[:], "post-resolution", now); err != nil {
				return ErrDeviceRotationUnavailable
			}
			anomalyClass := audit.DeviceAuthenticationRotationProofsVerificationFailed
			switch {
			case ok2:
				anomalyClass = audit.DeviceAuthenticationRotationCurrentProofVerificationFailed
			case ok1:
				anomalyClass = audit.DeviceAuthenticationRotationProposedProofVerificationFailed
			}
			entry, err := audit.NewDeviceRotationAuthenticationAnomaly(
				anomalyClass,
				audit.DeviceAuthenticationAnomalyRefused,
				candidateDeviceID.String(),
				candidateKeyID.String(),
				opID.String(),
			)
			if err != nil || s.appender.Append(ctx, tx, entry) != nil {
				return ErrDeviceRotationUnavailable
			}
			rejected = true
			return nil
		}
		if err := s.terminalizer.TerminalizeAuthorityTx(ctx, tx, command.AuthorityTerminalization{EndpointID: uuid.UUID(op.DeviceID.Bytes).String(), At: now}); err != nil {
			return ErrDeviceRotationUnavailable
		}
		lockedKeys, err := q.LockRotationKeys(ctx, op.DeviceID)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		lockedSessions, err := q.LockRotationSessions(ctx, op.DeviceID)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		lockedCurrent := false
		for _, key := range lockedKeys {
			if key.ID == op.CurrentKeyID && key.Status == "active" && key.Generation == op.ExpectedGeneration {
				lockedCurrent = true
			}
		}
		lockedSession := false
		for _, session := range lockedSessions {
			if session.ID == op.InitiatingSessionID && session.Status == "active" && session.IdleExpiresAt.Time.After(now) && session.AbsoluteExpiresAt.Time.After(now) {
				lockedSession = true
			}
		}
		if !lockedCurrent || !lockedSession {
			return ErrDeviceRotationUnavailable
		}
		newGeneration := op.ExpectedGeneration + 1
		if err := q.RevokeRotationCurrentAuthority(ctx, devicedb.RevokeRotationCurrentAuthorityParams{Now: pgconv.Timestamptz(now.UTC()), DeviceID: op.DeviceID}); err != nil {
			return ErrDeviceRotationUnavailable
		}
		if err := q.RevokeRotationSessions(ctx, devicedb.RevokeRotationSessionsParams{Now: pgconv.Timestamptz(now.UTC()), DeviceID: op.DeviceID}); err != nil {
			return ErrDeviceRotationUnavailable
		}
		if err := q.ReplaceRotationAuthenticationChallenges(ctx, devicedb.ReplaceRotationAuthenticationChallengesParams{Now: pgconv.Timestamptz(now.UTC()), DeviceID: op.DeviceID}); err != nil {
			return ErrDeviceRotationUnavailable
		}
		for _, proofKind := range []string{"device-key-rotation-authorize", "device-key-rotation-possession"} {
			if rows, err := q.ConsumeRotationChallenge(ctx, devicedb.ConsumeRotationChallengeParams{Now: pgconv.Timestamptz(now.UTC()), OperationID: op.ID, ProofKind: proofKind}); err != nil || rows == 0 {
				return ErrDeviceRotationUnavailable
			}
		}
		if err := q.CreateRotatedKey(ctx, devicedb.CreateRotatedKeyParams{ID: op.NewKeyID, DeviceID: op.DeviceID, Generation: newGeneration, PublicKey: op.ProposedPublicKey, CreatedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
			return ErrDeviceRotationConflict
		}
		authorityVersion, err := q.BumpRotationAuthority(ctx, devicedb.BumpRotationAuthorityParams{ID: op.DeviceID, ExpectedAuthorityVersion: op.ExpectedAuthorityVersion})
		if err != nil {
			return ErrDeviceRotationConflict
		}
		sessionID, err := uuid.NewRandomFromReader(s.random)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		token, err := randomBytes(s.random, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		tokenDigest := sha256.Sum256(token)
		idle := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds) * time.Second)
		absolute := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds) * time.Second)
		if err := q.CreateRotationSession(ctx, devicedb.CreateRotationSessionParams{ID: pgconv.UUID(sessionID), DeviceID: op.DeviceID, KeyID: op.NewKeyID, LifecycleOperationID: op.ID, TokenDigest: tokenDigest[:], CreatedAt: pgconv.Timestamptz(now.UTC()), IdleExpiresAt: pgconv.Timestamptz(idle.UTC()), AbsoluteExpiresAt: pgconv.Timestamptz(absolute.UTC())}); err != nil {
			return ErrDeviceRotationUnavailable
		}
		result = RotationResult{Receipt: RotationReceipt{SchemaVersion: devicelifecycle.DeviceLifecycleV1ProtocolVersion, DeviceID: uuid.UUID(op.DeviceID.Bytes).String(), OldKeyID: uuid.UUID(op.CurrentKeyID.Bytes).String(), NewKeyID: uuid.UUID(op.NewKeyID.Bytes).String(), Generation: newGeneration, AuthorityVersion: authorityVersion, CommittedAt: now.UTC(), PublicState: "active"}, CredentialState: endpoint.CredentialIssued, SessionToken: base64.RawURLEncoding.EncodeToString(token), SessionIssuedAt: now.UTC(), SessionIdleExpiresAt: idle.UTC(), SessionAbsoluteExpiresAt: absolute.UTC()}
		receipt, err := json.Marshal(result.Receipt)
		if err != nil {
			return ErrDeviceRotationUnavailable
		}
		if rows, err := q.CompleteRotationOperation(ctx, devicedb.CompleteRotationOperationParams{Now: pgconv.Timestamptz(now.UTC()), RequestFingerprint: fingerprint[:], Receipt: receipt, ReplacementSessionID: pgconv.UUID(sessionID), ID: op.ID}); err != nil || rows != 1 {
			return ErrDeviceRotationUnavailable
		}
		if err := q.StoreAuthorityReceipt(ctx, devicedb.StoreAuthorityReceiptParams{IdempotencyDigest: request.IdempotencyDigest, Operation: "key-rotation", DeviceID: op.DeviceID, KeyID: op.NewKeyID, SessionID: pgconv.UUID(sessionID), RequestFingerprint: fingerprint[:], Receipt: receipt, CreatedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
			return ErrDeviceRotationConflict
		}
		terminalExpires := now.Add(time.Duration(devicelifecycle.DeviceLifecycleV1TerminalReplayRetentionSeconds) * time.Second)
		if err := q.CreateRotationTerminalReplay(ctx, devicedb.CreateRotationTerminalReplayParams{LocatorDigest: request.TerminalReplayDigest, OperationID: op.ID, IdempotencyDigest: request.IdempotencyDigest, RequestFingerprint: fingerprint[:], Receipt: receipt, CommittedAt: pgconv.Timestamptz(now.UTC()), ExpiresAt: pgconv.Timestamptz(terminalExpires.UTC())}); err != nil {
			return ErrDeviceRotationConflict
		}
		entry, err := audit.NewDeviceKeyRotated(result.Receipt.DeviceID)
		if err != nil || s.appender.Append(ctx, tx, entry) != nil {
			return ErrDeviceRotationUnavailable
		}
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, result.Receipt.DeviceID); err != nil {
			return ErrDeviceRotationUnavailable
		}
		return nil
	})
	if err != nil {
		return RotationResult{}, classifyRotation(err)
	}
	if rejected {
		return RotationResult{}, ErrDeviceRotationUnauthorized
	}
	return result, nil
}

func readRotationKeysForValidation(ctx context.Context, tx pgx.Tx, deviceID pgtype.UUID) ([]devicedb.LockRotationKeysRow, error) {
	rows, err := tx.Query(ctx, `SELECT id, generation, public_key, key_fingerprint, status
FROM device_keys WHERE device_id = $1 ORDER BY id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]devicedb.LockRotationKeysRow, 0)
	for rows.Next() {
		var key devicedb.LockRotationKeysRow
		if err := rows.Scan(&key.ID, &key.Generation, &key.PublicKey, &key.KeyFingerprint, &key.Status); err != nil {
			return nil, err
		}
		result = append(result, key)
	}
	return result, rows.Err()
}

func readRotationSessionsForValidation(ctx context.Context, tx pgx.Tx, deviceID pgtype.UUID) ([]devicedb.LockRotationSessionsRow, error) {
	rows, err := tx.Query(ctx, `SELECT id, key_id, token_digest, status, idle_expires_at, absolute_expires_at
FROM device_sessions WHERE device_id = $1 ORDER BY id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]devicedb.LockRotationSessionsRow, 0)
	for rows.Next() {
		var session devicedb.LockRotationSessionsRow
		if err := rows.Scan(&session.ID, &session.KeyID, &session.TokenDigest, &session.Status, &session.IdleExpiresAt, &session.AbsoluteExpiresAt); err != nil {
			return nil, err
		}
		result = append(result, session)
	}
	return result, rows.Err()
}

func RotationTerminalReplayDigest(sessionToken []byte) []byte {
	hash := sha256.New()
	hash.Write([]byte("brewmdm.device-key-rotation.terminal-replay.v1"))
	hash.Write([]byte{0})
	hash.Write(sessionToken)
	return hash.Sum(nil)
}

func validRotationReceipt(receipt RotationReceipt) bool {
	committedUnix := receipt.CommittedAt.Unix()
	return receipt.SchemaVersion == devicelifecycle.DeviceLifecycleV1ProtocolVersion &&
		canonicalRotationUUID(receipt.DeviceID) && canonicalRotationUUID(receipt.OldKeyID) && canonicalRotationUUID(receipt.NewKeyID) && receipt.OldKeyID != receipt.NewKeyID &&
		receipt.Generation > 0 && receipt.AuthorityVersion > 0 && uint64(receipt.AuthorityVersion) <= devicelifecycle.DeviceLifecycleV1MaximumSafeInteger &&
		!receipt.CommittedAt.IsZero() && committedUnix >= 0 && uint64(committedUnix) <= devicelifecycle.DeviceLifecycleV1MaximumUnixSeconds && receipt.PublicState == "active"
}

func canonicalRotationUUID(value string) bool { return canonicalid.Valid(value) }

func lifecycleEnvelope(op devicedb.DeviceKeyRotationOperation, challenge devicedb.LockRotationChallengesRow) (devicelifecycle.SignedEnvelope, bool) {
	authorityVersion, generation, issuedAt, expiresAt, valid := rotationEnvelopeNumbers(op.ExpectedAuthorityVersion, op.ExpectedGeneration, challenge.IssuedAt.Time, challenge.ExpiresAt.Time)
	if !valid {
		return devicelifecycle.SignedEnvelope{}, false
	}
	return devicelifecycle.SignedEnvelope{ProtocolVersion: byte(devicelifecycle.DeviceLifecycleV1ProtocolVersion), ProofKind: challenge.ProofKind, Challenge: base64.RawURLEncoding.EncodeToString(challenge.Challenge), ChallengeID: uuid.UUID(challenge.ID.Bytes).String(), OperationID: uuid.UUID(op.ID.Bytes).String(), DeviceID: uuid.UUID(op.DeviceID.Bytes).String(), CurrentKeyID: uuid.UUID(op.CurrentKeyID.Bytes).String(), NewKeyID: uuid.UUID(op.NewKeyID.Bytes).String(), ExpectedAuthorityVersion: authorityVersion, ExpectedGeneration: generation, ProposedKeyFingerprint: base64.RawURLEncoding.EncodeToString(op.ProposedKeyFingerprint), Method: "POST", RegisteredRoute: "/agent/v1/device-key-rotation/complete", IssuedAt: issuedAt, ExpiresAt: expiresAt, BodyDigest: base64.RawURLEncoding.EncodeToString(op.InitiationBodyDigest)}, true
}

func rotationEnvelopeNumbers(authorityVersion int64, generation int32, issuedAt, expiresAt time.Time) (uint64, uint64, uint64, uint64, bool) {
	issuedUnix := issuedAt.Unix()
	expiresUnix := expiresAt.Unix()
	if authorityVersion < 0 || generation < 0 || issuedUnix < 0 || expiresUnix < 0 {
		return 0, 0, 0, 0, false
	}
	return uint64(authorityVersion), uint64(generation), uint64(issuedUnix), uint64(expiresUnix), true
}
func (s *RotationService) fourUUIDs() (uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, error) {
	a, e := uuid.NewRandomFromReader(s.random)
	if e != nil {
		return a, a, a, a, e
	}
	b, e := uuid.NewRandomFromReader(s.random)
	if e != nil {
		return a, b, a, a, e
	}
	c, e := uuid.NewRandomFromReader(s.random)
	if e != nil {
		return a, b, c, a, e
	}
	d, e := uuid.NewRandomFromReader(s.random)
	return a, b, c, d, e
}
func classifyRotation(err error) error {
	if errors.Is(err, ErrDeviceRotationUnauthorized) || errors.Is(err, ErrDeviceRotationConflict) || errors.Is(err, ErrDeviceRotationUnavailable) || errors.Is(err, ErrDeviceAdmissionExceeded) {
		return err
	}
	return ErrDeviceRotationUnavailable
}
