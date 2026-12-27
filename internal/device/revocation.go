package device

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
)

var (
	ErrDeviceRevocationForbidden   = errors.New("device revocation is forbidden")
	ErrDeviceRevocationNotFound    = errors.New("device revocation target is not found")
	ErrDeviceRevocationConflict    = errors.New("device revocation conflicts")
	ErrDeviceRevocationUnavailable = errors.New("device revocation is unavailable")
)

// OwnerRevocationRequest contains pre-derived request digests only. It never
// carries an endpoint credential, body, header, or free-form revocation reason.
type OwnerRevocationRequest struct {
	OwnerUserID        string
	SessionID          string
	DeviceID           string
	IdempotencyDigest  endpoint.IdempotencyDigest
	RequestFingerprint endpoint.RequestFingerprint
}

// OwnerRevocationReceipt is the immutable public state retained for exact
// idempotency replay. Enrollment approver attribution is intentionally absent:
// it is audit-only and never participates in authorization or this receipt.
type OwnerRevocationReceipt struct {
	InstanceID       string    `json:"instanceId"`
	DeviceID         string    `json:"deviceId"`
	KeyID            string    `json:"keyId"`
	Generation       int32     `json:"generation"`
	AuthorityVersion int64     `json:"authorityVersion"`
	State            string    `json:"state"`
	RevokedAt        time.Time `json:"revokedAt"`
}

type OwnerRevocationService struct {
	pool         *pgxpool.Pool
	appender     audit.Appender
	terminalizer authorityTerminalizer
}

type authorityTerminalizer interface {
	TerminalizeAuthorityTx(context.Context, pgx.Tx, command.AuthorityTerminalization) error
}

func NewOwnerRevocationService(pool *pgxpool.Pool, appender audit.Appender, terminalizer authorityTerminalizer) *OwnerRevocationService {
	return &OwnerRevocationService{pool: pool, appender: appender, terminalizer: terminalizer}
}

func (service *OwnerRevocationService) Revoke(ctx context.Context, request OwnerRevocationRequest) (OwnerRevocationReceipt, error) {
	if service == nil || service.pool == nil || service.appender == nil || service.terminalizer == nil || len(request.IdempotencyDigest) == 0 || len(request.RequestFingerprint) == 0 {
		return OwnerRevocationReceipt{}, ErrDeviceRevocationUnavailable
	}
	ownerID, err := parseCanonicalUUID(request.OwnerUserID)
	if err != nil {
		return OwnerRevocationReceipt{}, ErrDeviceRevocationForbidden
	}
	var sessionID uuid.UUID
	if request.SessionID != "" {
		sessionID, err = parseCanonicalUUID(request.SessionID)
		if err != nil {
			return OwnerRevocationReceipt{}, ErrDeviceRevocationForbidden
		}
	}
	deviceID, err := parseCanonicalUUID(request.DeviceID)
	if err != nil {
		return OwnerRevocationReceipt{}, ErrDeviceRevocationConflict
	}
	var result OwnerRevocationReceipt
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireActiveGlobalOwner(ctx, tx, ownerID, sessionID); err != nil {
			return err
		}
		queries := devicedb.New(tx)
		locked, err := queries.LockDeviceForOwnerRevocation(ctx, pgconv.UUID(deviceID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceRevocationNotFound
		}
		if !locked.ID.Valid || !locked.InstanceID.Valid {
			return ErrDeviceRevocationUnavailable
		}
		if err != nil {
			return fmt.Errorf("lock device for revocation: %w", err)
		}
		if stored, err := queries.GetAuthorityReceipt(ctx, request.IdempotencyDigest); err == nil {
			if stored.Operation != "owner-revocation" || stored.ClaimID.Valid || stored.DeviceID != locked.ID || !stored.KeyID.Valid || !bytes.Equal(stored.RequestFingerprint, request.RequestFingerprint) {
				return ErrDeviceRevocationConflict
			}
			key, err := queries.GetDeviceKeyForRevocationReplay(ctx, devicedb.GetDeviceKeyForRevocationReplayParams{KeyID: stored.KeyID, DeviceID: locked.ID})
			if err != nil {
				return ErrDeviceRevocationUnavailable
			}
			decoder := json.NewDecoder(bytes.NewReader(stored.Receipt))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&result); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
				result.InstanceID != uuid.UUID(locked.InstanceID.Bytes).String() || result.DeviceID != request.DeviceID ||
				result.KeyID != uuid.UUID(stored.KeyID.Bytes).String() || result.Generation != key.Generation ||
				result.AuthorityVersion != locked.AuthorityVersion || result.State != "revoked" || key.Status != "revoked" ||
				!locked.RevokedAt.Valid || !result.RevokedAt.Equal(locked.RevokedAt.Time.UTC()) {
				return ErrDeviceRevocationUnavailable
			}
			if sessionID == uuid.Nil {
				return requireActiveGlobalOwner(ctx, tx, ownerID, sessionID)
			}
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read owner revocation receipt: %w", err)
		}
		if locked.Status != "active" {
			return ErrDeviceRevocationConflict
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return fmt.Errorf("read revocation database time: %w", err)
		}
		if err := service.terminalizer.TerminalizeAuthorityTx(ctx, tx, command.AuthorityTerminalization{EndpointID: request.DeviceID, At: now}); err != nil {
			return ErrDeviceRevocationUnavailable
		}
		keys, err := queries.LockActiveDeviceKeysForRevocation(ctx, locked.ID)
		if err != nil || len(keys) != 1 || !keys[0].ID.Valid {
			return ErrDeviceRevocationUnavailable
		}
		if _, err := queries.LockPendingDeviceChallengesForRevocation(ctx, locked.ID); err != nil {
			return fmt.Errorf("lock device challenges for revocation: %w", err)
		}
		if _, err := queries.LockActiveDeviceSessionsForRevocation(ctx, locked.ID); err != nil {
			return fmt.Errorf("lock device sessions for revocation: %w", err)
		}
		result = OwnerRevocationReceipt{
			InstanceID: uuid.UUID(locked.InstanceID.Bytes).String(), DeviceID: request.DeviceID,
			KeyID: uuid.UUID(keys[0].ID.Bytes).String(), Generation: keys[0].Generation,
			State: "revoked", RevokedAt: now.UTC(),
		}
		authorityVersion, err := queries.RevokeLockedDeviceAuthority(ctx, devicedb.RevokeLockedDeviceAuthorityParams{DeviceID: locked.ID, Now: pgconv.Timestamptz(now.UTC())})
		if err != nil {
			return fmt.Errorf("revoke device authority: %w", err)
		}
		if authorityVersion != locked.AuthorityVersion+1 {
			return ErrDeviceRevocationUnavailable
		}
		result.AuthorityVersion = authorityVersion
		receipt, err := json.Marshal(result)
		if err != nil {
			return ErrDeviceRevocationUnavailable
		}
		entry, err := audit.NewDeviceAuthorityRevoked(request.OwnerUserID, request.DeviceID)
		if err != nil || service.appender.Append(ctx, tx, entry) != nil {
			return ErrDeviceRevocationUnavailable
		}
		if err := queries.StoreAuthorityReceipt(ctx, devicedb.StoreAuthorityReceiptParams{
			IdempotencyDigest: request.IdempotencyDigest, Operation: "owner-revocation", DeviceID: locked.ID,
			KeyID: keys[0].ID, RequestFingerprint: request.RequestFingerprint, Receipt: receipt, CreatedAt: pgconv.Timestamptz(now.UTC()),
		}); err != nil {
			return fmt.Errorf("store owner revocation receipt: %w", err)
		}
		if sessionID == uuid.Nil {
			return requireActiveGlobalOwner(ctx, tx, ownerID, sessionID)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrDeviceRevocationForbidden) || errors.Is(err, ErrDeviceRevocationNotFound) || errors.Is(err, ErrDeviceRevocationConflict) || errors.Is(err, ErrDeviceRevocationUnavailable) {
			return OwnerRevocationReceipt{}, err
		}
		return OwnerRevocationReceipt{}, ErrDeviceRevocationUnavailable
	}
	return result, nil
}

func requireActiveGlobalOwner(ctx context.Context, tx pgx.Tx, ownerID, sessionID uuid.UUID) error {
	if sessionID == uuid.Nil {
		err := auth.RequireAgentOperation(ctx, tx, ownerID, "", false)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrDeviceRevocationForbidden
		}
		return err
	}
	// Device revocation is routine (owner decision P4): it needs a live OIDC
	// Owner session, with no step-up window.
	err := auth.RequireAdministrativeSession(ctx, tx, ownerID.String(), sessionID.String())
	if errors.Is(err, auth.ErrOwnerSessionUnavailable) || errors.Is(err, auth.ErrOwnerSessionForbidden) {
		return ErrDeviceRevocationForbidden
	}
	if err != nil {
		return ErrDeviceRevocationUnavailable
	}
	return nil
}
