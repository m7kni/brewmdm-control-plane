package device

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
)

var (
	ErrDeviceRetirementForbidden   = errors.New("device retirement is forbidden")
	ErrDeviceRetirementNotFound    = errors.New("device retirement target is not found")
	ErrDeviceRetirementConflict    = errors.New("device retirement conflicts")
	ErrDeviceRetirementUnavailable = errors.New("device retirement is unavailable")
)

type OwnerRetirementRequest struct {
	OwnerUserID        string
	SessionID          string
	DeviceIDs          []string
	IdempotencyDigest  endpoint.IdempotencyDigest
	RequestFingerprint endpoint.RequestFingerprint
}

type OwnerRetirementMember struct {
	DeviceID         string `json:"deviceId"`
	KeyID            string `json:"oldKeyId"`
	Generation       int32  `json:"generation"`
	AuthorityVersion int64  `json:"authorityVersion"`
}

type OwnerRetirementReceipt struct {
	ReceiptID            string                  `json:"receiptId"`
	RetiredByOwnerUserID string                  `json:"retiredByOwnerUserId"`
	RetiredAt            time.Time               `json:"retiredAt"`
	Members              []OwnerRetirementMember `json:"members"`
}

type OwnerRetirementService struct {
	pool           *pgxpool.Pool
	appender       audit.Appender
	terminalizer   authorityTerminalizer
	maximumDevices uint64
}

func NewOwnerRetirementService(pool *pgxpool.Pool, appender audit.Appender, terminalizer authorityTerminalizer, maximumDevices uint64) *OwnerRetirementService {
	return &OwnerRetirementService{pool: pool, appender: appender, terminalizer: terminalizer, maximumDevices: maximumDevices}
}

func (service *OwnerRetirementService) Retire(ctx context.Context, request OwnerRetirementRequest) (OwnerRetirementReceipt, error) {
	if service == nil || service.pool == nil || service.appender == nil || service.terminalizer == nil || service.maximumDevices == 0 || ctx == nil ||
		len(request.IdempotencyDigest) != sha256.Size || len(request.RequestFingerprint) != sha256.Size {
		return OwnerRetirementReceipt{}, ErrDeviceRetirementUnavailable
	}
	ownerID, err := parseCanonicalUUID(request.OwnerUserID)
	if err != nil {
		return OwnerRetirementReceipt{}, ErrDeviceRetirementForbidden
	}
	var sessionID uuid.UUID
	if request.SessionID != "" {
		sessionID, err = parseCanonicalUUID(request.SessionID)
		if err != nil {
			return OwnerRetirementReceipt{}, ErrDeviceRetirementForbidden
		}
	}
	deviceIDs, err := canonicalRetirementDeviceIDs(request.DeviceIDs, service.maximumDevices)
	if err != nil {
		return OwnerRetirementReceipt{}, ErrDeviceRetirementConflict
	}

	var result OwnerRetirementReceipt
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrDeviceRetirementUnavailable
		}
		if err = requireRetirementActor(ctx, tx, ownerID, sessionID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, []byte(request.IdempotencyDigest)); err != nil {
			return ErrDeviceRetirementUnavailable
		}
		if replayed, found, err := loadRetirementReplay(ctx, tx, request, deviceIDs, ownerID); err != nil {
			return err
		} else if found {
			result = replayed
			if sessionID == uuid.Nil {
				return requireRetirementActor(ctx, tx, ownerID, sessionID, now)
			}
			return nil
		}

		locked, err := lockRetirementTargets(ctx, tx, deviceIDs)
		if err != nil {
			return err
		}
		queries := devicedb.New(tx)
		members := make([]OwnerRetirementMember, 0, len(locked))
		for _, target := range locked {
			if target.status != "active" || target.retiredAt != nil {
				return ErrDeviceRetirementConflict
			}
			if err := service.terminalizer.TerminalizeAuthorityTx(ctx, tx, command.AuthorityTerminalization{EndpointID: target.id.String(), At: now}); err != nil {
				return ErrDeviceRetirementUnavailable
			}
			keys, err := queries.LockActiveDeviceKeysForRevocation(ctx, pgconv.UUID(target.id))
			if err != nil || len(keys) != 1 || !keys[0].ID.Valid {
				return ErrDeviceRetirementUnavailable
			}
			if _, err := queries.LockPendingDeviceChallengesForRevocation(ctx, pgconv.UUID(target.id)); err != nil {
				return ErrDeviceRetirementUnavailable
			}
			if _, err := queries.LockActiveDeviceSessionsForRevocation(ctx, pgconv.UUID(target.id)); err != nil {
				return ErrDeviceRetirementUnavailable
			}
			authorityVersion, err := queries.RevokeLockedDeviceAuthority(ctx, devicedb.RevokeLockedDeviceAuthorityParams{DeviceID: pgconv.UUID(target.id), Now: pgconv.Timestamptz(now.UTC())})
			if err != nil || authorityVersion != target.authorityVersion+1 {
				return ErrDeviceRetirementUnavailable
			}
			var retiredVersion int64
			if err := tx.QueryRow(ctx, `UPDATE managed_endpoints
				SET retired_at=$2, retired_by_owner_user_id=$3
				WHERE id=$1 AND status='revoked' AND revoked_at=$2 AND retired_at IS NULL
				RETURNING authority_version`, target.id, now, ownerID).Scan(&retiredVersion); err != nil || retiredVersion != authorityVersion {
				return ErrDeviceRetirementUnavailable
			}
			if err := deviceassignment.RetireTx(ctx, tx, target.id.String(), now); err != nil {
				return ErrDeviceRetirementUnavailable
			}
			members = append(members, OwnerRetirementMember{
				DeviceID: target.id.String(), KeyID: uuid.UUID(keys[0].ID.Bytes).String(), Generation: keys[0].Generation, AuthorityVersion: authorityVersion,
			})
		}
		result = OwnerRetirementReceipt{ReceiptID: uuid.NewString(), RetiredByOwnerUserID: request.OwnerUserID, RetiredAt: now.UTC(), Members: members}
		entry, err := audit.NewDeviceRetirementCompleted(request.OwnerUserID, uint64(len(members)))
		if err != nil || service.appender.Append(ctx, tx, entry) != nil {
			return ErrDeviceRetirementUnavailable
		}
		receipt, err := json.Marshal(result)
		if err != nil {
			return ErrDeviceRetirementUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_retirement_receipts
			(id,idempotency_digest,request_fingerprint,owner_user_id,receipt,created_at)
			VALUES ($1,$2,$3,$4,$5,$6)`, result.ReceiptID, []byte(request.IdempotencyDigest), []byte(request.RequestFingerprint), ownerID, receipt, now); err != nil {
			return ErrDeviceRetirementUnavailable
		}
		for ordinal, member := range members {
			if _, err := tx.Exec(ctx, `INSERT INTO endpoint_retirement_receipt_members
				(receipt_id,ordinal,endpoint_id,key_id,generation,authority_version,retired_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7)`, result.ReceiptID, ordinal, member.DeviceID, member.KeyID, member.Generation, member.AuthorityVersion, now); err != nil {
				return ErrDeviceRetirementUnavailable
			}
		}
		if sessionID == uuid.Nil {
			return requireRetirementActor(ctx, tx, ownerID, sessionID, now)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrDeviceRetirementForbidden) || errors.Is(err, ErrDeviceRetirementNotFound) || errors.Is(err, ErrDeviceRetirementConflict) || errors.Is(err, ErrDeviceRetirementUnavailable) {
			return OwnerRetirementReceipt{}, err
		}
		return OwnerRetirementReceipt{}, ErrDeviceRetirementUnavailable
	}
	return result, nil
}

func requireRetirementActor(ctx context.Context, tx pgx.Tx, owner, sid uuid.UUID, now time.Time) error {
	var err error
	if sid == uuid.Nil {
		err = auth.RequireAgentOperation(ctx, tx, owner, authz.DeviceRevoke, false)
	} else {
		err = auth.RequireRoutineSessionCapability(ctx, tx, owner, sid, now, authz.DeviceRevoke)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrDeviceRetirementForbidden
	}
	if err != nil {
		return ErrDeviceRetirementUnavailable
	}
	return nil
}

func canonicalRetirementDeviceIDs(values []string, maximum uint64) ([]uuid.UUID, error) {
	if len(values) == 0 || uint64(len(values)) > maximum {
		return nil, ErrDeviceRetirementConflict
	}
	result := make([]uuid.UUID, 0, len(values))
	seen := make(map[uuid.UUID]struct{}, len(values))
	for _, value := range values {
		parsed, err := parseCanonicalUUID(value)
		if err != nil {
			return nil, ErrDeviceRetirementConflict
		}
		if _, duplicate := seen[parsed]; duplicate {
			return nil, ErrDeviceRetirementConflict
		}
		seen[parsed] = struct{}{}
		result = append(result, parsed)
	}
	sort.Slice(result, func(i, j int) bool { return bytes.Compare(result[i][:], result[j][:]) < 0 })
	return result, nil
}

type lockedRetirementTarget struct {
	id               uuid.UUID
	status           string
	retiredAt        *time.Time
	authorityVersion int64
}

func lockRetirementTargets(ctx context.Context, tx pgx.Tx, deviceIDs []uuid.UUID) ([]lockedRetirementTarget, error) {
	rows, err := tx.Query(ctx, `SELECT id,status,retired_at,authority_version
		FROM managed_endpoints WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, deviceIDs)
	if err != nil {
		return nil, ErrDeviceRetirementUnavailable
	}
	defer rows.Close()
	result := make([]lockedRetirementTarget, 0, len(deviceIDs))
	for rows.Next() {
		var target lockedRetirementTarget
		if err := rows.Scan(&target.id, &target.status, &target.retiredAt, &target.authorityVersion); err != nil {
			return nil, ErrDeviceRetirementUnavailable
		}
		result = append(result, target)
	}
	if rows.Err() != nil {
		return nil, ErrDeviceRetirementUnavailable
	}
	if len(result) != len(deviceIDs) {
		return nil, ErrDeviceRetirementNotFound
	}
	return result, nil
}

func loadRetirementReplay(ctx context.Context, tx pgx.Tx, request OwnerRetirementRequest, deviceIDs []uuid.UUID, ownerID uuid.UUID) (OwnerRetirementReceipt, bool, error) {
	var receiptID, storedOwner string
	var fingerprint, raw []byte
	err := tx.QueryRow(ctx, `SELECT id::text,owner_user_id::text,request_fingerprint,receipt
		FROM endpoint_retirement_receipts WHERE idempotency_digest=$1`, []byte(request.IdempotencyDigest)).Scan(&receiptID, &storedOwner, &fingerprint, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return OwnerRetirementReceipt{}, false, nil
	}
	if err != nil {
		return OwnerRetirementReceipt{}, false, ErrDeviceRetirementUnavailable
	}
	if storedOwner != ownerID.String() || !bytes.Equal(fingerprint, request.RequestFingerprint) {
		return OwnerRetirementReceipt{}, false, ErrDeviceRetirementConflict
	}
	var receipt OwnerRetirementReceipt
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil || decoder.Decode(&struct{}{}) != io.EOF || receipt.ReceiptID != receiptID ||
		receipt.RetiredByOwnerUserID != ownerID.String() || receipt.RetiredAt.IsZero() || len(receipt.Members) != len(deviceIDs) {
		return OwnerRetirementReceipt{}, false, ErrDeviceRetirementUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT endpoint_id::text,key_id::text,generation,authority_version,retired_at
		FROM endpoint_retirement_receipt_members WHERE receipt_id=$1 ORDER BY ordinal`, receiptID)
	if err != nil {
		return OwnerRetirementReceipt{}, false, ErrDeviceRetirementUnavailable
	}
	defer rows.Close()
	index := 0
	for rows.Next() {
		if index >= len(receipt.Members) {
			return OwnerRetirementReceipt{}, false, ErrDeviceRetirementUnavailable
		}
		var stored OwnerRetirementMember
		var retiredAt time.Time
		if err := rows.Scan(&stored.DeviceID, &stored.KeyID, &stored.Generation, &stored.AuthorityVersion, &retiredAt); err != nil ||
			stored != receipt.Members[index] || stored.DeviceID != deviceIDs[index].String() || !retiredAt.UTC().Equal(receipt.RetiredAt) {
			return OwnerRetirementReceipt{}, false, ErrDeviceRetirementUnavailable
		}
		index++
	}
	if rows.Err() != nil || index != len(receipt.Members) {
		return OwnerRetirementReceipt{}, false, ErrDeviceRetirementUnavailable
	}
	rows.Close()
	for _, member := range receipt.Members {
		var status, keyStatus, retiredBy string
		var revokedAt, retiredAt time.Time
		var authorityVersion int64
		var generation int32
		if err := tx.QueryRow(ctx, `SELECT endpoint.status,endpoint.revoked_at,endpoint.retired_at,
			endpoint.retired_by_owner_user_id::text,endpoint.authority_version,key_record.status,key_record.generation
			FROM managed_endpoints AS endpoint
			JOIN device_keys AS key_record ON key_record.id=$2 AND key_record.device_id=endpoint.id
			WHERE endpoint.id=$1`, member.DeviceID, member.KeyID).Scan(
			&status, &revokedAt, &retiredAt, &retiredBy, &authorityVersion, &keyStatus, &generation,
		); err != nil || status != "revoked" || keyStatus != "revoked" || retiredBy != ownerID.String() ||
			authorityVersion != member.AuthorityVersion || generation != member.Generation ||
			!revokedAt.UTC().Equal(receipt.RetiredAt) || !retiredAt.UTC().Equal(receipt.RetiredAt) {
			return OwnerRetirementReceipt{}, false, ErrDeviceRetirementUnavailable
		}
	}
	return receipt, true, nil
}
