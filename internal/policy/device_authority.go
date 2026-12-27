package policy

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type lockedPolicyDeviceSession struct {
	ID                 pgtype.UUID
	DeviceID           pgtype.UUID
	KeyID              pgtype.UUID
	IdleExpiresAt      pgtype.Timestamptz
	AbsoluteExpiresAt  pgtype.Timestamptz
	AuthorityVersion   int64
	KeyFingerprint     []byte
	ReaderCapabilities []string
}

func lockPolicyDeviceSession(ctx context.Context, tx pgx.Tx, token endpoint.SessionTokenDigest) (lockedPolicyDeviceSession, error) {
	locked, err := deviceauthority.ResolveActiveSession(ctx, tx, token)
	if err != nil {
		return lockedPolicyDeviceSession{}, err
	}
	sessionID, sessionErr := canonicalid.Read(locked.ID)
	deviceID, deviceErr := canonicalid.Read(locked.DeviceID)
	keyID, keyErr := canonicalid.Read(locked.KeyID)
	if sessionErr != nil || deviceErr != nil || keyErr != nil {
		return lockedPolicyDeviceSession{}, deviceauthority.ErrUnavailable
	}
	var authorityVersion int64
	var fingerprint []byte
	var readers []string
	err = tx.QueryRow(ctx, `SELECT endpoint.authority_version,key_record.key_fingerprint,session.reader_capabilities
		FROM managed_endpoints AS endpoint
		JOIN device_keys AS key_record ON key_record.id=$2 AND key_record.device_id=endpoint.id
		JOIN device_sessions AS session ON session.id=$3 AND session.device_id=endpoint.id AND session.key_id=key_record.id
		WHERE endpoint.id=$1`, deviceID, keyID, sessionID).Scan(&authorityVersion, &fingerprint, &readers)
	if err != nil || readers == nil {
		return lockedPolicyDeviceSession{}, store.QueryFailure(err, deviceauthority.ErrUnavailable)
	}
	return lockedPolicyDeviceSession{
		ID: pgconv.UUID(sessionID), DeviceID: pgconv.UUID(deviceID), KeyID: pgconv.UUID(keyID), IdleExpiresAt: pgconv.Timestamptz(locked.IdleExpiresAt.UTC()),
		AbsoluteExpiresAt: pgconv.Timestamptz(locked.AbsoluteExpiry.UTC()), AuthorityVersion: authorityVersion, KeyFingerprint: append([]byte(nil), fingerprint...),
		ReaderCapabilities: append([]string(nil), readers...),
	}, nil
}
