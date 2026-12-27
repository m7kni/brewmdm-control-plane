package devicemeta

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicename"
)

const logicalField = "logicalName"

func validLogicalName(value *string) bool {
	if value == nil {
		return true
	}
	limits, err := adminapi.MDMSettingsLimitsV1()
	return err == nil && devicename.Valid(*value, limits.DeviceNameUTF8Bytes)
}

// SetLogicalName edits just the name. It never replaces the other operator
// details or authorises a Settings command on a correlated device.
func (service *Service) SetLogicalName(ctx context.Context, session auth.Session, id, key string, name *string) (MutationReceipt, error) {
	if !canonicalid.Valid(id) || !validIdempotencyKey(key) || !validLogicalName(name) {
		return MutationReceipt{}, ErrInvalidInput
	}
	request := mutationRequest{action: "details.set", deviceID: id, idempotencyKey: key, fingerprint: mutationFingerprint("details.set", id, logicalField, name)}
	return service.mutate(ctx, session, request, authz.FleetMetadataManage, func(tx pgx.Tx, now time.Time) (mutationEffect, error) {
		if err := requireDevice(ctx, tx, id, true); err != nil {
			return mutationEffect{}, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_logical_names(device_id,logical_name,updated_by_user_id,updated_at) VALUES($1,$2,$3,$4)
 ON CONFLICT(device_id) DO UPDATE SET logical_name=EXCLUDED.logical_name,updated_by_user_id=EXCLUDED.updated_by_user_id,updated_at=EXCLUDED.updated_at`, id, name, session.UserID, now); err != nil {
			return mutationEffect{}, classifyMutationError(err)
		}
		return mutationEffect{subjectID: id, recordedAt: now}, appendDetailsAudit(ctx, tx, session, id, audit.DeviceDetailsSourceConsole, uuid.Nil, []string{logicalField}, now)
	})
}

func (service *Service) setNativeLogicalName(ctx context.Context, session auth.Session, id, key string, name *string) (MutationReceipt, error) {
	if !validLogicalName(name) {
		return MutationReceipt{}, ErrInvalidInput
	}
	return service.mutateNative(ctx, session, id, key, "mdm.details.set", map[string]*string{logicalField: name}, func(ctx context.Context, tx pgx.Tx, target, actor uuid.UUID, now time.Time) (uuid.UUID, time.Time, error) {
		if _, err := tx.Exec(ctx, `INSERT INTO device_logical_names(enrolment_id,logical_name,updated_by_user_id,updated_at) VALUES($1,$2,$3,$4)
 ON CONFLICT(enrolment_id) DO UPDATE SET logical_name=EXCLUDED.logical_name,updated_by_user_id=EXCLUDED.updated_by_user_id,updated_at=EXCLUDED.updated_at`, target, name, actor, now); err != nil {
			return uuid.Nil, time.Time{}, classifyMutationError(err)
		}
		entry, err := audit.NewMDMDeviceMetadata(audit.MDMDeviceMetadata{Event: audit.MDMOperatorDetailsChanged, Actor: actor, Enrolment: target, Fields: []string{logicalField}, At: now})
		if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
			return uuid.Nil, time.Time{}, ErrUnavailable
		}
		return target, now, nil
	})
}
