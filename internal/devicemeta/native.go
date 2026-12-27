package devicemeta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// NativeMetadata is the operator-maintained data on one organisation-owned
// enrolment, separate from the device report and the enrolment sign-in.
type NativeMetadata struct {
	ReadOnlyFields []string              `json:"readOnlyFields,omitempty"`
	Directory      deviceassignment.View `json:"directory"`
	Details        NativeDetails         `json:"details"`
}

// NativeDetail distinguishes never edited from an explicit clear. Its editor
// and clock describe only this field, not a different field in the same row.
type NativeDetail struct {
	Value  *string    `json:"value"`
	Editor *string    `json:"editedByUserId"`
	At     *time.Time `json:"editedAt"`
}

// NativeDetails keeps operator input apart from Apple and directory facts.
type NativeDetails struct {
	AssetTag   NativeDetail `json:"assetTag"`
	Department NativeDetail `json:"department"`
	Location   NativeDetail `json:"location"`
}

// ReadNativeMetadata authorises and reads the typing and the history together.
func (service *Service) ReadNativeMetadata(ctx context.Context, session auth.Session, id string) (NativeMetadata, error) {
	if !canonicalid.Valid(id) {
		return NativeMetadata{}, ErrInvalidInput
	}
	var result NativeMetadata
	err := service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataRead); err != nil {
			return err
		}
		target := uuid.MustParse(id)
		if err := requireNativeMetadataScope(ctx, tx, session, target, authz.FleetMetadataRead, "devicemeta.native.read"); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1 AND enrolment_type='device' AND user_channel_id IS NULL)`, target).Scan(&exists); err != nil {
			return ErrUnavailable
		}
		if !exists {
			return ErrNotFound
		}
		var err error
		result.Directory, err = deviceassignment.ReadNative(ctx, tx, target, service.pageQueryLimit()-1)
		if err != nil {
			return directoryError(err)
		}
		result.ReadOnlyFields, err = readOnlyFields(ctx, tx, session.UserID, fieldDirectory, FieldAssetTag, FieldDepartment, FieldLocation)
		if err != nil {
			return err
		}
		result.Details, err = readNativeDetails(ctx, tx, target)
		return err
	})
	if err != nil {
		return NativeMetadata{}, classify(err)
	}
	return result, nil
}

func readNativeDetails(ctx context.Context, tx pgx.Tx, target uuid.UUID) (NativeDetails, error) {
	var d NativeDetails
	err := tx.QueryRow(ctx, `SELECT asset_tag,asset_tag_edited_by_user_id::text,asset_tag_edited_at,
 department,department_edited_by_user_id::text,department_edited_at,location,location_edited_by_user_id::text,location_edited_at
FROM mdm_enrolment_operator_details WHERE enrolment_id=$1`, target).Scan(&d.AssetTag.Value, &d.AssetTag.Editor, &d.AssetTag.At,
		&d.Department.Value, &d.Department.Editor, &d.Department.At, &d.Location.Value, &d.Location.Editor, &d.Location.At)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return NativeDetails{}, ErrUnavailable
	}
	for _, f := range []*NativeDetail{&d.AssetTag, &d.Department, &d.Location} {
		f.At = utcOrNil(f.At)
	}
	return d, nil
}

// SetNativeDirectoryAssignment applies an attributed assign, share or clear to
// the exact enrolment. It never updates a correlated endpoint or an old epoch.
func (service *Service) SetNativeDirectoryAssignment(ctx context.Context, session auth.Session, id, key string, input DirectoryInput) (MutationReceipt, error) {
	input, err := normalizeDirectoryInput(input, service.limits)
	if err != nil {
		return MutationReceipt{}, err
	}
	action := "mdm.directory.assign"
	if input.Action == DirectoryActionClear {
		action = "mdm.directory.clear"
	}
	return service.mutateNative(ctx, session, id, key, action, input, func(ctx context.Context, tx pgx.Tx, target, actor uuid.UUID, now time.Time) (uuid.UUID, time.Time, error) {
		if err := requireEditable(ctx, tx, actor.String(), fieldDirectory); err != nil {
			return uuid.Nil, time.Time{}, err
		}
		interval, at, err := deviceassignment.SetNativeManualTx(ctx, tx, target, actor, input.UserName, input.Action == DirectoryActionShared, input.Action == DirectoryActionClear, now)
		if err != nil {
			return uuid.Nil, time.Time{}, directoryError(err)
		}
		return interval, at, nil
	})
}

// SetNativeDetails edits only the fields named in the input. Null is an
// explicit clear and absent fields do not change, even at the first edit.
func (service *Service) SetNativeDetails(ctx context.Context, session auth.Session, id, key string, input map[string]*string) (MutationReceipt, error) {
	if value, ok := input[logicalField]; ok && len(input) == 1 {
		return service.setNativeLogicalName(ctx, session, id, key, value)
	}
	normalized := make(map[string]*string, len(input))
	for field, value := range input {
		if field != FieldAssetTag && field != FieldDepartment && field != FieldLocation {
			return MutationReceipt{}, ErrInvalidInput
		}
		if value == nil {
			normalized[field] = nil
			continue
		}
		clean, ok := service.normalizeDetail(field, strings.TrimSpace(*value))
		if !ok || clean == "" {
			return MutationReceipt{}, ErrInvalidInput
		}
		normalized[field] = &clean
	}
	if len(normalized) == 0 {
		return MutationReceipt{}, ErrInvalidInput
	}
	return service.mutateNative(ctx, session, id, key, "mdm.details.set", normalized, func(ctx context.Context, tx pgx.Tx, target, actor uuid.UUID, now time.Time) (uuid.UUID, time.Time, error) {
		if err := writeNativeDetails(ctx, tx, target, actor, now, normalized); err != nil {
			return uuid.Nil, time.Time{}, err
		}
		return target, now, nil
	})
}

func writeNativeDetails(ctx context.Context, tx pgx.Tx, target, actor uuid.UUID, now time.Time, input map[string]*string) error {
	prior, err := readNativeDetails(ctx, tx, target)
	if err != nil {
		return err
	}
	changed := func(field string, current NativeDetail) bool {
		value, included := input[field]
		return included && (current.At == nil || !sameText(current.Value, value))
	}
	a, d, l := changed(FieldAssetTag, prior.AssetTag), changed(FieldDepartment, prior.Department), changed(FieldLocation, prior.Location)
	var fields []string
	for _, field := range []struct {
		changed bool
		name    string
	}{{a, FieldAssetTag}, {d, FieldDepartment}, {l, FieldLocation}} {
		if field.changed {
			fields = append(fields, field.name)
		}
	}
	if len(fields) == 0 {
		return nil
	}
	if err := requireEditable(ctx, tx, actor.String(), fields...); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_operator_details(enrolment_id,asset_tag,asset_tag_edited_by_user_id,asset_tag_edited_at,
 department,department_edited_by_user_id,department_edited_at,location,location_edited_by_user_id,location_edited_at)
VALUES($1,CASE WHEN $4 THEN $5::text END,CASE WHEN $4 THEN $2::uuid END,CASE WHEN $4 THEN $3::timestamptz END,
 CASE WHEN $6 THEN $7::text END,CASE WHEN $6 THEN $2 END,CASE WHEN $6 THEN $3 END,
 CASE WHEN $8 THEN $9::text END,CASE WHEN $8 THEN $2 END,CASE WHEN $8 THEN $3 END)
ON CONFLICT(enrolment_id) DO UPDATE SET
 asset_tag=CASE WHEN $4 THEN EXCLUDED.asset_tag ELSE mdm_enrolment_operator_details.asset_tag END,
 asset_tag_edited_by_user_id=COALESCE(EXCLUDED.asset_tag_edited_by_user_id,mdm_enrolment_operator_details.asset_tag_edited_by_user_id),
 asset_tag_edited_at=COALESCE(EXCLUDED.asset_tag_edited_at,mdm_enrolment_operator_details.asset_tag_edited_at),
 department=CASE WHEN $6 THEN EXCLUDED.department ELSE mdm_enrolment_operator_details.department END,
 department_edited_by_user_id=COALESCE(EXCLUDED.department_edited_by_user_id,mdm_enrolment_operator_details.department_edited_by_user_id),
 department_edited_at=COALESCE(EXCLUDED.department_edited_at,mdm_enrolment_operator_details.department_edited_at),
 location=CASE WHEN $8 THEN EXCLUDED.location ELSE mdm_enrolment_operator_details.location END,
 location_edited_by_user_id=COALESCE(EXCLUDED.location_edited_by_user_id,mdm_enrolment_operator_details.location_edited_by_user_id),
 location_edited_at=COALESCE(EXCLUDED.location_edited_at,mdm_enrolment_operator_details.location_edited_at)`, target, actor, now, a, input[FieldAssetTag], d, input[FieldDepartment], l, input[FieldLocation])
	if err != nil {
		return classifyMutationError(err)
	}
	entry, err := audit.NewMDMDeviceMetadata(audit.MDMDeviceMetadata{Event: audit.MDMOperatorDetailsChanged, Actor: actor, Enrolment: target, Fields: fields, At: now})
	if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

func requireNativeMetadataScope(ctx context.Context, tx pgx.Tx, session auth.Session, target uuid.UUID, capability authz.Capability, opKey string) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, capability, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor(opKey, capability),
		devicescope.Target{Kind: devicescope.TargetEnrolment, ID: target})
	if err != nil {
		return ErrUnavailable
	}
	if decision.Result == auth.Invisible {
		return ErrNotFound
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

func (service *Service) mutateNative(ctx context.Context, session auth.Session, id, key, action string, input any, apply func(context.Context, pgx.Tx, uuid.UUID, uuid.UUID, time.Time) (uuid.UUID, time.Time, error)) (MutationReceipt, error) {
	if !canonicalid.Valid(id) || !validIdempotencyKey(key) {
		return MutationReceipt{}, ErrInvalidInput
	}
	actor, err := canonicalid.Read(session.UserID)
	if err != nil {
		return MutationReceipt{}, ErrForbidden
	}
	target := uuid.MustParse(id)
	if session.AgentGrant != nil {
		key = session.AgentGrant.TokenID.String() + "\x00" + key
	}
	digest := sha256.Sum256([]byte("brewmdm.device-metadata.idempotency/v1\x00" + action + "\x00" + key))
	var receipt MutationReceipt
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// Static group exits lock departing enrolments before the group lease.
		// Refresh authority after both waits, even for a missing enrolment.
		_, scopeErr := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{target}})
		if scopeErr != nil && !errors.Is(scopeErr, pgx.ErrNoRows) && !errors.Is(scopeErr, mdm.ErrEnrolmentRetired) {
			return ErrUnavailable
		}
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if _, err := service.authorizeMutation(ctx, tx, session, authz.FleetMetadataManage); err != nil {
			return err
		}
		if scopeErr != nil {
			return ErrNotFound
		}
		if err := lockMutationReceipt(ctx, tx, digest[:]); err != nil {
			return err
		}
		if err := requireNativeMetadataScope(ctx, tx, session, target, authz.FleetMetadataManage, "devicemeta.native.mutate"); err != nil {
			return err
		}
		generation, err := deviceassignment.NativeGenerationTx(ctx, tx, target)
		if err != nil {
			return directoryError(err)
		}
		fingerprint := mutationFingerprint(action, target, generation, actor, input)
		var subject uuid.UUID
		var prior []byte
		var at time.Time
		err = tx.QueryRow(ctx, `SELECT request_fingerprint,subject_id,recorded_at FROM device_metadata_mutation_receipts
WHERE idempotency_digest=$1 AND action=$2 AND target_enrolment_id=$3 AND actor_user_id=$4`, digest[:], action, target, actor).Scan(&prior, &subject, &at)
		if err == nil {
			if !bytes.Equal(prior, fingerprint[:]) {
				return ErrConflict
			}
			receipt = MutationReceipt{Action: action, DeviceID: id, SubjectID: subject.String(), RecordedAt: at.UTC(), Replayed: true}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		use := session.AgentUseID()
		auditCtx := audit.LatestResolutionAuditContext(ctx, use)
		subject, at, err = apply(auditCtx, tx, target, actor, now.UTC())
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_metadata_mutation_receipts(idempotency_digest,request_fingerprint,action,target_enrolment_id,subject_id,actor_user_id,recorded_at,agent_use_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, digest[:], fingerprint[:], action, target, subject, actor, at, use); err != nil {
			return classifyMutationError(err)
		}
		receipt = MutationReceipt{Action: action, DeviceID: id, SubjectID: subject.String(), RecordedAt: at.UTC()}
		return nil
	})
	if err != nil {
		return MutationReceipt{}, classify(err)
	}
	return receipt, nil
}
