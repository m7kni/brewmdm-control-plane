package deviceassignment

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// NativeGenerationTx checks an exact organisation-owned device enrolment.
// Callers must hold the MDM device channel mutation lock for the whole write.
// Do not upgrade the enrolment row lock: group writers can insert child rows
// under KEY SHARE while a target mutation holds NO KEY UPDATE.
func NativeGenerationTx(ctx context.Context, tx pgx.Tx, target uuid.UUID) (uuid.UUID, error) {
	var generation *uuid.UUID
	var active bool
	err := tx.QueryRow(ctx, `SELECT d.authentication_generation, e.enabled AND NOT e.checked_out
FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id)
WHERE e.id=$1 AND e.enrolment_type='device' AND e.user_channel_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)`, target).Scan(&generation, &active)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (!active || generation == nil || *generation == uuid.Nil)) {
		return uuid.Nil, ErrNotFound
	}
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	return *generation, nil
}

// A connection can retain identities from an earlier issuer. Only its
// configured issuer can supply a new holder, even for a signed profile.
const nativeIdentity = `FROM scim_identities s JOIN oidc_identities i ON i.id=s.oidc_identity_id AND i.connection_id=s.connection_id
JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer JOIN users u ON u.id=i.user_id
WHERE s.active AND i.state='active' AND c.state='active' AND u.state='active'`

// RecordNativeEnrolmentTx records the exact proved enrolment sign-in, not a
// display name or a channel's historical Enrolled by projection. The caller
// must hold the current channel lock and have proved the profile and identity.
// Missing/deactivated directory identities are unresolved and change nothing.
func RecordNativeEnrolmentTx(ctx context.Context, tx pgx.Tx, target, generation, identity uuid.UUID) error {
	if target == uuid.Nil || generation == uuid.Nil || identity == uuid.Nil {
		return ErrInvalidInput
	}
	current, err := NativeGenerationTx(ctx, tx, target)
	if err != nil {
		return err
	}
	if generation != current {
		return ErrConflict
	}
	var actor uuid.UUID
	var h holder
	err = tx.QueryRow(ctx, `SELECT i.issuer, i.subject, i.user_id `+nativeIdentity+` AND i.id=$1`, identity).Scan(&h.provider, &h.subject, &actor)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	h.kind, h.verified, h.identityID = KindUser, true, identity
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return ErrUnavailable
	}
	_, _, err = setNative(ctx, tx, target, generation, actor, h, SourceEnrolment, now.UTC())
	return err
}

// SetNativeManualTx sets or clears the current holder. The caller binds the
// actor, its credential, and the target's generation before invoking it.
func SetNativeManualTx(ctx context.Context, tx pgx.Tx, target, actor uuid.UUID, userName string, shared, clearAssignment bool, at time.Time) (uuid.UUID, time.Time, error) {
	if clearAssignment {
		id, end, err := endNative(ctx, tx, target, actor, "cleared", at)
		if err == nil && id == uuid.Nil {
			err = ErrConflict
		}
		return id, end, err
	}
	h := holder{kind: KindShared}
	if !shared {
		match, err := uniqueDirectoryMatch(ctx, tx, `SELECT i.issuer, i.subject, i.id `+nativeIdentity+` AND lower(s.user_name)=lower($1) LIMIT 2`, userName)
		if err != nil {
			return uuid.Nil, time.Time{}, err
		}
		if match.Status != MatchMatched {
			return uuid.Nil, time.Time{}, ErrUnresolved
		}
		h = holder{kind: KindUser, provider: match.Provider, subject: match.SubjectID, verified: true, identityID: match.identityID}
	}
	return setNative(ctx, tx, target, uuid.Nil, actor, h, SourceManual, at)
}

func setNative(ctx context.Context, tx pgx.Tx, target, generation, actor uuid.UUID, h holder, source Source, now time.Time) (uuid.UUID, time.Time, error) {
	var generationArg, identityArg any
	if h.identityID != uuid.Nil {
		identityArg = h.identityID
	}
	if generation != uuid.Nil {
		generationArg = generation
		var priorIdentity uuid.UUID
		err := tx.QueryRow(ctx, `SELECT oidc_identity_id FROM device_directory_assignments WHERE target_enrolment_id=$1 AND enrolment_authentication_generation=$2`, target, generation).Scan(&priorIdentity)
		switch {
		case err == nil && priorIdentity != h.identityID:
			return uuid.Nil, time.Time{}, ErrConflict
		case err == nil:
			return uuid.Nil, time.Time{}, nil
		case !errors.Is(err, pgx.ErrNoRows):
			return uuid.Nil, time.Time{}, ErrUnavailable
		}
	}
	var id uuid.UUID
	var started time.Time
	var priorIdentity *uuid.UUID
	var kind Kind
	var priorSource Source
	err := tx.QueryRow(ctx, `SELECT id, kind, oidc_identity_id, source, started_at FROM device_directory_assignments WHERE target_enrolment_id=$1 AND ended_at IS NULL`, target).Scan(&id, &kind, &priorIdentity, &priorSource, &started)
	if err == nil {
		if source == SourceEnrolment && priorSource == SourceManual {
			return uuid.Nil, time.Time{}, nil
		}
		if source == SourceManual && priorSource == SourceManual && kind == h.kind && (priorIdentity == nil || *priorIdentity == h.identityID) {
			return id, started.UTC(), nil
		}
		_, endedAt, endErr := endNative(ctx, tx, target, actor, "reassigned", now)
		if endErr != nil {
			return uuid.Nil, time.Time{}, endErr
		}
		now = endedAt
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	id, err = uuid.NewRandom()
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO device_directory_assignments(id,target_enrolment_id,kind,provider,subject_id,source,verified,oidc_identity_id,enrolment_authentication_generation,assigned_by_user_id,started_at)
VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11)`, id, target, h.kind, h.provider, h.subject, source, h.verified, identityArg, generationArg, actor, now)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	err = appendNativeAudit(ctx, tx, audit.MDMDeviceMetadata{Event: audit.MDMDirectoryAssignmentSet, Actor: actor, Enrolment: target, Assignment: id, Source: string(source), At: now})
	return id, now, err
}

// RetireNativeTx ends the holder on an exact native enrolment while preserving
// its history. Only retirement uses this; CheckOut keeps the holder.
func RetireNativeTx(ctx context.Context, tx pgx.Tx, target, actor uuid.UUID, at time.Time) error {
	_, _, err := endNative(ctx, tx, target, actor, "retired", at)
	return err
}

func endNative(ctx context.Context, tx pgx.Tx, target, actor uuid.UUID, reason string, now time.Time) (uuid.UUID, time.Time, error) {
	var id uuid.UUID
	var at time.Time
	err := tx.QueryRow(ctx, `UPDATE device_directory_assignments SET ended_at=GREATEST(started_at,$2::timestamptz),end_reason=$3 WHERE target_enrolment_id=$1 AND ended_at IS NULL RETURNING id,ended_at`, target, now, reason).Scan(&id, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, time.Time{}, nil
	}
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	at = at.UTC()
	err = appendNativeAudit(ctx, tx, audit.MDMDeviceMetadata{Event: audit.MDMDirectoryAssignmentEnded, Actor: actor, Enrolment: target, Assignment: id, EndReason: reason, At: at})
	return id, at, err
}

func appendNativeAudit(ctx context.Context, tx pgx.Tx, fact audit.MDMDeviceMetadata) error {
	entry, err := audit.NewMDMDeviceMetadata(fact)
	if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

// ReadNative returns the current typed assignment and bounded prior intervals
// of this exact enrolment. A deactivated identity can retain its historical
// link but is not a current eligible directory match for targeting.
func ReadNative(ctx context.Context, db DBTX, target uuid.UUID, limit int64) (View, error) {
	view := View{Holder: HolderUnassigned, History: []Assignment{}}
	rows, err := db.Query(ctx, `SELECT a.id::text, a.kind, a.provider, a.subject_id, s.user_name,
  CASE WHEN u.display_name_source='scim' THEN u.display_name END,
  CASE WHEN a.ended_at IS NULL AND e.enabled AND NOT e.checked_out AND i.state='active' AND c.state='active'
    AND u.state='active' AND s.active AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
    THEN a.oidc_identity_id::text END,
  a.source, a.verified, a.started_at, a.ended_at, a.end_reason
FROM device_directory_assignments a
JOIN mdm_enrolments e ON e.id=a.target_enrolment_id
LEFT JOIN oidc_identities i ON i.id=a.oidc_identity_id AND i.issuer=a.provider AND i.subject=a.subject_id
LEFT JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer
LEFT JOIN users u ON u.id=i.user_id
LEFT JOIN scim_identities s ON s.oidc_identity_id=i.id AND s.connection_id=i.connection_id
WHERE a.target_enrolment_id=$1
ORDER BY (a.ended_at IS NULL) DESC, a.started_at DESC, a.id DESC LIMIT $2`, target, limit+1)
	if err != nil {
		return View{}, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		a := Assignment{DeviceID: target.String()}
		if err := rows.Scan(&a.ID, &a.Kind, &a.Provider, &a.SubjectID, &a.UserName, &a.DisplayName, &a.DirectoryUserID, &a.Source, &a.Verified, &a.StartedAt, &a.EndedAt, &a.EndReason); err != nil {
			return View{}, ErrUnavailable
		}
		a.StartedAt = a.StartedAt.UTC()
		if a.EndedAt == nil {
			view.Holder, view.Current = Holder(a.Kind), &a
		} else if int64(len(view.History)) < limit {
			end := a.EndedAt.UTC()
			a.EndedAt = &end
			view.History = append(view.History, a)
		}
	}
	if rows.Err() != nil {
		return View{}, ErrUnavailable
	}
	return view, nil
}
