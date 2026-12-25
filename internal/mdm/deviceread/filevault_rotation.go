package deviceread

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// FileVaultRotation is advisory metadata, never mutation authority or key data.
// It is omitted when the route is off or the reader is not a fresh native Owner.
type FileVaultRotation struct {
	DeviceChannelID string  `json:"deviceChannelId"`
	Available       bool    `json:"available"`
	Reason          *string `json:"reason"`
	State           *string `json:"state"`
}

// readerIsOwner mirrors RequireNativeOwnerSession without its mutation locks:
// the device read transaction is READ ONLY, and every Owner route re-proves the
// predicate. The offers it gates are shown whatever the age of the session's
// proof (#1550): Setup Assistant release and settings commands are routine,
// while FileVault rotation is step-up, which the console confirms in place when
// the action is chosen.
func readerIsOwner(ctx context.Context, tx pgx.Tx, session auth.Session) (bool, error) {
	if session.ReadGrant != nil {
		return false, nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return false, err
	}
	principal, err := auth.ObserveActorPrincipal(ctx, tx, session, now)
	if err != nil {
		return false, err
	}
	if !principal.HasPreset([]authz.Role{authz.Owner}) {
		return false, nil
	}
	return true, nil
}

func readFileVaultRotation(ctx context.Context, tx pgx.Tx, session auth.Session, device string, verdict filevault.Verdict) (*FileVaultRotation, error) {
	owner, err := readerIsOwner(ctx, tx, session)
	if err != nil || !owner {
		return nil, err
	}
	result := &FileVaultRotation{DeviceChannelID: device}
	refuse := func(reason string) (*FileVaultRotation, error) { result.Reason = &reason; return result, nil }
	// Prefer any open attempt over historical outcomes so an in-flight request
	// cannot be mistaken for the last completed one. Reads never settle attempts.
	err = tx.QueryRow(ctx, `SELECT state FROM mdm_filevault_rotations WHERE device_channel_id=$1 ORDER BY (state IN ('queued','in_flight','awaiting_confirmation','unknown_outcome')) DESC, requested_at DESC,id DESC LIMIT 1`, device).Scan(&result.State)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if result.State != nil {
		switch *result.State {
		case "queued", "in_flight", "awaiting_confirmation", "unknown_outcome":
			return refuse("A key rotation is already in progress.")
		}
	}
	if verdict.AnomalyOpen {
		return refuse("Resolve the open escrow anomaly before rotating the key.")
	}
	if verdict.State != "escrowed_verified" && verdict.State != "stale" {
		return refuse("A current escrowed recovery key is required.")
	}
	if err = mdm.RequireActiveDeviceChannel(ctx, tx, device); errors.Is(err, mdm.ErrEnrolmentRetired) {
		return refuse("The device channel is retired.")
	} else if err != nil {
		return nil, err
	}
	var enrolment uuid.UUID
	var rights int64
	err = tx.QueryRow(ctx, `SELECT e.id,r.rights_mask FROM mdm_enrolments e JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id WHERE e.device_channel_id=$1 AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out ORDER BY e.updated_at DESC,e.id DESC LIMIT 1`, device).Scan(&enrolment, &rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse("An active device enrolment with issued rights is required.")
	}
	if err != nil {
		return nil, err
	}
	if err = userenrollment.RefuseCommand(ctx, tx, enrolment, "RotateFileVaultKey"); errors.Is(err, userenrollment.ErrRefused) {
		return refuse("Key rotation is unavailable for this enrolment.")
	} else if err != nil {
		return nil, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse("The device target is unavailable.")
	}
	if err != nil {
		return nil, err
	}
	right, err := schema.RequiredAccessRight("RotateFileVaultKey", target)
	if err != nil || right == "" || !schema.AllowsAccessRight(rights, right) {
		return refuse("Key rotation is not allowed by the device target or issued rights.")
	}
	for _, key := range []string{"KeyType", "FileVaultUnlock", "FileVaultUnlock.Password", "ReplyEncryptionCertificate"} {
		if err = schema.ValidateKey(schema.FamilyCommand, "RotateFileVaultKey", key, target); err != nil {
			return refuse("Key rotation is unavailable for this device target.")
		}
	}
	var custodyReady bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_prk_escrow p JOIN mdm_filevault_status s ON s.device_channel_id=p.device_channel_id AND s.current_escrow_id=p.id WHERE p.device_channel_id=$1 AND p.state='current' AND NOT s.anomaly_open) AND EXISTS(SELECT 1 FROM mdm_filevault_escrow_keys WHERE state='active')`, device).Scan(&custodyReady)
	if err != nil {
		return nil, err
	}
	if !custodyReady {
		return refuse("Current escrow custody is unavailable.")
	}
	result.Available = true
	return result, nil
}
