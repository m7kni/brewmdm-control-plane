package destructive

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrProfileReturnIssuerRequired is the advisory refusal for missing Owner issuance authority.
var ErrProfileReturnIssuerRequired = errors.New("profile issuance permission is required")

// ReturnWiFiChoice is the only Library data returned for Return to Service.
type ReturnWiFiChoice struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

func validReturnWiFi(raw []byte) bool {
	// Erase uses these exact bytes; unlike InstallProfile there is no
	// device-variable expansion. Inspect the actual independent plist and
	// payload count, not just the stored payload-types summary.
	if configvariable.HasXMLMarker(raw) {
		return false
	}
	validator, err := profiles.NewValidator(int(adminapi.MustMDMSettingsLimitsV1().ProfileUploadBytes)) // #nosec G115 -- the limits reader bounds ProfileUploadBytes.
	if err != nil {
		return false
	}
	payloads, err := validator.Inspect(raw)
	return err == nil && slices.Equal(payloads, []string{"com.apple.wifi.managed"})
}

// ReadADEReturnChoices is an advisory read. Its caller checks the
// detail action authority first. The snapshot reauthorises Fleet/Library and
// destructive access, and checks their target again before projecting choices.
// It never calls the queue, refreshes OS evidence or contacts Apple.
func (s *Service) ReadADEReturnChoices(ctx context.Context, session auth.Session, enrolment uuid.UUID, maximum uint64) ([]ReturnWiFiChoice, error) {
	gated := refuse(iosdestructive.CodeReturnToServiceGated)
	if s == nil || s.adeReturnCredentials == nil || s.adeEnrollmentURL == "" {
		return nil, gated
	}
	if session.ReadGrant != nil || maximum == 0 {
		return nil, ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, sealTimeout)
	defer cancel()
	// Prepare before opening the read snapshot, even on a one-slot pool.
	prepared, _ := s.adeReturnCredentials.Prepare(ctx)
	defer prepared.Close()
	var choices []ReturnWiFiChoice
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		channel, serial, rights, err := readReturnTarget(ctx, tx, session, enrolment)
		if err != nil {
			return err
		}
		target, observation, err := validationtarget.ReadWithOSObservation(ctx, tx, enrolment)
		if err != nil {
			return err
		}
		if err := checkReturnTarget(ctx, tx, target, observation, rights, ReturnToServiceADE); err != nil {
			return err
		}
		if prepared == nil || prepared.ObserveResources(ctx, tx) != nil {
			return gated
		}
		facts := prepared.Facts()
		handoff, err := s.readADEReturnHandoff(ctx, tx, enrolment, channel, facts, false)
		if err != nil {
			return err
		}
		if err := checkReturnReadSerialAndPending(ctx, tx, channel, serial); err != nil {
			return err
		}
		choices, err = readReturnWiFiChoices(ctx, tx, maximum)
		if err != nil {
			return err
		}
		return checkADEReturnCurrentness(ctx, tx, facts.ExpiresAt, observation, handoff.certificateExpires)
	})
	if err != nil {
		return nil, err
	}
	if len(choices) == 0 {
		return nil, refuse(iosdestructive.CodeReturnToServiceWiFiUnavailable)
	}
	return choices, nil
}

// ReadProfileReturnChoices qualifies the profile path without opening custody,
// preparing an ADE credential or issuing a profile. The destructive request
// still re-proves the target, authority and Wi-Fi under its own locks.
func (s *Service) ReadProfileReturnChoices(ctx context.Context, session auth.Session, enrolment uuid.UUID, maximum uint64) ([]ReturnWiFiChoice, error) {
	gated := refuse(iosdestructive.CodeReturnToServiceGated)
	if s == nil || s.profileReturn.issuer == nil || s.profileReturn.manager == nil {
		return nil, gated
	}
	if session.ReadGrant != nil || maximum == 0 {
		return nil, ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, sealTimeout)
	defer cancel()
	var choices []ReturnWiFiChoice
	options := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err := store.WithTx(ctx, s.pool, options, func(tx pgx.Tx) error {
		channel, serial, rights, err := readReturnTarget(ctx, tx, session, enrolment)
		if err != nil {
			return err
		}
		if err := enrolmentlife.ObserveReturnIssuer(ctx, tx, session); err != nil {
			if errors.Is(err, enrolmentlife.ErrForbidden) {
				return ErrProfileReturnIssuerRequired
			}
			return err
		}
		target, observation, err := validationtarget.ReadWithOSObservation(ctx, tx, enrolment)
		if err != nil {
			return err
		}
		if err := checkReturnTarget(ctx, tx, target, observation, rights, ReturnToServiceProfile); err != nil {
			return err
		}
		if err := checkReturnReadSerialAndPending(ctx, tx, channel, serial); err != nil {
			return err
		}
		var current bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (`+profilePredecessor+`)`, enrolment, channel).Scan(&current); err != nil {
			return err
		}
		if !current {
			return gated
		}
		choices, err = readReturnWiFiChoices(ctx, tx, maximum)
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(choices) == 0 {
		return nil, refuse(iosdestructive.CodeReturnToServiceWiFiUnavailable)
	}
	return choices, nil
}

func readReturnTarget(ctx context.Context, tx pgx.Tx, session auth.Session, enrolment uuid.UUID) (string, *string, *int64, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return "", nil, nil, err
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
	if err != nil {
		return "", nil, nil, ErrForbidden
	}
	if err := auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.FleetRead, authz.DeviceDestructive, false); err != nil {
		return "", nil, nil, ErrForbidden
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.CapabilityOperation("mdm.return-to-service.read", authz.FleetRead, authz.DeviceDestructive),
		devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
	if err != nil {
		return "", nil, nil, err
	}
	if decision.Result != auth.Permit {
		return "", nil, nil, refuse(iosdestructive.CodeEnrolmentInactive)
	}
	var channel string
	var serial *string
	var rights *int64
	err = tx.QueryRow(ctx, `SELECT e.device_channel_id,d.serial_number,r.rights_mask FROM mdm_enrolments e
 JOIN mdm_devices d USING(device_channel_id) LEFT JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 WHERE e.id=$1 AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out`, enrolment).Scan(&channel, &serial, &rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, nil, refuse(iosdestructive.CodeEnrolmentInactive)
	}
	if err != nil {
		return "", nil, nil, err
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); err != nil {
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return "", nil, nil, refuse(iosdestructive.CodeEnrolmentInactive)
		}
		return "", nil, nil, err
	}
	return channel, serial, rights, nil
}

func checkReturnReadSerialAndPending(ctx context.Context, tx pgx.Tx, channel string, serial *string) error {
	if serial == nil || *serial == "" {
		return ErrConfirmation
	}
	if err := requireConfirmationSerial(ctx, tx, channel, *serial); err != nil {
		return err
	}
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_rts_successor_handoffs WHERE device_channel_id=$1
 AND state IN ('queued','delivered') AND expires_at>clock_timestamp())`, channel).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return ErrConflict
	}
	return nil
}

// Use the same visible head selection as Library. Filter after choosing
// the current revision so an old Wi-Fi revision cannot reappear.
const returnWiFiLibraryHeads = `WITH heads AS (
 SELECT DISTINCT ON (p.profile_identifier) p.id FROM mdm_profiles p
 LEFT JOIN mdm_profile_library_revisions r ON r.profile_id=p.id
 WHERE p.source<>'layer_compiled' AND p.archived_at IS NULL
 AND (r.profile_id IS NOT NULL OR NOT EXISTS (
   SELECT 1 FROM mdm_profile_library_revisions history WHERE history.profile_identifier=p.profile_identifier))
 ORDER BY p.profile_identifier,r.revision DESC NULLS LAST,p.created_at DESC,p.id DESC
 )`

func readReturnWiFiChoices(ctx context.Context, tx pgx.Tx, maximum uint64) ([]ReturnWiFiChoice, error) {
	rows, err := tx.Query(ctx, returnWiFiLibraryHeads+` SELECT p.id,COALESCE(NULLIF(p.display_name,''),'Wi-Fi profile'),p.raw_profile
 FROM heads h JOIN mdm_profiles p ON p.id=h.id WHERE p.archived_at IS NULL AND octet_length(p.raw_profile)>0
 AND p.payload_types=ARRAY['com.apple.wifi.managed']::text[] AND p.raw_sha256=sha256(p.raw_profile)
 AND octet_length(p.raw_profile)<=$1 ORDER BY p.display_name,p.id`, adminapi.MustMDMSettingsLimitsV1().ProfileUploadBytes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var choices []ReturnWiFiChoice
	for uint64(len(choices)) < maximum && rows.Next() {
		var item ReturnWiFiChoice
		var raw []byte
		if err := rows.Scan(&item.ID, &item.Name, &raw); err != nil {
			clear(raw)
			return nil, err
		}
		valid := validReturnWiFi(raw)
		clear(raw)
		if valid {
			choices = append(choices, item)
		}
	}
	rows.Close()
	return choices, rows.Err()
}
