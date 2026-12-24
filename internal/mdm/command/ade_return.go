package command

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
)

// Local deadline for the one re-selection with custody, not a protocol TTL.
const returnPreparationTimeout = 30 * time.Second

var errReturnNeedsFence = errors.New("return requires ADE assignment fence")

type adeReturnAuthority struct {
	core          *adebridge.BridgeCore
	credentials   *ade.CredentialPreparation
	enrollmentURL string
}

// WithADEReturnAuthority binds delivery to the same credential preparation,
// issuer and bridge as authenticated enrolment. It grants no erase authority.
func (queue *PostgresQueue) WithADEReturnAuthority(core *adebridge.BridgeCore, credentials *ade.CredentialPreparation, origin string) *PostgresQueue {
	queue.returnAuthority = adeReturnAuthority{}
	if core != nil && credentials != nil && core.MatchesPool(queue.pool) && core.MatchesPreparation(credentials) && origin != "" {
		queue.returnAuthority = adeReturnAuthority{core, credentials, origin + "/mdm/v1/ade/enroll"}
	}
	return queue
}

// adeReturnPoll belongs to one signed poll. A definitive preparation refusal
// applies only to the queue entry discovered before rollback, never a new head.
type adeReturnPoll struct {
	prepared   *ade.PreparedCredential
	discovered uuid.UUID
	expired    *ade.CredentialFacts
}

// Snapshot the generation before preparation. On authenticated expiry, read
// the exact expiry for that generation through existing diagnostic custody.
// A renewal during either read cannot supply a verdict for the new token.
func (queue *PostgresQueue) prepareReturnPoll(ctx context.Context, poll *adeReturnPoll) error {
	credentials := queue.returnAuthority.credentials
	custody, err := ade.NewPreparedTokenCustody(queue.pool, credentials)
	if err != nil {
		return errReturnToServiceDelivery
	}
	coordinates, err := custody.Coordinates(ctx)
	if err != nil {
		return errReturnToServiceDelivery
	}
	prepared, err := credentials.Prepare(ctx)
	if err == nil {
		poll.prepared = prepared
		return nil
	}
	var joined interface{ Unwrap() []error }
	var failure *ade.ADEError
	if errors.As(err, &joined) || !errors.As(err, &failure) || failure == nil || failure.Operation != "credential-load" || failure.Code != "credential-expired" {
		return errReturnToServiceDelivery
	}
	account, expiry, err := custody.AccountMetadata(ctx, coordinates)
	if err != nil {
		return errReturnToServiceDelivery
	}
	poll.expired = &ade.CredentialFacts{Reference: coordinates.Reference, Version: coordinates.Version, ServerID: account.ServerUUID, ExpiresAt: expiry}
	return nil
}

type adeReturnGuard struct {
	authority adeReturnAuthority
	prepared  *ade.PreparedCredential
	signer    *connectSigner
	delivery  SecretDelivery
	wifi      [sha256.Size]byte
	profile   *[sha256.Size]byte
}

// Profile returns keep their existing materialiser. For ADE, a selected row
// is only a discovery hint until we have restarted with the sync-state fence
// ahead of all channel locks. Never open custody inside a queue transaction.
func (queue *PostgresQueue) guardReturn(ctx context.Context, tx pgx.Tx, signer *connectSigner, d SecretDelivery, poll *adeReturnPoll) (*adeReturnGuard, error) {
	var mode string
	if err := tx.QueryRow(ctx, `SELECT mode FROM mdm_rts_successor_handoffs WHERE command_id=$1`, d.CommandID).Scan(&mode); err != nil {
		return nil, errReturnToServiceDelivery
	}
	if mode == "profile" {
		if !queue.requireIssuedIdentity {
			return nil, nil
		}
		if signer == nil || signer.channel.Type != "device" || signer.channel.NormalisedID != signer.channel.DeviceChannelID {
			return nil, ErrSecretUnavailable
		}
		g := &adeReturnGuard{signer: signer, delivery: d}
		if err := g.checkProfileReturn(ctx, tx, "queued"); err != nil {
			return nil, err
		}
		return g, nil
	}
	if mode != "ade" || signer == nil || signer.channel.Type != "device" || signer.channel.NormalisedID != signer.channel.DeviceChannelID || queue.returnAuthority.credentials == nil || !queue.requireIssuedIdentity {
		return nil, ErrSecretUnavailable
	}
	if expired := poll.expired; expired != nil {
		if poll.discovered != d.QueueID {
			return nil, errReturnToServiceDelivery
		}
		// Keep the active credential stable through the park. Never wait on
		// a renewal that might itself need the target locks we already hold.
		var now time.Time
		err := tx.QueryRow(ctx, `SELECT clock_timestamp() FROM mdm_instance_credentials
 WHERE credential_kind='ade-token' AND secret_reference=$1 AND secret_version_locator=$2
 AND server_uuid=$3 AND expires_at=$4 FOR SHARE NOWAIT`, expired.Reference, expired.Version, expired.ServerID, expired.ExpiresAt.UTC().Truncate(time.Microsecond)).Scan(&now)
		if err != nil || now.Before(expired.ExpiresAt) {
			return nil, errReturnToServiceDelivery
		}
		return nil, ErrSecretUnavailable
	}
	prepared := poll.prepared
	if prepared == nil {
		poll.discovered = d.QueueID
		return nil, errReturnNeedsFence
	}
	if !queue.returnAuthority.credentials.OwnsPrepared(prepared) || prepared.CompareResources(ctx, tx) != nil {
		return nil, errReturnToServiceDelivery
	}
	g := &adeReturnGuard{authority: queue.returnAuthority, prepared: prepared, signer: signer, delivery: d}
	digest, err := g.current(ctx, tx)
	if err != nil {
		return nil, err
	}
	g.wifi = digest
	return g, nil
}

// The materialiser owns approval and construction of the response. This
// separate queue check binds that response to the signed predecessor and the
// currently assigned unattended profile, even on an in-flight re-offer.
func (g *adeReturnGuard) current(ctx context.Context, tx pgx.Tx) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	facts := g.prepared.Facts()
	channel := g.signer.channel.DeviceChannelID
	var serial, profile string
	var digest []byte
	var rights int64
	var expires time.Time
	err := tx.QueryRow(ctx, `SELECT p.serial_number,p.intended_profile_uuid,h.wifi_profile_sha256,r.rights_mask,LEAST(c.expires_at,h.expires_at)
 FROM mdm_rts_successor_handoffs h
 JOIN mdm_commands c ON c.id=h.command_id AND c.command_uuid=$2 AND c.request_type='EraseDevice'
 JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.id=$3 AND q.enrolment_id=h.predecessor_enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=h.device_channel_id AND d.authentication_generation=h.predecessor_authentication_generation
 JOIN mdm_enrolments e ON e.id=h.predecessor_enrolment_id AND e.device_channel_id=d.device_channel_id
 JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 JOIN mdm_ade_enrolment_bridges b ON b.challenge_sha256=h.predecessor_ade_challenge_sha256
  AND b.device_channel_id=d.device_channel_id AND b.actual_enrolment_id=e.id AND b.current_certificate_sha256=h.predecessor_certificate_sha256
 JOIN mdm_ade_bridge_authentications a ON a.challenge_sha256=b.challenge_sha256 AND a.device_channel_id=d.device_channel_id AND a.authentication_generation=d.authentication_generation
 JOIN mdm_ade_profile_provenance p ON p.challenge_sha256=b.challenge_sha256 AND p.claimed_udid=d.device_channel_id AND p.serial_number=d.serial_number
 JOIN mdm_ade_profiles ap ON ap.server_id=p.server_id AND ap.profile_uuid=p.intended_profile_uuid
 JOIN mdm_profiles wifi ON wifi.id=h.wifi_profile_id AND wifi.raw_sha256=h.wifi_profile_sha256 AND sha256(wifi.raw_profile)=h.wifi_profile_sha256
  AND wifi.payload_types=ARRAY['com.apple.wifi.managed']::text[]
 WHERE h.command_id=$1 AND h.mode='ade' AND h.state IN ('queued','delivered') AND h.created_at<=clock_timestamp()
 AND h.successor_challenge_sha256 IS NULL AND NOT h.preserve_apps AND NOT h.retry_enrollment
 AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow x WHERE x.handoff_id=h.id)
 AND e.id=$4 AND d.device_channel_id=$5 AND h.predecessor_certificate_sha256=$6
 AND e.enabled AND NOT e.checked_out AND e.ade AND e.supervised AND NOT d.shared_ipad AND b.state='active'
 AND p.server_id=$7 AND ap.retired_at IS NULL AND ap.definition->>'url'=$8
 AND ap.platform=CASE d.model_family WHEN 'iPhone' THEN 'ios' WHEN 'iPad' THEN 'ipados' END
 AND ap.definition @> '{"is_mandatory":true,"is_supervised":true}'::jsonb
 AND NOT (ap.definition ?| ARRAY['configuration_web_url','is_multi_user','is_return_to_service'])
 AND NOT EXISTS(SELECT 1 FROM mdm_ade_sign_in_policies s WHERE s.server_id=p.server_id AND s.profile_uuid=p.intended_profile_uuid)
 FOR UPDATE OF h FOR SHARE OF ap`, g.delivery.CommandID, g.delivery.CommandUUID, g.delivery.QueueID, g.delivery.EnrolmentID, channel, g.signer.digest[:], facts.ServerID, g.authority.enrollmentURL).Scan(&serial, &profile, &digest, &rights, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrSecretUnavailable
	}
	if err != nil || len(digest) != sha256.Size {
		return zero, errReturnToServiceDelivery
	}
	assignment, err := adesync.ReadBridgeAssignmentHeld(ctx, tx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, serial, profile)
	if errors.Is(err, adesync.ErrBridgeAssignmentUnproven) {
		return zero, ErrSecretUnavailable
	} else if err != nil {
		return zero, errReturnToServiceDelivery
	}
	// Match the successor issuer: a migration deadline requires a profile
	// that holds Setup Assistant, even when the assignment UUID is unchanged.
	if assignment.MigrationDeadline != nil && !assignment.MigrationProfileHolds {
		return zero, ErrSecretUnavailable
	}
	target, observation, err := validationtarget.ReadWithOSObservation(ctx, tx, g.delivery.EnrolmentID)
	if err != nil {
		return zero, errReturnToServiceDelivery
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return zero, errReturnToServiceDelivery
	}
	if !now.Before(expires) || !now.Before(facts.ExpiresAt) || !target.ADE || iosdestructive.CheckReturnToServiceTarget(target, &rights) != nil || iosdestructive.ClassifyOSFact(observation, now) != iosdestructive.OSFactFresh {
		return zero, ErrSecretUnavailable
	}
	return [sha256.Size]byte(digest), nil
}

func (g *adeReturnGuard) checkProfileReturn(ctx context.Context, tx pgx.Tx, state string) error {
	var wifi, profile []byte
	err := tx.QueryRow(ctx, `SELECT h.wifi_profile_sha256,r.profile_sha256 FROM mdm_rts_successor_handoffs h
 JOIN mdm_profile_issuance_receipts r ON r.id=h.profile_issuance_id
 JOIN mdm_devices d ON d.device_channel_id=h.device_channel_id AND d.authentication_generation=h.predecessor_authentication_generation
 JOIN mdm_enrolments e ON e.id=h.predecessor_enrolment_id AND e.device_channel_id=d.device_channel_id
 WHERE h.command_id=$1 AND h.predecessor_enrolment_id=$2 AND h.device_channel_id=$3 AND h.predecessor_certificate_sha256=$4
 AND h.state=$5 AND h.mode='profile' AND NOT h.retry_enrollment AND NOT h.preserve_apps
 AND h.created_at<=clock_timestamp() AND clock_timestamp()<least(r.expires_at,h.expires_at)
 AND e.enabled AND NOT e.checked_out AND e.supervised AND NOT d.shared_ipad AND e.ade=(h.predecessor_ade_challenge_sha256 IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM mdm_certificate_auth_associations x WHERE x.device_channel_id=d.device_channel_id AND x.certificate_sha256<>$4)
 AND (h.predecessor_ade_challenge_sha256 IS NULL OR EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges b WHERE b.challenge_sha256=h.predecessor_ade_challenge_sha256 AND b.state='active' AND b.current_certificate_sha256=$4 AND b.actual_enrolment_id=e.id))
 AND (h.state='queued' OR h.successor_challenge_sha256=r.challenge_sha256) FOR UPDATE OF h`, g.delivery.CommandID, g.delivery.EnrolmentID, g.signer.channel.DeviceChannelID, g.signer.digest[:], state).Scan(&wifi, &profile)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSecretUnavailable
	}
	if err != nil || len(wifi) != sha256.Size || len(profile) != sha256.Size {
		return errReturnToServiceDelivery
	}
	if g.profile != nil && (*g.profile != [32]byte(profile) || g.wifi != [32]byte(wifi)) {
		return errReturnToServiceDelivery
	}
	g.wifi = [32]byte(wifi)
	digest := [32]byte(profile)
	g.profile = &digest
	return nil
}

func (g *adeReturnGuard) confirm(ctx context.Context, tx pgx.Tx) error {
	if g.profile != nil {
		return g.checkProfileReturn(ctx, tx, "delivered")
	}
	if g.authority.core.RecheckActive(ctx, tx, g.signer.digest, g.signer.channel.DeviceChannelID) != nil || g.prepared.CompareHeldResources(ctx, tx) != nil {
		return errReturnToServiceDelivery
	}
	digest, err := g.current(ctx, tx)
	if err != nil || digest != g.wifi {
		return errReturnToServiceDelivery
	}
	return nil
}
