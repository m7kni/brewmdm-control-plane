package destructive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/micromdm/plist"
)

type profileReturnRuntime struct {
	issuer  *enrolmentlife.Service
	manager *brewcrypto.InstanceDEKManager
}

// BindProfileReturn shares the configured lifecycle issuer and the existing
// profile dispatch custody between the Owner route and signed queue.
func (s *Service) BindProfileReturn(m *Materialiser, issuer *enrolmentlife.Service, manager *brewcrypto.InstanceDEKManager) error {
	if s == nil || m == nil || m.pool != s.pool || issuer == nil || manager == nil {
		return ErrUnavailable
	}
	s.profileReturn = profileReturnRuntime{issuer, manager}
	m.profileManager = manager
	return nil
}

func profileIssueRequest(actor, session uuid.UUID, digest, fingerprint [32]byte) enrolmentlife.IssueRequest {
	return enrolmentlife.IssueRequest{OwnerUserID: actor, SessionID: session, Platform: enrol.PlatformIOS, IdempotencyDigest: sha256.Sum256(append([]byte("brewmdm.profile-return/v1:"), digest[:]...)), RequestFingerprint: fingerprint}
}

func requireProfileIssuer(ctx context.Context, tx pgx.Tx, issue enrolmentlife.IssueRequest) error {
	_, err := enrolmentlife.RequireReturnIssuer(ctx, tx, issue)
	if errors.Is(err, enrolmentlife.ErrForbidden) {
		return ErrForbidden
	}
	return err
}

type profileReturnHandoff struct {
	adeReturnHandoff
	binding brewcrypto.MDMProfileDispatchBinding
	channel string
	receipt enrolmentlife.IssueReceipt
	sealed  brewcrypto.SealedFileVaultSecret
}

type profileReturnPlaceholder struct {
	CommandUUID                              string
	OperatorProfileReturn                    bool
	PreserveDataPlan, DisallowProximitySetup bool
}

// Require one current certificate association and, for an ADE predecessor,
// the exact bridge and authentication epoch. Never choose among candidates.
const profilePredecessor = `SELECT d.authentication_generation,i.certificate_sha256,i.expires_at,b.challenge_sha256
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 JOIN mdm_certificate_auth_associations a ON a.device_channel_id=d.device_channel_id
 JOIN mdm_scep_identities i ON i.certificate_sha256=a.certificate_sha256 AND i.device_channel_id=d.device_channel_id
 JOIN mdm_issued_profile_identities p ON p.certificate_sha256=i.certificate_sha256
 LEFT JOIN mdm_ade_enrolment_bridges b ON b.device_channel_id=d.device_channel_id AND b.state='active'
 WHERE e.id=$1 AND d.device_channel_id=$2 AND e.enabled AND NOT e.checked_out AND e.normalised_id=d.device_channel_id AND e.user_channel_id IS NULL
 AND d.serial_number<>'' AND NOT EXISTS(SELECT 1 FROM mdm_devices other JOIN mdm_enrolments active USING(device_channel_id)
 WHERE other.device_channel_id<>d.device_channel_id AND active.enabled AND NOT active.checked_out
 AND lower(other.serial_number COLLATE "C")=lower(d.serial_number COLLATE "C"))
 AND i.revoked_at IS NULL AND i.expires_at>clock_timestamp() AND i.certificate_sha256=sha256(i.certificate_der)
 AND NOT EXISTS(SELECT 1 FROM mdm_certificate_auth_associations x WHERE x.device_channel_id=d.device_channel_id AND x.certificate_sha256<>i.certificate_sha256)
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=p.challenge_sha256)
 AND ((NOT e.ade AND b.challenge_sha256 IS NULL AND NOT EXISTS(SELECT 1 FROM mdm_ade_profile_provenance WHERE challenge_sha256=p.challenge_sha256))
 OR (e.ade AND b.actual_enrolment_id=e.id AND b.current_certificate_sha256=i.certificate_sha256 AND b.challenge_sha256=p.challenge_sha256
 AND EXISTS(SELECT 1 FROM mdm_ade_bridge_authentications ba WHERE ba.challenge_sha256=b.challenge_sha256 AND ba.device_channel_id=d.device_channel_id AND ba.authentication_generation=d.authentication_generation)))`

func (s *Service) admitProfileReturn(ctx context.Context, tx pgx.Tx, id uuid.UUID, channel string, command, queue, wire uuid.UUID, rights *int64, r Request, issue enrolmentlife.IssueRequest, push *enrol.PreparedADEPushInputs) (*profileReturnHandoff, []byte, audit.MDMDestructiveOptions, error) {
	var empty audit.MDMDestructiveOptions
	target, obs, err := validationtarget.ReadWithOSObservation(ctx, tx, id)
	if err != nil {
		return nil, nil, empty, err
	}
	if err = checkReturnTarget(ctx, tx, target, obs, rights, ReturnToServiceProfile); err != nil {
		return nil, nil, empty, err
	}
	h := &profileReturnHandoff{binding: brewcrypto.MDMProfileDispatchBinding{Queue: queue, Command: command, Enrolment: id, Attempt: 1}, channel: channel}
	h.wifiProfile, h.observation = r.ReturnToService.WiFiProfileID, obs
	if err = tx.QueryRow(ctx, profilePredecessor, id, channel).Scan(&h.generation, &h.certificate, &h.certificateExpires, &h.challenge); errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, empty, refuse(iosdestructive.CodeReturnToServiceGated)
	} else if err != nil {
		return nil, nil, empty, err
	}
	var wifi []byte
	err = tx.QueryRow(ctx, `SELECT raw_sha256,raw_profile FROM mdm_profiles WHERE id=$1 AND archived_at IS NULL AND payload_types=ARRAY['com.apple.wifi.managed']::text[] AND raw_sha256=sha256(raw_profile) FOR SHARE`, h.wifiProfile).Scan(&h.wifi, &wifi)
	defer clear(wifi)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !validReturnWiFi(wifi) {
		return nil, nil, empty, refuse(iosdestructive.CodeReturnToServiceWiFiUnavailable)
	}
	if err != nil {
		return nil, nil, empty, err
	}
	issued, err := s.profileReturn.issuer.IssueReturnTx(ctx, tx, issue, push)
	if err != nil {
		return nil, nil, empty, ErrUnavailable
	}
	defer clear(issued.Profile)
	h.receipt = issued.Receipt
	// Profile mode offers the sealed payload once. The queue will not re-open
	// it for an in-flight re-offer, even after a lost response.
	h.sealed, err = s.profileReturn.manager.SealMDMProfileDispatchInTx(ctx, tx, h.binding, issued.Profile)
	if err != nil {
		return nil, nil, empty, ErrUnavailable
	}
	queued, err := plist.Marshal(profileReturnPlaceholder{wire.String(), true, r.PreserveDataPlan, r.DisallowProximitySetup})
	return h, queued, audit.MDMDestructiveOptions{Platform: audit.DestructivePlatformIOS, Command: CommandEraseDevice, ReturnToService: audit.DestructiveReturnToServiceProfile, PreserveDataPlan: r.PreserveDataPlan, DisallowProximitySetup: r.DisallowProximitySetup, ObliterationBehavior: audit.DestructiveNotApplicable, UnlockTokenSource: audit.DestructiveNotApplicable}, err
}

func (h *profileReturnHandoff) insert(ctx context.Context, tx pgx.Tx, actor, session uuid.UUID, use uuid.NullUUID, now time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs SET state='expired',terminal_at=$2 WHERE device_channel_id=$1 AND state IN ('queued','delivered') AND expires_at<=$2`, h.channel, now); err != nil {
		return err
	}
	b := h.binding
	tag, err := tx.Exec(ctx, `INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,predecessor_authentication_generation,predecessor_certificate_sha256,predecessor_ade_challenge_sha256,wifi_profile_id,wifi_profile_sha256,approved_by,approved_session_id,approved_agent_use_id,created_at,expires_at,profile_issuance_id,successor_rights_mask)
 VALUES($1,$2,'profile',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
 ON CONFLICT (device_channel_id) WHERE state IN ('queued','delivered') DO NOTHING`, uuid.New(), b.Command, b.Enrolment, h.channel, h.generation, h.certificate, h.challenge, h.wifiProfile, h.wifi, actor, uuid.NullUUID{UUID: session, Valid: session != uuid.Nil}, use, now, h.receipt.ExpiresAt, h.receipt.IssuanceID, h.receipt.AccessRights)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	sealed := h.sealed
	_, err = tx.Exec(ctx, `INSERT INTO mdm_sealed_command_bodies(queue_id,command_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,$3,$4,$5,$6,$7)`, b.Queue, b.Command, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	return err
}

func (m *Materialiser) materialiseProfileReturn(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery, wire uuid.UUID) ([]byte, error) {
	var sealed brewcrypto.SealedFileVaultSecret
	var wifi, queued, digest []byte
	var rights int64
	err := tx.QueryRow(ctx, `SELECT c.raw_payload,p.raw_profile,r.profile_sha256,a.rights_mask,s.dek_generation,s.aad_version,s.nonce,s.ciphertext,s.tag
 FROM mdm_rts_successor_handoffs h JOIN mdm_commands c ON c.id=h.command_id AND c.command_uuid=$2 AND c.request_type='EraseDevice'
 JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=h.predecessor_enrolment_id
 JOIN mdm_sealed_command_bodies s ON s.command_id=c.id AND s.queue_id=q.id
 JOIN mdm_devices device ON device.device_channel_id=h.device_channel_id AND device.authentication_generation=h.predecessor_authentication_generation
 JOIN mdm_issued_access_rights a ON a.enrolment_id=q.enrolment_id
 JOIN mdm_profiles p ON p.id=h.wifi_profile_id AND p.raw_sha256=h.wifi_profile_sha256 AND sha256(p.raw_profile)=p.raw_sha256
 JOIN mdm_profile_issuance_receipts r ON r.id=h.profile_issuance_id AND r.access_rights=h.successor_rights_mask
 JOIN mdm_scep_challenges sc ON sc.digest=r.challenge_sha256 AND sc.consumed_at IS NULL
 WHERE h.command_id=$1 AND q.id=$3 AND q.enrolment_id=$4 AND h.predecessor_certificate_sha256=$5 AND h.mode='profile' AND h.state='queued'
 AND NOT h.preserve_apps AND NOT h.retry_enrollment AND p.archived_at IS NULL AND p.payload_types=ARRAY['com.apple.wifi.managed']::text[]
 AND clock_timestamp()<least(h.expires_at,r.expires_at,c.expires_at,sc.expires_at)
 AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow WHERE handoff_id=h.id)
 FOR UPDATE OF h FOR SHARE OF p,sc`, d.CommandID, d.CommandUUID, d.QueueID, d.EnrolmentID, d.ProfileReturnSigner()).Scan(&queued, &wifi, &digest, &rights, &sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	defer clear(wifi)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, errMaterialiseUnavailable
	}
	var placeholder profileReturnPlaceholder
	if plist.Unmarshal(queued, &placeholder) != nil || placeholder.CommandUUID != d.CommandUUID || !placeholder.OperatorProfileReturn || !validReturnWiFi(wifi) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	target, obs, err := validationtarget.ReadWithOSObservation(ctx, tx, d.EnrolmentID)
	if err != nil {
		return nil, errMaterialiseUnavailable
	}
	if checkReturnTarget(ctx, tx, target, obs, &rights, ReturnToServiceProfile) != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	profile, err := m.profileManager.OpenMDMProfileDispatchInTx(ctx, tx, brewcrypto.MDMProfileDispatchBinding{Queue: d.QueueID, Command: d.CommandID, Enrolment: d.EnrolmentID, Attempt: 1}, sealed)
	defer clear(profile)
	hash := sha256.Sum256(profile)
	if err != nil || !bytes.Equal(hash[:], digest) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	material, err := iosdestructive.MaterialiseProfileReturn(target, wire, placeholder.PreserveDataPlan, placeholder.DisallowProximitySetup, wifi, profile)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	defer material.Destroy()
	tag, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs h SET state='delivered',delivered_at=clock_timestamp(),successor_challenge_sha256=r.challenge_sha256 FROM mdm_profile_issuance_receipts r WHERE h.command_id=$1 AND r.id=h.profile_issuance_id AND h.state='queued' AND clock_timestamp()<least(r.expires_at,h.expires_at)`, d.CommandID)
	if err != nil {
		return nil, errMaterialiseUnavailable
	}
	if tag.RowsAffected() != 1 {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	return material.Bytes(), nil
}
