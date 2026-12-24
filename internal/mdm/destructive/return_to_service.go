package destructive

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
)

// WithADEReturnAdmission binds admission to the configured ADE issuer and its
// existing token custody. It enables only the ADE handoff, never profile mode.
func (s *Service) WithADEReturnAdmission(credentials *ade.CredentialPreparation, deviceOrigin string) *Service {
	if s.factory != nil && credentials != nil && credentials.MatchesConfiguration(s.pool, s.factory.InstanceID()) && deviceOrigin != "" {
		s.adeReturnCredentials = credentials
		s.adeEnrollmentURL = deviceOrigin + "/mdm/v1/ade/enroll"
	}
	return s
}

type adeReturnHandoff struct {
	generation, wifiProfile      uuid.UUID
	challenge, certificate, wifi []byte
	certificateExpires           time.Time
	observation                  *validationtarget.OSObservation
}

// admitADEReturn runs after authority, enrolment and confirmation are locked
// and checked. The ADE assignment fence was taken before any target locks.
// The queue will independently re-prove the exact signed predecessor before
// offering this command. The Wi-Fi bytes are inspected here for templates and
// never copied into the queued body.
func (s *Service) admitADEReturn(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, channel string, commandUUID uuid.UUID, rights *int64, r Request, prepared *ade.PreparedCredential) (*adeReturnHandoff, []byte, audit.MDMDestructiveOptions, error) {
	refuseWith := func(err error) (*adeReturnHandoff, []byte, audit.MDMDestructiveOptions, error) {
		return nil, nil, audit.MDMDestructiveOptions{}, err
	}
	target, observation, err := validationtarget.ReadWithOSObservation(ctx, tx, enrolment)
	if err != nil {
		return refuseWith(err)
	}
	intent := r.ReturnToService
	if err := checkReturnTarget(ctx, tx, target, observation, rights, intent.Mode); err != nil {
		return refuseWith(err)
	}
	gated := refuse(iosdestructive.CodeReturnToServiceGated)
	if intent.Mode != ReturnToServiceADE || prepared == nil || !s.adeReturnCredentials.OwnsPrepared(prepared) {
		return refuseWith(gated)
	}
	if err := prepared.CompareResources(ctx, tx); err != nil {
		return refuseWith(ErrUnavailable)
	}
	h, err := s.readADEReturnHandoff(ctx, tx, enrolment, channel, prepared.Facts(), true)
	if err != nil {
		return refuseWith(err)
	}
	h.wifiProfile, h.observation = intent.WiFiProfileID, observation
	var wifi []byte
	err = tx.QueryRow(ctx, `SELECT raw_sha256,raw_profile FROM mdm_profiles WHERE id=$1 AND archived_at IS NULL AND octet_length(raw_profile)>0
 AND payload_types=ARRAY['com.apple.wifi.managed']::text[] AND raw_sha256=sha256(raw_profile) FOR SHARE`, h.wifiProfile).Scan(&h.wifi, &wifi)
	defer clear(wifi)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuseWith(refuse(iosdestructive.CodeReturnToServiceWiFiUnavailable))
	}
	if err != nil {
		return refuseWith(err)
	}
	// Unlike InstallProfile, EraseDevice uses these exact bytes to reconnect
	// after erasure. It has no device-variable expansion step.
	if configvariable.HasXMLMarker(wifi) {
		return refuseWith(refuse(iosdestructive.CodeReturnToServiceWiFiUnavailable))
	}
	// The persisted placeholder is not an Apple command. Even without its
	// handoff row it cannot be interpreted as an ordinary EraseDevice.
	queued, err := plist.Marshal(adeReturnPlaceholder{CommandUUID: commandUUID.String(), OperatorADEReturn: true, PreserveDataPlan: r.PreserveDataPlan, DisallowProximitySetup: r.DisallowProximitySetup})
	if err != nil {
		return refuseWith(ErrUnavailable)
	}
	return h, queued, audit.MDMDestructiveOptions{
		Platform: audit.DestructivePlatformIOS, Command: CommandEraseDevice, ReturnToService: audit.DestructiveReturnToServiceADE,
		PreserveDataPlan: r.PreserveDataPlan, DisallowProximitySetup: r.DisallowProximitySetup,
		ObliterationBehavior: audit.DestructiveNotApplicable, UnlockTokenSource: audit.DestructiveNotApplicable,
	}, nil
}

func checkReturnTarget(ctx context.Context, tx pgx.Tx, target mdmschema.Target, observation *validationtarget.OSObservation, rights *int64, mode string) error {
	if err := iosdestructive.CheckReturnToServiceTarget(target, rights); err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if iosdestructive.ClassifyOSFact(observation, now) != iosdestructive.OSFactFresh {
		return refuse(iosdestructive.CodeReturnToServiceOSUnproven)
	}
	if mode == ReturnToServiceADE && !target.ADE {
		return refuse(iosdestructive.CodeReturnToServiceADERequired)
	}
	return nil
}

// Match the active bridge, its observed authentication generation and its
// current issued identity to the same unattended profile as the signed queue.
const adeReturnPredecessor = `WITH interactive_profiles AS (
 SELECT profile_uuid FROM mdm_ade_sign_in_policies WHERE server_id=$3
 ) SELECT d.authentication_generation,b.challenge_sha256,b.current_certificate_sha256,i.expires_at,p.serial_number,p.intended_profile_uuid
 FROM mdm_devices d JOIN mdm_enrolments e USING(device_channel_id)
 JOIN mdm_ade_enrolment_bridges b ON b.device_channel_id=d.device_channel_id AND b.actual_enrolment_id=e.id
 JOIN mdm_ade_bridge_authentications a ON a.challenge_sha256=b.challenge_sha256 AND a.device_channel_id=d.device_channel_id AND a.authentication_generation=d.authentication_generation
 JOIN mdm_certificate_auth_associations ca ON ca.device_channel_id=d.device_channel_id AND ca.certificate_sha256=b.current_certificate_sha256
 JOIN mdm_scep_identities i ON i.certificate_sha256=ca.certificate_sha256 AND i.device_channel_id=d.device_channel_id
 JOIN mdm_ade_profile_provenance p ON p.challenge_sha256=b.challenge_sha256 AND p.claimed_udid=d.device_channel_id AND p.serial_number=d.serial_number
 JOIN mdm_ade_profiles ap ON ap.server_id=p.server_id AND ap.profile_uuid=p.intended_profile_uuid
 WHERE e.id=$1 AND d.device_channel_id=$2 AND e.normalised_id=d.device_channel_id AND e.user_channel_id IS NULL
 AND b.state='active' AND i.revoked_at IS NULL AND p.server_id=$3 AND ap.retired_at IS NULL AND ap.definition->>'url'=$4
 AND ap.platform=CASE d.model_family WHEN 'iPhone' THEN 'ios' WHEN 'iPad' THEN 'ipados' END
 AND ap.definition @> '{"is_mandatory":true,"is_supervised":true}'::jsonb
 AND NOT (ap.definition ?| ARRAY['configuration_web_url','is_multi_user','is_return_to_service'])
 AND NOT EXISTS(SELECT 1 FROM interactive_profiles s WHERE s.profile_uuid=p.intended_profile_uuid)`

// The same provenance and assignment predicate serves admission (with the
// existing authority fence) and readback (one read-only snapshot).
func (s *Service) readADEReturnHandoff(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, channel string, facts ade.CredentialFacts, admission bool) (*adeReturnHandoff, error) {
	var serial, profile string
	h := &adeReturnHandoff{}
	gated := refuse(iosdestructive.CodeReturnToServiceGated)
	var row pgx.Row
	readAssignment := adesync.ObserveBridgeAssignment
	if admission {
		row = tx.QueryRow(ctx, adeReturnPredecessor+` FOR SHARE OF ap`, enrolment, channel, facts.ServerID, s.adeEnrollmentURL)
		readAssignment = adesync.ReadBridgeAssignmentHeld
	} else {
		row = tx.QueryRow(ctx, adeReturnPredecessor+``, enrolment, channel, facts.ServerID, s.adeEnrollmentURL)
	}
	err := row.Scan(&h.generation, &h.challenge, &h.certificate, &h.certificateExpires, &serial, &profile)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, gated
	}
	if err != nil {
		return nil, err
	}
	assignment, err := readAssignment(ctx, tx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, serial, profile)
	if errors.Is(err, adesync.ErrBridgeAssignmentUnproven) || err == nil && assignment.MigrationDeadline != nil && !assignment.MigrationProfileHolds {
		return nil, gated
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	return h, nil
}

func recheckADEReturnEvidence(ctx context.Context, tx pgx.Tx, prepared *ade.PreparedCredential, observation *validationtarget.OSObservation, certificateExpires time.Time) error {
	if err := prepared.CompareHeldResources(ctx, tx); err != nil {
		return ErrUnavailable
	}
	return checkADEReturnCurrentness(ctx, tx, prepared.Facts().ExpiresAt, observation, certificateExpires)
}

func checkADEReturnCurrentness(ctx context.Context, tx pgx.Tx, credentialExpires time.Time, observation *validationtarget.OSObservation, certificateExpires time.Time) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if iosdestructive.ClassifyOSFact(observation, now) != iosdestructive.OSFactFresh {
		return errors.Join(ErrIneligible, refuse(iosdestructive.CodeReturnToServiceOSUnproven))
	}
	if !now.Before(certificateExpires) || !now.Before(credentialExpires) {
		return errors.Join(ErrIneligible, refuse(iosdestructive.CodeReturnToServiceGated))
	}
	return nil
}

func (h *adeReturnHandoff) insert(ctx context.Context, tx pgx.Tx, command, enrolment uuid.UUID, channel string, actor, sessionID uuid.UUID, agentUse uuid.NullUUID, now time.Time) error {
	// Expired handoffs no longer occupy the channel. Retain the terminal row
	// so a delayed poll can never mistake its old command for ordinary erase.
	if _, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs SET state='expired',terminal_at=$2
 WHERE device_channel_id=$1 AND state IN ('queued','delivered') AND expires_at<=$2`, channel, now); err != nil {
		return err
	}
	approval := uuid.NullUUID{UUID: sessionID, Valid: sessionID != uuid.Nil}
	tag, err := tx.Exec(ctx, `INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,
 predecessor_authentication_generation,predecessor_certificate_sha256,predecessor_ade_challenge_sha256,wifi_profile_id,wifi_profile_sha256,
 approved_by,approved_session_id,approved_agent_use_id,created_at,expires_at)
 VALUES($1,$2,'ade',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
 ON CONFLICT (device_channel_id) WHERE state IN ('queued','delivered') DO NOTHING`, uuid.New(), command, enrolment, channel, h.generation, h.certificate, h.challenge, h.wifiProfile, h.wifi, actor, approval, agentUse, now, now.Add(mdmcommand.DefaultCommandTTL))
	if err == nil && tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return err
}

type adeReturnPlaceholder struct {
	CommandUUID            string
	OperatorADEReturn      bool
	PreserveDataPlan       bool
	DisallowProximitySetup bool
}

// materialiseADEReturn is called only by the signed queue's secret delivery
// path, under its ADE authority guard and savepoint. This write binds later
// signed successor check-ins to the command actually offered to the device.
func materialiseADEReturn(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery, commandUUID uuid.UUID) ([]byte, error) {
	var id uuid.UUID
	var queued, wifi []byte
	err := tx.QueryRow(ctx, `SELECT h.id,c.raw_payload,p.raw_profile FROM mdm_rts_successor_handoffs h
 JOIN mdm_commands c ON c.id=h.command_id AND c.command_uuid=$2 AND c.request_type='EraseDevice'
 JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=h.predecessor_enrolment_id
 JOIN mdm_profiles p ON p.id=h.wifi_profile_id AND p.raw_sha256=h.wifi_profile_sha256 AND p.raw_sha256=sha256(p.raw_profile)
 WHERE h.mode='ade' AND h.state IN ('queued','delivered') AND h.expires_at>clock_timestamp() AND h.successor_challenge_sha256 IS NULL
 AND h.command_id=$1 AND q.id=$3 AND q.enrolment_id=$4 AND p.archived_at IS NULL AND p.payload_types=ARRAY['com.apple.wifi.managed']::text[]
 FOR UPDATE OF h FOR SHARE OF p`, d.CommandID, d.CommandUUID, d.QueueID, d.EnrolmentID).Scan(&id, &queued, &wifi)
	defer clear(wifi)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, errMaterialiseUnavailable
	}
	// An older queued handoff is not an exemption from the template veto.
	if len(wifi) == 0 || configvariable.HasXMLMarker(wifi) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	var placeholder adeReturnPlaceholder
	if plist.Unmarshal(queued, &placeholder) != nil || placeholder.CommandUUID != d.CommandUUID || !placeholder.OperatorADEReturn {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	target, _, err := validationtarget.ReadWithOSObservation(ctx, tx, d.EnrolmentID)
	if err != nil {
		return nil, errMaterialiseUnavailable
	}
	material, err := iosdestructive.MaterialiseADEReturn(target, commandUUID, placeholder.PreserveDataPlan, placeholder.DisallowProximitySetup, wifi)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	defer material.Destroy()
	tag, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs SET state='delivered',delivered_at=COALESCE(delivered_at,clock_timestamp())
 WHERE id=$1 AND state IN ('queued','delivered') AND expires_at>clock_timestamp()`, id)
	if err != nil {
		return nil, errMaterialiseUnavailable
	}
	if tag.RowsAffected() != 1 {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	return material.Bytes(), nil
}
