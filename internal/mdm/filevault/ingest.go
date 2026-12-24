package filevault

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/cms"
)

// IngestInput is bound to a locked, server-issued command result. Callers must
// pass it only after authenticating the device and looking up that queue row.
type IngestInput struct {
	DeviceChannelID string
	EnrolmentID     uuid.UUID
	CommandID       uuid.UUID
	RequestType     string
	Status          string
	InFlight        bool
	UserChannel     bool
	Secret          SecretResult
	ReceivedAt      time.Time
	// Witness is the authentication generation the verified Connect path froze
	// under its locked signer and in-flight queue proof, or nil. No field of the
	// device's result contributes to it. It changes nothing about acceptance;
	// it decides only the reveal provenance stamps.
	Witness *mdmboundary.AuthenticationWitness
}

// witnessGeneration is the live authentication generation this result may
// stamp, or NULL: a signed, in-flight, Acknowledged result on the device
// channel whose witness names exactly the report's channel and enrolment.
func witnessGeneration(input IngestInput) pgtype.UUID {
	witness := input.Witness
	if witness == nil || input.Status != "Acknowledged" || !input.InFlight || input.UserChannel ||
		(input.RequestType != "SecurityInfo" && input.RequestType != "RotateFileVaultKey") ||
		witness.DeviceChannelID != input.DeviceChannelID || !witness.EnrolmentID.Valid ||
		uuid.UUID(witness.EnrolmentID.Bytes) != input.EnrolmentID || input.EnrolmentID == uuid.Nil ||
		!witness.Generation.Valid || uuid.UUID(witness.Generation.Bytes) == uuid.Nil {
		return pgtype.UUID{}
	}
	return witness.Generation
}

type IngestService struct {
	keys    *EscrowKeyService
	enabled bool
}

func NewIngestService(manager *brewcrypto.InstanceDEKManager, enabled bool) (*IngestService, error) {
	if manager == nil {
		return nil, errors.New("FileVault custody is unavailable")
	}
	keys, err := NewEscrowKeyService(manager)
	if err != nil {
		return nil, err
	}
	return &IngestService{keys: keys, enabled: enabled}, nil
}

func (service *IngestService) Ingest(ctx context.Context, tx pgx.Tx, input IngestInput) error {
	if service == nil || input.Status != "Acknowledged" || input.UserChannel {
		return nil
	}
	if !service.enabled {
		return nil
	}
	if input.RequestType != "SecurityInfo" && input.RequestType != "RotateFileVaultKey" && !input.Secret.UnexpectedSecretKey {
		return nil
	}
	if input.DeviceChannelID == "" || input.EnrolmentID == uuid.Nil || input.CommandID == uuid.Nil {
		return errors.New("FileVault command binding is unavailable")
	}
	// The queue holds the target mutation scope. Generic result redaction is
	// independent of this gate: custody needs a persisted Mac device target,
	// not a platform claim from the reply or a reveal provenance witness.
	var macDevice bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_validation_target
 WHERE enrolment_id=$1 AND device_channel_id=$2 AND enabled AND NOT checked_out
   AND channel='device' AND enrolment_type='device' AND platform='macos' AND model_family='Mac')`,
		input.EnrolmentID, input.DeviceChannelID).Scan(&macDevice); err != nil {
		return err
	}
	if !macDevice {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "filevault-prk:"+input.DeviceChannelID); err != nil {
		return err
	}
	if !input.InFlight {
		// A parked/expired rotation can still have changed the device's PRK.
		// Surface the bound late secret without decrypting it or reopening the
		// settled rotation. Ordinary duplicate replies remain inert.
		if input.RequestType != "RotateFileVaultKey" || (!input.Secret.CMSPresent && len(input.Secret.CMS) == 0) {
			return nil
		}
		var settled bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_rotations r JOIN mdm_enrolment_queue q ON q.command_id=r.command_id AND q.enrolment_id=r.enrolment_id WHERE r.command_id=$1 AND r.device_channel_id=$2 AND r.enrolment_id=$3 AND q.state='parked')`, input.CommandID, input.DeviceChannelID, input.EnrolmentID).Scan(&settled); err != nil {
			return err
		}
		if settled {
			return service.anomaly(ctx, tx, input, "unbound_rotate_result")
		}
		return nil
	}
	if input.Secret.UnexpectedSecretKey {
		if err := service.anomaly(ctx, tx, input, "unexpected_secret_key"); err != nil {
			return err
		}
		return service.reject(ctx, tx, input, "unexpected_secret_key")
	}
	var boundReplyKey uuid.UUID
	if input.RequestType == "RotateFileVaultKey" {
		err := tx.QueryRow(ctx, `SELECT reply_key_id FROM mdm_filevault_rotations r
 WHERE command_id=$1 AND device_channel_id=$2 AND enrolment_id=$3
 AND (state IN ('in_flight','queued') OR (state='unknown_outcome' AND EXISTS (
 SELECT FROM mdm_enrolment_queue q WHERE q.command_id=r.command_id AND q.enrolment_id=r.enrolment_id
 AND q.closed_reason='requester-ended' AND q.attempts>0)))`, input.CommandID, input.DeviceChannelID, input.EnrolmentID).Scan(&boundReplyKey)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if boundReplyKey == uuid.Nil {
			if err := service.anomaly(ctx, tx, input, "unbound_rotate_result"); err != nil {
				return err
			}
			return service.reject(ctx, tx, input, "unbound_rotate_result")
		}
		if len(input.Secret.CMS) == 0 && !input.Secret.CMSPresent {
			return service.reject(ctx, tx, input, "malformed_cms")
		}
	} else if len(input.Secret.CMS) == 0 && !input.Secret.CMSPresent {
		return nil
	}
	if input.Secret.EmptyRawCMS {
		return service.reject(ctx, tx, input, "oversize")
	}
	envelope, reason, panicked := cms.ParseEnvelopeWithAlarm(input.Secret.CMS)
	if panicked {
		if err := service.anomaly(ctx, tx, input, "decrypt_panic"); err != nil {
			return err
		}
	}
	if reason != "" {
		return service.reject(ctx, tx, input, reason)
	}
	keyRows, err := tx.Query(ctx, `SELECT id, epoch, certificate_der FROM mdm_filevault_escrow_keys WHERE state IN ('active','decrypt_only') ORDER BY epoch DESC`)
	if err != nil {
		return err
	}
	var recipientID uuid.UUID
	var recipientEpoch int64
	for keyRows.Next() {
		var id uuid.UUID
		var epoch int64
		var der []byte
		if err = keyRows.Scan(&id, &epoch, &der); err != nil {
			break
		}
		cert, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			err = errors.New("stored escrow certificate is invalid")
			break
		}
		if envelope.Matches(*cert) {
			recipientID, recipientEpoch = id, epoch
			break
		}
	}
	if err == nil {
		err = keyRows.Err()
	}
	keyRows.Close()
	if err != nil {
		return err
	}
	if recipientID == uuid.Nil {
		return service.reject(ctx, tx, input, "unknown_recipient")
	}
	if input.RequestType == "RotateFileVaultKey" && recipientID != boundReplyKey {
		return service.reject(ctx, tx, input, "unknown_recipient")
	}
	var prk []byte
	var decryptReason string
	err = service.keys.withPrivateKey(ctx, tx, recipientID, func(key *rsa.PrivateKey) error {
		prk, decryptReason, panicked = envelope.DecryptRecoveryKey(key)
		return nil
	})
	if err != nil {
		return err
	}
	defer clear(prk)
	if panicked {
		if err := service.anomaly(ctx, tx, input, "decrypt_panic"); err != nil {
			return err
		}
	}
	if decryptReason != "" {
		return service.reject(ctx, tx, input, decryptReason)
	}
	var serial *string
	if err := tx.QueryRow(ctx, `SELECT serial_number FROM mdm_devices WHERE device_channel_id=$1`, input.DeviceChannelID).Scan(&serial); err != nil {
		return err
	}
	if serial != nil && (input.Secret.DeviceKeyPresent || input.Secret.DeviceKey != "") && *serial != input.Secret.DeviceKey {
		return service.reject(ctx, tx, input, "device_mismatch")
	}
	digest := sha256.Sum256(input.Secret.CMS)
	// Device locks do not serialize the cross-device digest check. Hold this
	// digest lock through commit so two devices cannot both accept one CMS.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "filevault-cms:"+hex.EncodeToString(digest[:])); err != nil {
		return err
	}
	var replayDevice string
	err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_filevault_prk_escrow WHERE (cms_digest=$1 OR confirmed_cms_digests @> ARRAY[$1::bytea]) AND device_channel_id<>$2 LIMIT 1`, digest[:], input.DeviceChannelID).Scan(&replayDevice)
	if err == nil {
		if err := service.anomaly(ctx, tx, input, "cross_device_replay"); err != nil {
			return err
		}
		return service.reject(ctx, tx, input, "cross_device_replay")
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return service.accept(ctx, tx, input, recipientID, recipientEpoch, digest[:], prk)
}

type prkRow struct {
	id              uuid.UUID
	confirmed       [][]byte
	sourceCommandID uuid.UUID
	generation      int64
	state           string
	digest          []byte
	accepted        time.Time
	sealed          brewcrypto.SealedFileVaultSecret
}

func (service *IngestService) rows(ctx context.Context, tx pgx.Tx, device string) ([]prkRow, error) {
	rows, err := tx.Query(ctx, `SELECT id,source_command_id,prk_generation,state,cms_digest,confirmed_cms_digests,accepted_at,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 ORDER BY prk_generation FOR UPDATE`, device)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []prkRow
	for rows.Next() {
		var row prkRow
		if err := rows.Scan(&row.id, &row.sourceCommandID, &row.generation, &row.state, &row.digest, &row.confirmed, &row.accepted, &row.sealed.DEKGeneration, &row.sealed.AADVersion, &row.sealed.Nonce, &row.sealed.Ciphertext, &row.sealed.Tag); err != nil {
			return nil, err
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

func (service *IngestService) accept(ctx context.Context, tx pgx.Tx, input IngestInput, recipient uuid.UUID, epoch int64, digest, prk []byte) error {
	if input.RequestType == "SecurityInfo" {
		var stale bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_rotations r JOIN mdm_commands c ON c.id=$2 WHERE r.device_channel_id=$1 AND r.state IN ('awaiting_confirmation','unknown_outcome') AND c.created_at<=r.acknowledged_at)`, input.DeviceChannelID, input.CommandID).Scan(&stale)
		if err != nil {
			return err
		}
		if stale {
			return nil
		}
	}
	rows, err := service.rows(ctx, tx, input.DeviceChannelID)
	if err != nil {
		return err
	}
	var current, previous, candidate *prkRow
	var highest int64
	var held int
	for i := range rows {
		row := &rows[i]
		if row.generation > highest {
			highest = row.generation
		}
		switch row.state {
		case "current":
			current = row
		case "previous":
			previous = row
		case "rotation_candidate":
			candidate = row
		case "held":
			held++
		}
	}
	if input.RequestType == "SecurityInfo" && candidate != nil {
		candidatePRK, err := service.keys.manager.OpenMDMFileVaultPRK(ctx, candidate.id.String(), input.DeviceChannelID, candidate.generation, candidate.sealed)
		if err != nil {
			return err
		}
		matchesCandidate := subtle.ConstantTimeCompare(candidatePRK, prk) == 1
		clear(candidatePRK)
		if matchesCandidate {
			return service.completeRotation(ctx, tx, input, current, previous, candidate, held, digest)
		}
		if current != nil {
			old, err := service.keys.manager.OpenMDMFileVaultPRK(ctx, current.id.String(), input.DeviceChannelID, current.generation, current.sealed)
			if err != nil {
				return err
			}
			matchesOld := subtle.ConstantTimeCompare(old, prk) == 1
			clear(old)
			if matchesOld {
				var createdAfter bool
				if err := tx.QueryRow(ctx, `SELECT c.created_at>r.acknowledged_at FROM mdm_filevault_rotations r JOIN mdm_commands c ON c.id=$2 WHERE r.device_channel_id=$1 AND r.state='awaiting_confirmation' AND r.command_id=$3`, input.DeviceChannelID, input.CommandID, candidate.sourceCommandID).Scan(&createdAfter); err != nil {
					return err
				}
				if !createdAfter {
					return service.status(ctx, tx, input, "rotation_awaiting_confirmation", current.id, "", false)
				}
				return service.failNotApplied(ctx, tx, input, current, candidate, digest)
			}
		}
	}
	if current != nil && subtle.ConstantTimeCompare(current.digest, digest) == 1 && input.RequestType == "SecurityInfo" {
		createdAfter, err := service.commandCreatedAfter(ctx, tx, input.CommandID, current.accepted, current.sourceCommandID)
		if err != nil {
			return err
		}
		if createdAfter {
			if err := service.recordConfirmation(ctx, tx, input, current.id, digest, witnessGeneration(input)); err != nil {
				return err
			}
			anomalyOpen, err := service.anomalyOpen(ctx, tx, input.DeviceChannelID)
			if err != nil {
				return err
			}
			if previous != nil && !anomalyOpen {
				if err := service.shred(ctx, tx, input, *previous, "confirmed_newer"); err != nil {
					return err
				}
			}
		}
		if !createdAfter {
			return nil
		}
		if err := service.resolveUnknownOutcome(ctx, tx, input); err != nil {
			return err
		}
		return service.status(ctx, tx, input, "escrowed_verified", current.id, "", false)
	}
	if current != nil {
		old, err := service.keys.manager.OpenMDMFileVaultPRK(ctx, current.id.String(), input.DeviceChannelID, current.generation, current.sealed)
		if err != nil {
			return err
		}
		equal := subtle.ConstantTimeCompare(old, prk) == 1
		clear(old)
		if equal {
			if input.RequestType == "RotateFileVaultKey" {
				return service.failRotateSameKey(ctx, tx, input, current)
			}
			createdAfter, err := service.commandCreatedAfter(ctx, tx, input.CommandID, current.accepted, current.sourceCommandID)
			if err != nil {
				return err
			}
			if createdAfter {
				if err := service.recordConfirmation(ctx, tx, input, current.id, digest, witnessGeneration(input)); err != nil {
					return err
				}
				anomalyOpen, err := service.anomalyOpen(ctx, tx, input.DeviceChannelID)
				if err != nil {
					return err
				}
				if previous != nil && !anomalyOpen {
					if err := service.shred(ctx, tx, input, *previous, "confirmed_newer"); err != nil {
						return err
					}
				}
			}
			if !createdAfter {
				return nil
			}
			if err := service.resolveUnknownOutcome(ctx, tx, input); err != nil {
				return err
			}
			return service.status(ctx, tx, input, "escrowed_verified", current.id, "", false)
		}
	}
	newHeld := 0
	if previous != nil && input.RequestType == "SecurityInfo" {
		newHeld++
	}
	if candidate != nil && input.RequestType == "SecurityInfo" {
		newHeld++
	}
	if held+newHeld > 8 {
		return service.reject(ctx, tx, input, "escrow_capacity_exceeded")
	}
	if input.RequestType == "SecurityInfo" {
		if err := service.resolveUnknownOutcome(ctx, tx, input); err != nil {
			return err
		}
	}
	if previous != nil && input.RequestType == "SecurityInfo" {
		if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET state='held' WHERE id=$1`, previous.id); err != nil {
			return err
		}
	}
	if candidate != nil && input.RequestType == "SecurityInfo" {
		if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET state='held' WHERE id=$1`, candidate.id); err != nil {
			return err
		}
	}
	if newHeld > 0 {
		if err := service.thirdPRKAnomaly(ctx, tx, input); err != nil {
			return err
		}
	}
	if current != nil && input.RequestType == "SecurityInfo" {
		if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET state='previous' WHERE id=$1`, current.id); err != nil {
			return err
		}
	}
	state := "current"
	if input.RequestType == "RotateFileVaultKey" {
		state = "rotation_candidate"
	}
	id := uuid.New()
	sealed, err := service.keys.manager.SealMDMFileVaultPRK(ctx, id.String(), input.DeviceChannelID, highest+1, prk)
	if err != nil {
		return err
	}
	defer clear(sealed.Ciphertext)
	if sealed.DEKGeneration != 1 || sealed.AADVersion != 1 {
		return errors.New("FileVault PRK custody version is invalid")
	}
	source := "security_info"
	if input.RequestType == "RotateFileVaultKey" {
		source = "rotate_result"
	}
	sourceGeneration, err := service.novelSource(ctx, tx, input, rows, digest, prk)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_filevault_prk_escrow (id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state,accepted_at,source_authentication_generation) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1,1,$9,$10,$11,$12,$13,$14)`, id, input.DeviceChannelID, input.EnrolmentID, highest+1, source, input.CommandID, recipient, digest, sealed.Nonce, sealed.Ciphertext, sealed.Tag, state, input.ReceivedAt, sourceGeneration)
	if err != nil {
		return err
	}
	if err := service.audit(ctx, tx, input, "mdm.filevault.prk-escrowed", fmt.Sprintf(`{"schemaVersion":1,"prkGeneration":%d,"source":%q,"epoch":%d}`, highest+1, source, epoch)); err != nil {
		return err
	}
	if state == "rotation_candidate" {
		if current == nil {
			return errors.New("rotation lacks a current PRK")
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_filevault_rotations SET state='awaiting_confirmation',acknowledged_at=$2 WHERE command_id=$1`, input.CommandID, input.ReceivedAt)
		if err != nil {
			return err
		}
		return service.status(ctx, tx, input, "rotation_awaiting_confirmation", current.id, "", false)
	}
	if candidate != nil {
		var rotationID uuid.UUID
		var fromGeneration int64
		err = tx.QueryRow(ctx, `UPDATE mdm_filevault_rotations SET state='failed',completed_at=$2 WHERE device_channel_id=$1 AND state='awaiting_confirmation' RETURNING id,from_prk_generation`, input.DeviceChannelID, input.ReceivedAt).Scan(&rotationID, &fromGeneration)
		if err != nil {
			return err
		}
		if err := InvalidateRotationAlarmExamination(ctx, tx, input.DeviceChannelID, rotationID); err != nil {
			return err
		}
		if err := service.audit(ctx, tx, input, "mdm.filevault.rotation-failed", fmt.Sprintf(`{"schemaVersion":1,"rotationId":%q,"fromGeneration":%d,"failure":"unknown_outcome"}`, rotationID, fromGeneration)); err != nil {
			return err
		}
		return service.status(ctx, tx, input, "escrow_unusable", id, "", true)
	}
	if current == nil && newHeld == 0 {
		// Acceptance is not a later SecurityInfo confirmation, but neither is
		// it a rejected escrow. Match the unconfirmed-current verdict.
		return service.status(ctx, tx, input, "stale", id, "", false)
	}
	return service.status(ctx, tx, input, "escrow_unusable", id, "", newHeld > 0)
}

func (service *IngestService) status(ctx context.Context, tx pgx.Tx, input IngestInput, state string, current uuid.UUID, reason string, anomaly bool) error {
	var currentArg any
	if current != uuid.Nil {
		currentArg = current
	}
	var reasonArg any
	var rejectedAt any
	if reason != "" {
		reasonArg = reason
		rejectedAt = input.ReceivedAt
	}
	if state == "escrowed_verified" && current != uuid.Nil {
		var capacityNewer, unknownOutcome bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_status s JOIN mdm_filevault_prk_escrow p ON p.id=$2 WHERE s.device_channel_id=$1 AND s.last_capacity_rejection_at>p.accepted_at), EXISTS(SELECT 1 FROM mdm_filevault_rotations WHERE device_channel_id=$1 AND state='unknown_outcome')`, input.DeviceChannelID, current).Scan(&capacityNewer, &unknownOutcome); err != nil {
			return err
		}
		if capacityNewer {
			state = "escrow_unusable"
		} else if unknownOutcome {
			state = "rotation_unknown_outcome"
		}
	}
	var capacityRejectedAt any
	if reason == "escrow_capacity_exceeded" {
		capacityRejectedAt = input.ReceivedAt
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_filevault_status(device_channel_id,enrolment_id,state,current_escrow_id,anomaly_open,last_rejection_reason,last_rejection_at,last_capacity_rejection_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(device_channel_id) DO UPDATE SET enrolment_id=EXCLUDED.enrolment_id,state=EXCLUDED.state,current_escrow_id=EXCLUDED.current_escrow_id,first_revealed_at=CASE WHEN mdm_filevault_status.current_escrow_id IS NOT DISTINCT FROM EXCLUDED.current_escrow_id THEN mdm_filevault_status.first_revealed_at END,anomaly_open=mdm_filevault_status.anomaly_open OR EXCLUDED.anomaly_open,last_rejection_reason=COALESCE(EXCLUDED.last_rejection_reason,mdm_filevault_status.last_rejection_reason),last_rejection_at=COALESCE(EXCLUDED.last_rejection_at,mdm_filevault_status.last_rejection_at),last_capacity_rejection_at=GREATEST(mdm_filevault_status.last_capacity_rejection_at,EXCLUDED.last_capacity_rejection_at),updated_at=EXCLUDED.updated_at`, input.DeviceChannelID, input.EnrolmentID, state, currentArg, anomaly, reasonArg, rejectedAt, capacityRejectedAt, input.ReceivedAt)
	return err
}

func (service *IngestService) reject(ctx context.Context, tx pgx.Tx, input IngestInput, reason string) error {
	var rejectedRotation uuid.UUID
	var fromGeneration int64
	if input.RequestType == "RotateFileVaultKey" {
		err := tx.QueryRow(ctx, `UPDATE mdm_filevault_rotations SET state='unknown_outcome',acknowledged_at=$4 WHERE command_id=$1 AND device_channel_id=$2 AND enrolment_id=$3 AND state IN ('queued','in_flight') RETURNING id,from_prk_generation`, input.CommandID, input.DeviceChannelID, input.EnrolmentID, input.ReceivedAt).Scan(&rejectedRotation, &fromGeneration)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if rejectedRotation != uuid.Nil {
			if err := InvalidateRotationAlarmExamination(ctx, tx, input.DeviceChannelID, rejectedRotation); err != nil {
				return err
			}
		}
	}
	var current uuid.UUID
	var state string
	err := tx.QueryRow(ctx, `SELECT COALESCE(current_escrow_id,'00000000-0000-0000-0000-000000000000'::uuid),state FROM mdm_filevault_status WHERE device_channel_id=$1`, input.DeviceChannelID).Scan(&current, &state)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if reason == "escrow_capacity_exceeded" || current == uuid.Nil {
		state = "escrow_unusable"
	}
	if state == "" {
		state = "escrow_unusable"
	}
	if rejectedRotation != uuid.Nil && reason != "escrow_capacity_exceeded" {
		state = "rotation_unknown_outcome"
	}
	if err := service.status(ctx, tx, input, state, current, reason, reason == "escrow_capacity_exceeded"); err != nil {
		return err
	}
	if err := service.audit(ctx, tx, input, "mdm.filevault.prk-escrow-rejected", fmt.Sprintf(`{"schemaVersion":1,"reason":%q}`, reason)); err != nil {
		return err
	}
	if rejectedRotation != uuid.Nil {
		return service.audit(ctx, tx, input, "mdm.filevault.rotation-failed", fmt.Sprintf(`{"schemaVersion":1,"rotationId":%q,"fromGeneration":%d,"failure":"unknown_outcome"}`, rejectedRotation, fromGeneration))
	}
	return nil
}

func (service *IngestService) audit(ctx context.Context, tx pgx.Tx, input IngestInput, event, data string) error {
	_, err := tx.Exec(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES($1,$2,$3,$4::jsonb)`, event, fileVaultDeviceSubject(input.DeviceChannelID), input.ReceivedAt, data)
	return err
}

// mdm_devices is keyed by its string channel id, while audit subjects are UUIDs.
// A namespace UUID keeps events for the same device together across re-enrolment.
func fileVaultDeviceSubject(channelID string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+channelID))
}

func (service *IngestService) anomaly(ctx context.Context, tx pgx.Tx, input IngestInput, reason string) error {
	if err := service.audit(ctx, tx, input, "mdm.filevault.escrow-anomaly", fmt.Sprintf(`{"schemaVersion":1,"reason":%q}`, reason)); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_filevault_status(device_channel_id,enrolment_id,state,anomaly_open,updated_at) VALUES($1,$2,'escrow_unusable',true,$3) ON CONFLICT(device_channel_id) DO UPDATE SET anomaly_open=true,updated_at=EXCLUDED.updated_at`, input.DeviceChannelID, input.EnrolmentID, input.ReceivedAt)
	return err
}

func (service *IngestService) anomalyOpen(ctx context.Context, tx pgx.Tx, device string) (bool, error) {
	var open bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT anomaly_open FROM mdm_filevault_status WHERE device_channel_id=$1),false) OR EXISTS(SELECT 1 FROM mdm_filevault_rotations WHERE device_channel_id=$1 AND state='unknown_outcome')`, device).Scan(&open); err != nil {
		return false, err
	}
	return open, nil
}

func (service *IngestService) thirdPRKAnomaly(ctx context.Context, tx pgx.Tx, input IngestInput) error {
	var open bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events a WHERE a.event_type='mdm.filevault.escrow-anomaly' AND a.subject_id=$1 AND a.data->>'reason'='third_prk' AND NOT EXISTS(SELECT 1 FROM audit_events r WHERE r.event_type='mdm.filevault.anomaly-resolved' AND r.data->>'anomalyAuditId'=a.id::text))`, fileVaultDeviceSubject(input.DeviceChannelID)).Scan(&open)
	if err != nil {
		return err
	}
	if !open {
		return service.anomaly(ctx, tx, input, "third_prk")
	}
	return nil
}

func (service *IngestService) shred(ctx context.Context, tx pgx.Tx, input IngestInput, row prkRow, reason string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_filevault_prk_escrow WHERE id=$1`, row.id); err != nil {
		return err
	}
	return service.audit(ctx, tx, input, "mdm.filevault.prk-shredded", fmt.Sprintf(`{"schemaVersion":1,"prkGeneration":%d,"reason":%q}`, row.generation, reason))
}

func (service *IngestService) commandCreatedAfter(ctx context.Context, tx pgx.Tx, id uuid.UUID, after time.Time, sourceCommand uuid.UUID) (bool, error) {
	var later bool
	err := tx.QueryRow(ctx, `SELECT created_at>GREATEST($2,COALESCE((SELECT completed_at FROM mdm_filevault_rotations WHERE command_id=$3 AND state='completed'),$2)) FROM mdm_commands WHERE id=$1`, id, after, sourceCommand).Scan(&later)
	return later, err
}

// recordConfirmation records a confirming report on one escrow row. It writes
// confirmed_authentication_generation to exactly the stamp it is given, beside
// last_confirmed_enrolment_id, so a stamp always describes the enrolment
// written with it. Only the two same-key SecurityInfo branches in accept pass
// the witness generation; completeRotation and failNotApplied pass NULL, which
// clears the stamp and fails closed (TestFileVaultConfirmationStampWritersAndCallSites).
func (service *IngestService) recordConfirmation(ctx context.Context, tx pgx.Tx, input IngestInput, escrowID uuid.UUID, digest []byte, stamp pgtype.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET last_confirmed_at=$2,last_confirmed_command_id=$3,last_confirmed_enrolment_id=$4,confirmed_cms_digests=CASE WHEN $5= cms_digest OR $5=ANY(confirmed_cms_digests) THEN confirmed_cms_digests ELSE array_append(confirmed_cms_digests,$5::bytea) END,confirmed_authentication_generation=$6 WHERE id=$1`, escrowID, input.ReceivedAt, input.CommandID, input.EnrolmentID, digest, stamp)
	return err
}

// novelSource reports whether an accepted value may carry the insert-route
// source stamp: a witness exists and, under the custody lock already held, the
// value matches no retained row on the channel by CMS digest, recorded
// confirmation digest or constant-time comparison of the opened key. The same
// bytes re-enveloped, a reused digest and unreadable retained evidence all mean
// no stamp. Novelty decides provenance only, never acceptance.
func (service *IngestService) novelSource(ctx context.Context, tx pgx.Tx, input IngestInput, rows []prkRow, digest, prk []byte) (pgtype.UUID, error) {
	generation := witnessGeneration(input)
	if !generation.Valid {
		return pgtype.UUID{}, nil
	}
	for i := range rows {
		row := &rows[i]
		if subtle.ConstantTimeCompare(row.digest, digest) == 1 {
			return pgtype.UUID{}, nil
		}
		for _, confirmed := range row.confirmed {
			if subtle.ConstantTimeCompare(confirmed, digest) == 1 {
				return pgtype.UUID{}, nil
			}
		}
		retained, err := service.keys.manager.OpenMDMFileVaultPRKInTx(ctx, tx, row.id.String(), input.DeviceChannelID, row.generation, row.sealed)
		if errors.Is(err, brewcrypto.ErrEnvelopeUnavailable) {
			return pgtype.UUID{}, nil
		}
		if err != nil {
			return pgtype.UUID{}, err
		}
		same := subtle.ConstantTimeCompare(retained, prk) == 1
		clear(retained)
		if same {
			return pgtype.UUID{}, nil
		}
	}
	return generation, nil
}

func (service *IngestService) resolveUnknownOutcome(ctx context.Context, tx pgx.Tx, input IngestInput) error {
	// r2.1 §5.3: only an accepted escrow-file read issued after the rejected
	// acknowledgement decides which PRK is live and frees the rotation slot.
	var rotationID uuid.UUID
	err := tx.QueryRow(ctx, `UPDATE mdm_filevault_rotations SET state='failed',completed_at=$2 WHERE device_channel_id=$1 AND state='unknown_outcome' AND acknowledged_at<(SELECT created_at FROM mdm_commands WHERE id=$3) RETURNING id`, input.DeviceChannelID, input.ReceivedAt, input.CommandID).Scan(&rotationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return InvalidateRotationAlarmExamination(ctx, tx, input.DeviceChannelID, rotationID)
}

func (service *IngestService) completeRotation(ctx context.Context, tx pgx.Tx, input IngestInput, current, previous, candidate *prkRow, held int, digest []byte) error {
	if current == nil {
		return errors.New("rotation has no previous current key")
	}
	var rotationID uuid.UUID
	var fromGeneration int64
	var createdAfter bool
	err := tx.QueryRow(ctx, `SELECT r.id,r.from_prk_generation,c.created_at>r.acknowledged_at FROM mdm_filevault_rotations r JOIN mdm_commands c ON c.id=$2 WHERE r.device_channel_id=$1 AND r.state='awaiting_confirmation' AND r.command_id=$3`, input.DeviceChannelID, input.CommandID, candidate.sourceCommandID).Scan(&rotationID, &fromGeneration, &createdAfter)
	if err != nil {
		return err
	}
	if !createdAfter {
		return service.status(ctx, tx, input, "rotation_awaiting_confirmation", current.id, "", false)
	}
	open, err := service.anomalyOpen(ctx, tx, input.DeviceChannelID)
	if err != nil {
		return err
	}
	if previous != nil {
		if open {
			if held >= 8 {
				return service.reject(ctx, tx, input, "escrow_capacity_exceeded")
			}
			if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET state='held' WHERE id=$1`, previous.id); err != nil {
				return err
			}
			if err := service.thirdPRKAnomaly(ctx, tx, input); err != nil {
				return err
			}
		} else if err := service.shred(ctx, tx, input, *previous, "confirmed_newer"); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET state='previous' WHERE id=$1`, current.id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET state='current' WHERE id=$1`, candidate.id); err != nil {
		return err
	}
	if err := service.recordConfirmation(ctx, tx, input, candidate.id, digest, pgtype.UUID{}); err != nil {
		return err
	}
	// Rotation provenance: only a signed in-flight confirmation in the same
	// generation and enrolment as the candidate's own source stamp attests
	// the promoted row. A cross-generation, historical or unsigned promotion
	// keeps its operational effect and gains no reveal provenance.
	if generation := witnessGeneration(input); generation.Valid {
		if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET rotation_confirmation_authentication_generation=$2 WHERE id=$1 AND source='rotate_result' AND state='current' AND source_authentication_generation=$2 AND enrolment_id=$3`, candidate.id, generation, input.EnrolmentID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_rotations SET state='completed',completed_at=$2 WHERE id=$1`, rotationID, input.ReceivedAt); err != nil {
		return err
	}
	if err := service.audit(ctx, tx, input, "mdm.filevault.rotation-completed", fmt.Sprintf(`{"schemaVersion":1,"rotationId":%q,"fromGeneration":%d,"toGeneration":%d}`, rotationID, fromGeneration, candidate.generation)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_filevault_status SET revealed_since_rotation=false,first_revealed_at=NULL WHERE device_channel_id=$1`, input.DeviceChannelID); err != nil {
		return err
	}
	return service.status(ctx, tx, input, "escrowed_verified", candidate.id, "", open)
}

func (service *IngestService) failNotApplied(ctx context.Context, tx pgx.Tx, input IngestInput, current, candidate *prkRow, digest []byte) error {
	var rotationID uuid.UUID
	var fromGeneration int64
	err := tx.QueryRow(ctx, `UPDATE mdm_filevault_rotations SET state='failed',completed_at=$2 WHERE device_channel_id=$1 AND state='awaiting_confirmation' RETURNING id,from_prk_generation`, input.DeviceChannelID, input.ReceivedAt).Scan(&rotationID, &fromGeneration)
	if err != nil {
		return err
	}
	if err := InvalidateRotationAlarmExamination(ctx, tx, input.DeviceChannelID, rotationID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_filevault_prk_escrow WHERE id=$1`, candidate.id); err != nil {
		return err
	}
	if err := service.recordConfirmation(ctx, tx, input, current.id, digest, pgtype.UUID{}); err != nil {
		return err
	}
	if err := service.audit(ctx, tx, input, "mdm.filevault.rotation-failed", fmt.Sprintf(`{"schemaVersion":1,"rotationId":%q,"fromGeneration":%d,"failure":"result_rejected"}`, rotationID, fromGeneration)); err != nil {
		return err
	}
	return service.status(ctx, tx, input, "escrowed_verified", current.id, "", false)
}

func (service *IngestService) failRotateSameKey(ctx context.Context, tx pgx.Tx, input IngestInput, current *prkRow) error {
	var rotationID uuid.UUID
	var fromGeneration int64
	err := tx.QueryRow(ctx, `UPDATE mdm_filevault_rotations SET state='failed',acknowledged_at=$2,completed_at=$2 WHERE command_id=$1 AND state IN ('queued','in_flight','unknown_outcome') RETURNING id,from_prk_generation`, input.CommandID, input.ReceivedAt).Scan(&rotationID, &fromGeneration)
	if err != nil {
		return err
	}
	if err := InvalidateRotationAlarmExamination(ctx, tx, input.DeviceChannelID, rotationID); err != nil {
		return err
	}
	if err := service.audit(ctx, tx, input, "mdm.filevault.rotation-failed", fmt.Sprintf(`{"schemaVersion":1,"rotationId":%q,"fromGeneration":%d,"failure":"result_rejected"}`, rotationID, fromGeneration)); err != nil {
		return err
	}
	return service.status(ctx, tx, input, "escrowed_verified", current.id, "", false)
}
