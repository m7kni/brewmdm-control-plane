package localadmin

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// PrepareAccountConfiguration is called by the activating TokenUpdate of a
// device channel awaiting configuration, before its transaction opens. It
// first asks, read-only, whether a creation can happen at all: the channel's
// pending or active ADE bridge was admitted under a macOS ADE profile holding
// a policy, the device is not known to be another platform, it has a current
// Authenticate generation with no creation yet, and no DeviceConfigured for
// it is queued, in flight or acknowledged. If not, it returns a nil hook and
// seals nothing, so a custody outage can never fail Setup Assistant for an
// iOS device, a Mac without a policy, or a Mac already released or given its
// account.
//
// Otherwise it generates and seals one candidate password OUTSIDE any
// transaction (the instance DEK read uses the pool, and sealing inside the
// TokenUpdate transaction waits on that transaction's own locks) and returns
// the post-enrolment hook that uses it. The caller runs the hook inside its
// transaction BEFORE it queues DeviceConfigured, because Apple accepts
// AccountConfiguration only while the device awaits configuration and the
// queue delivers in order. The hook re-checks every condition under the
// device channel lock. A prepared password the hook does not use is
// discarded; it is never stored.
func (s *Service) PrepareAccountConfiguration(ctx context.Context, deviceChannel string) (func(context.Context, pgx.Tx, uuid.UUID) (bool, error), error) {
	if s == nil || s.pool == nil || s.custody == nil || s.appender == nil || deviceChannel == "" {
		return nil, ErrInvalid
	}
	possible, err := s.creationPossible(ctx, deviceChannel)
	if err != nil || !possible {
		return nil, err
	}
	password, err := generatePassword(rand.Reader)
	if err != nil {
		return nil, ErrUnavailable
	}
	credential := uuid.New()
	sealed, err := sealPassword(ctx, s.custody, credential, password)
	clear(password)
	if err != nil {
		return nil, ErrUnavailable
	}
	used := false
	return func(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
		if used {
			return false, ErrConflict
		}
		queued, err := s.queueAccountConfiguration(ctx, tx, enrolment, heldSecret{id: credential, sealed: sealed})
		if queued {
			used = true
		}
		return queued, err
	}, nil
}

// creationPossible is the read-only pre-check. It may only ever say yes
// where queueAccountConfiguration could queue (it is that hook's conditions
// read before the TokenUpdate writes, with the bridge still authenticated):
// a no here means no creation this TokenUpdate.
func (s *Service) creationPossible(ctx context.Context, deviceChannel string) (bool, error) {
	var possible bool
	err := s.pool.QueryRow(ctx, `SELECT d.authentication_generation IS NOT NULL AND COALESCE(d.platform,'') IN ('','macos')
  AND EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges b
    JOIN mdm_ade_profile_provenance v ON v.challenge_sha256=b.challenge_sha256
    JOIN mdm_ade_profiles p ON p.server_id=v.server_id AND p.profile_uuid=v.intended_profile_uuid AND p.platform='macos'
    LEFT JOIN mdm_ade_local_admin_policies l ON l.server_id=p.server_id AND l.profile_uuid=p.profile_uuid
    LEFT JOIN mdm_ade_sign_in_policies si ON si.server_id=p.server_id AND si.profile_uuid=p.profile_uuid
    WHERE (l.profile_uuid IS NOT NULL OR si.prefill_primary_account) AND b.device_channel_id=d.device_channel_id AND b.state IN ('authenticated','active'))
  AND NOT EXISTS(SELECT 1 FROM mdm_ade_local_admin_custody c
    WHERE c.device_channel_id=d.device_channel_id AND c.operation='create' AND c.authentication_generation=d.authentication_generation)
  AND NOT EXISTS(SELECT 1 FROM mdm_enrolments e JOIN mdm_enrolment_queue q ON q.enrolment_id=e.id JOIN mdm_commands m ON m.id=q.command_id
    WHERE e.device_channel_id=d.device_channel_id AND e.user_channel_id IS NULL AND m.request_type='DeviceConfigured' AND q.state IN ('queued','in_flight','acknowledged'))
FROM mdm_devices d WHERE d.device_channel_id=$1`, deviceChannel).Scan(&possible)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return possible, err
}

// queueAccountConfiguration queues the AccountConfiguration that creates the
// managed local administrator for one ADE Mac awaiting configuration in Setup
// Assistant, inside the caller's TokenUpdate transaction. It queues nothing,
// and reports false, when the enrolment's active ADE bridge was admitted
// under a profile that is not a macOS profile with a policy, when the device
// is known not to be a Mac, when the device has no recorded Authenticate
// generation, when this enrolment already has its AccountConfiguration for
// that generation, when a DeviceConfigured for the enrolment is queued, in
// flight or acknowledged (the Mac is leaving Setup Assistant, so the command
// would arrive too late and use up the generation's creation), or when a
// change is still open on the device. The queued command is only the sealed
// placeholder; its body, with the password hash, exists only at delivery.
func (s *Service) queueAccountConfiguration(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, prepared heldSecret) (bool, error) {
	if tx == nil || enrolment == uuid.Nil || prepared.id == uuid.Nil {
		return false, ErrInvalid
	}
	const activeDeviceEnrolment = `FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
WHERE e.id=$1 AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out`
	var channel string
	err := tx.QueryRow(ctx, `SELECT e.device_channel_id `+activeDeviceEnrolment, enrolment).Scan(&channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err = mdmboundary.LockDeviceChannel(ctx, tx, channel); err != nil {
		return false, err
	}
	// The platform is read under the device channel lock: a platform another
	// transaction records between a read and the lock would otherwise be
	// missed. The enrolment is re-read with it, as it may have changed too.
	var platform string
	err = tx.QueryRow(ctx, `SELECT COALESCE(d.platform,'') `+activeDeviceEnrolment+` AND d.device_channel_id=$2`, enrolment, channel).Scan(&platform)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// A Mac whose platform is not recorded yet at TokenUpdate still takes its
	// policy: only a macOS ADE profile's policy applies (resolvePolicy).
	if platform != "" && platform != "macos" {
		return false, nil
	}
	policy, ok, err := resolvePolicy(ctx, tx, enrolment)
	if err != nil {
		return false, err
	}
	prefill, err := s.primaryAccount(ctx, tx, enrolment)
	if err != nil || (!ok && prefill == nil) {
		return false, err
	}
	facts, err := readDeviceFacts(ctx, tx, channel)
	if err != nil {
		return false, err
	}
	if !facts.Generation.Valid || facts.ActiveEnrolment != enrolment {
		return false, nil
	}
	var exists, released bool
	if err = tx.QueryRow(ctx, `SELECT
  EXISTS(SELECT 1 FROM mdm_ade_local_admin_custody WHERE enrolment_id=$1 AND device_channel_id=$3 AND authentication_generation=$2 AND operation='create') OR EXISTS(SELECT 1 FROM mdm_ade_primary_account_prefills WHERE enrolment_id=$1 AND authentication_generation=$2),
  EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands m ON m.id=q.command_id
    WHERE q.enrolment_id=$1 AND m.request_type='DeviceConfigured' AND q.state IN ('queued','in_flight','acknowledged'))`, enrolment, facts.Generation, channel).Scan(&exists, &released); err != nil {
		return false, err
	}
	if exists || released {
		return false, nil
	}
	now, err := databaseNow(ctx, tx)
	if err != nil {
		return false, err
	}
	if err = s.settle(ctx, tx, facts, now); err != nil {
		return false, err
	}
	// settle resolved every change that can no longer be answered; one still
	// open would collide with the one-open-change index.
	open, err := readVersions(ctx, tx, deviceScope(facts), maximumSettleVersions, selectPending, uuid.Nil, true)
	if err != nil {
		return false, err
	}
	if len(open) != 0 {
		return false, nil
	}
	credential, sealed := prepared.id, prepared.sealed
	commandID, commandUUID := uuid.New(), uuid.New()
	if err = enqueuePlaceholder(ctx, tx, enrolment, commandID, commandUUID, commandAccountConfiguration, now, pgtype.UUID{}); err != nil {
		return false, err
	}
	if prefill != nil {
		_, err = tx.Exec(ctx, `INSERT INTO mdm_ade_primary_account_prefills(id,device_channel_id,enrolment_id,authentication_generation,state,command_id,server_id,profile_uuid,sign_in_attempt_id,primary_account_full_name,primary_account_user_name,lock_primary_account,requested_at,updated_at)
 VALUES($1,$2,$3,$4,'pending',$5,$6,$7,$8,NULLIF($9,''),NULLIF($10,''),$11,$12,$12)`, uuid.New(), channel, enrolment, facts.Generation, commandID, prefill.server, prefill.profile, prefill.attempt, prefill.full, prefill.short, prefill.lock, now)
		if err != nil {
			return false, err
		}
		if !ok {
			return true, nil
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_local_admin_custody(id,device_channel_id,enrolment_id,authentication_generation,operation,state,command_id,server_id,profile_uuid,
  admin_short_name,admin_full_name,admin_hidden,primary_account,rotation_interval_days,dek_generation,aad_version,nonce,ciphertext,tag,requested_at,updated_at)
VALUES($1,$2,$3,$4,'create','pending',$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$18)`,
		credential, channel, enrolment, facts.Generation, commandID, policy.key.ServerID, policy.key.ProfileUUID,
		policy.ShortName, policy.FullName, policy.Hidden, policy.PrimaryAccount, policy.RotationIntervalDays,
		sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, now); err != nil {
		return false, err
	}
	entry, err := audit.NewMDMLocalAdminCreationQueued(audit.Server(), enrolment, credential, commandUUID, now)
	if err != nil {
		return false, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return false, err
	}
	return true, nil
}

// enqueuePlaceholder queues the exact sealed placeholder. The caller holds
// the enrolment's target-mutation lock, which serialises queue positions.
// Apple forbids both commands on a User Enrollment; the shared refusal is
// checked here too, although only an ADE device enrolment ever reaches it.
func enqueuePlaceholder(ctx context.Context, tx pgx.Tx, enrolment, commandID, commandUUID uuid.UUID, requestType string, now time.Time, actor pgtype.UUID) error {
	if err := userenrollment.RefuseCommand(ctx, tx, enrolment, requestType); err != nil {
		return err
	}
	// The queue's own position lock: in the TokenUpdate transaction it
	// serialises this insert with the DeviceConfigured producer that follows.
	if _, err := mdmdb.New(tx).LockMDMEnrolmentQueuePosition(ctx, pgtype.UUID{Bytes: enrolment, Valid: true}); errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,requested_by_user_id,request_authority,agent_use_id) VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $6::uuid IS NOT NULL THEN $7::text END,CASE WHEN $6::uuid IS NOT NULL THEN $8::uuid END)`, commandID, commandUUID.String(), requestType, []byte("BREWMDM-SEALED:"+requestType), now.Add(mdmcommand.DefaultCommandTTL), actor, PasswordCapability, auth.AdmittedUse(ctx)); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, commandID)
	return err
}
