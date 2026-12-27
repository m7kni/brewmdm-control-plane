package checkin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/mdm"
)

func (service *PostgresService) tokenUpdateOwned(ctx context.Context, cert *x509.Certificate, message *mdm.TokenUpdate) error {
	return retryOwnedTokenWrite(ctx, func() error { return service.tokenUpdateOwnedOnce(ctx, cert, message) })
}

func (service *PostgresService) tokenUpdateOwnedOnce(ctx context.Context, cert *x509.Certificate, message *mdm.TokenUpdate) (failure error) {
	if cert == nil || message == nil {
		return ErrInvalidTokenUpdate
	}
	der := append([]byte(nil), cert.Raw...)
	signer := sha256.Sum256(der)
	op, err := discoverCheckinADE(ctx, service.pool, signer)
	if err != nil {
		return err
	}
	if op.challenge != [32]byte{} {
		channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
		if err != nil {
			return ErrUnauthenticated
		}
		if channel.Type != "device" || channel.UserChannelID != "" {
			return service.acknowledgeADEMacUserToken(ctx, op, signer, der, channel, message)
		}
	}
	if err := service.prepareCheckinADECredential(ctx, op); err != nil {
		return err
	}
	defer op.close()
	p, err := service.escrow.prepareTokenUpdate(ctx, der, message)
	if err != nil {
		return err
	}
	defer p.close()
	channel := p.bundle.channel
	// The managed administrator's password is sealed before the transaction
	// opens, and only when a creation can happen; the hook that may use it
	// runs inside, before DeviceConfigured.
	var queueAccountConfiguration func(context.Context, pgx.Tx, uuid.UUID) (bool, error)
	if service.accountConfiguration != nil && channel.Type == "device" && channel.UserChannelID == "" && tokenUpdateAwaitingConfiguration(message.Raw) {
		if queueAccountConfiguration, err = service.accountConfiguration.PrepareAccountConfiguration(ctx, channel.DeviceChannelID); err != nil {
			return err
		}
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	if op.challenge != [32]byte{} {
		defer func() {
			aderefusal.RecordBridge(service.pool, op.challenge, "activate", channel.DeviceChannelID, message.Raw, failure)
		}()
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scope, err := service.lockCheckinADE(ctx, tx, op, signer, channel.DeviceChannelID, false)
	if err != nil {
		return err
	}
	if err = refuseUserEnrollmentNamespaceCollision(ctx, tx, channel); err != nil {
		return err
	}
	if err = lockEscrowEnvelope(ctx, tx, &p.preparedEscrow); err != nil {
		return err
	}
	if err = compareTokenUpdateLocked(ctx, tx, p); err != nil {
		return err
	}
	if err = recheckEscrowSigner(ctx, tx, &p.preparedEscrow, der, false); err != nil {
		return err
	}
	// Kind and mask are copied from the issued profile together; a whole-row
	// comparison below covers both.
	var rightsKind string
	var rights int64
	if err = tx.QueryRow(ctx, `SELECT r.rights_kind,r.rights_mask FROM mdm_issued_profile_identities i JOIN mdm_issued_profile_rights r USING(challenge_sha256) WHERE i.certificate_sha256=$1`, signer[:]).Scan(&rightsKind, &rights); err != nil {
		return err
	}
	q := mdmdb.New(tx)
	if channel.Type != "device" {
		physical, err := q.GetMDMPhysicalTargetForUpdate(ctx, channel.DeviceChannelID)
		if err != nil {
			return err
		}
		if err := refuseUnsupportedAppleFamilyChannel(physical.Platform.String, channel); err != nil {
			return err
		}
	}
	var instant time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&instant); err != nil {
		return err
	}
	now := pgconv.Timestamptz(instant.UTC())
	choice := p.candidate
	if p.bundle.enrolment.present {
		choice = p.bundle.enrolment.id
	}
	if choice == uuid.Nil {
		return ErrUnauthenticated
	}
	// An initial ADE activation in this transaction projects ade=true through
	// the bridge ledger trigger; nothing else changes the preimage bit.
	activates := op.challenge != [32]byte{} && op.state != "active"
	// Only the first token of an authenticated ADE mobile epoch may infer
	// supervision. Later tokens must preserve the device's actual report.
	var provisional bool
	if err = tx.QueryRow(ctx, `SELECT COALESCE($1::boolean AND COALESCE(($2::jsonb->>'token_update_tally')::integer,0)=0 AND platform='ios' AND model_family IN ('iPhone','iPad'),false) FROM mdm_devices WHERE device_channel_id=$3`, activates, p.bundle.enrolment.projection, channel.DeviceChannelID).Scan(&provisional); err != nil {
		return err
	}
	expected, err := expectTokenUpdate(ctx, tx, p, choice, now, activates, provisional)
	if err != nil {
		return err
	}
	var expectedRights []byte
	if err = tx.QueryRow(ctx, `SELECT COALESCE((SELECT to_jsonb(r) FROM mdm_issued_access_rights r WHERE enrolment_id=$1),jsonb_build_object('enrolment_id',$1::uuid,'rights_mask',$2::bigint,'issued_at',$3::timestamptz,'rights_kind',$4::text))`, pgconv.UUID(choice), rights, now, rightsKind).Scan(&expectedRights); err != nil {
		return err
	}
	if channel.UserChannelID != "" {
		var expectedUser []byte
		var existingUser bool
		if err = tx.QueryRow(ctx, `SELECT $1::jsonb->'user',$2::jsonb->'user'<>'null'::jsonb`, expected.lifecycle, p.bundle.lifecycle).Scan(&expectedUser, &existingUser); err != nil {
			return err
		}
		created, userErr := q.UpsertMDMUser(ctx, mdmdb.UpsertMDMUserParams{UserChannelID: channel.UserChannelID, DeviceChannelID: channel.DeviceChannelID, ShortName: pgconv.EmptyToNullText(message.UserShortName), LongName: pgconv.EmptyToNullText(message.UserLongName), UpdatedAt: now})
		if userErr != nil {
			return userErr
		}
		expectedUser, err = bindCreatedAt(ctx, tx, expectedUser, created, existingUser)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT $1::jsonb || jsonb_build_object('user',$2::jsonb)`, expected.lifecycle, expectedUser).Scan(&expected.lifecycle); err != nil {
			return err
		}
	}
	updated, err := q.UpsertMDMEnrolmentTokenUpdate(ctx, mdmdb.UpsertMDMEnrolmentTokenUpdateParams{ID: pgconv.UUID(choice), NormalisedID: channel.NormalisedID, DeviceChannelID: channel.DeviceChannelID, UserChannelID: pgconv.EmptyToNullText(channel.UserChannelID), EnrolmentType: channel.Type, Topic: pgconv.EmptyToNullText(message.Topic), PushMagic: pgconv.EmptyToNullText(message.PushMagic), TokenHex: pgconv.EmptyToNullText(message.Token.String()), LastSeenAt: now, AccessRights: []byte("[]"), ServerCapabilities: []byte("[]"), DdmClientCapabilities: []byte("{}"), Supervised: pgtype.Bool{Bool: true, Valid: provisional}, UpdatedAt: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthenticated
	}
	if err != nil {
		return userEnrollmentFenceRefusal(err)
	}
	if !nonzeroProducerID(updated.ID) || uuid.UUID(updated.ID.Bytes) != choice {
		return ErrUnauthenticated
	}
	var tallyAgrees bool
	if err = tx.QueryRow(ctx, `SELECT ($1::jsonb->>'token_update_tally')::integer=$2`, expected.enrolment.projection, updated.TokenUpdateTally).Scan(&tallyAgrees); err != nil {
		return err
	}
	if !tallyAgrees {
		return ErrUnauthenticated
	}
	expected.enrolment.projection, err = bindCreatedAt(ctx, tx, expected.enrolment.projection, updated.CreatedAt, p.bundle.enrolment.present)
	if err != nil {
		return err
	}
	// Both producer identity and channel conjunction are checked. No preselected
	// candidate or later readback is passed to the bridge as an upsert witness.
	var conjunction bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1 AND normalised_id=$2 AND device_channel_id=$3 AND user_channel_id IS NOT DISTINCT FROM $4::text AND enrolment_type=$5)`, updated.ID, channel.NormalisedID, channel.DeviceChannelID, pgconv.EmptyToNullText(channel.UserChannelID), channel.Type).Scan(&conjunction); err != nil || !conjunction {
		return ErrUnauthenticated
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask,issued_at,rights_kind) VALUES($1,$2,$3,$4) ON CONFLICT(enrolment_id) DO NOTHING`, updated.ID, rights, now, rightsKind); err != nil {
		return err
	}
	if len(message.UnlockToken) != 0 {
		params, e := escrowParams(expected.token.id, channel.DeviceChannelID, "unlock", sealedEscrow(p.sealed), now)
		if e != nil {
			return e
		}
		if err = q.UpsertMDMDeviceEscrow(ctx, params); err != nil {
			return err
		}
	}
	if op.challenge != [32]byte{} {
		if err = service.adeCore.Activate(ctx, tx, op.prepared, signer, channel.DeviceChannelID, uuid.UUID(updated.ID.Bytes)); err != nil {
			return err
		}
		if activates {
			// A proved predecessor must already exist. A native row on the same
			// channel does not, by itself, prove a migration predecessor.
			var preimageAgrees bool
			err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM mdm_ade_managed_migrations
				WHERE challenge_sha256=$1 AND predecessor_enrolment_id IS NOT NULL AND NOT $2::boolean)`, op.challenge[:], p.bundle.enrolment.present).Scan(&preimageAgrees)
			if err != nil || !preimageAgrees {
				return ErrUnauthenticated
			}
		}
	}
	if updated.TokenUpdateTally == 1 {
		if err = recordNativeAssignment(ctx, tx, choice, signer); err != nil {
			return err
		}
		if err = inventory.EnqueueEnrolmentInformation(ctx, tx, choice, instant); err != nil {
			return err
		}
		if p.bundle.enrolment.present {
			if err = wakeStandingLayerAssignments(ctx, tx, choice); err != nil {
				return err
			}
			if err = wakeOwedDeclarativeSync(ctx, tx, choice); err != nil {
				return err
			}
		}
	}
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return err
	}
	if err = compareTokenPostimage(ctx, tx, p, expected); err != nil {
		return err
	}
	var exactRights bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_issued_access_rights r WHERE enrolment_id=$1 AND rights_mask=$2 AND rights_kind=$4 AND to_jsonb(r)=$3::jsonb)`, updated.ID, rights, expectedRights, rightsKind).Scan(&exactRights); err != nil || !exactRights {
		return errIssuedRightsProvenance
	}
	if err = recheckEscrowSigner(ctx, tx, &p.preparedEscrow, der, true); err != nil {
		return err
	}
	if op.challenge != [32]byte{} && p.bundle.enrolment.present && channel.Type == "device" && channel.UserChannelID == "" && tokenUpdateAwaitingConfiguration(message.Raw) {
		if err = restoreErasedEnrolment(ctx, tx, scope, choice, instant); err != nil {
			return err
		}
	}
	// Post-enrolment setup queued in this transaction must come before this
	// call: DeviceConfigured releases the device from Setup Assistant. Apple
	// accepts AccountConfiguration only while the Mac awaits configuration.
	if queueAccountConfiguration != nil {
		if _, err = queueAccountConfiguration(ctx, tx, uuid.UUID(updated.ID.Bytes)); err != nil {
			return err
		}
	}
	if _, err = queueDeviceConfiguredTx(ctx, tx, uuid.UUID(updated.ID.Bytes), channel.Type == "device" && channel.UserChannelID == "", message.Raw, service.currentReleasePolicy(ctx, tx)); err != nil {
		return err
	}
	if err = completeProfileReturn(ctx, tx, signer, choice, updated.TokenUpdateTally == 1); err != nil {
		return err
	}
	// Keep the bridge's final current-signer and assignment check as the
	// tail of the owned transaction, after any tentative queue decision.
	if err = service.recheckCheckinADE(ctx, tx, op, signer, channel.DeviceChannelID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Every changed field is enumerated before DML. Only new-row native default
// creation times are subsequently bound from successful producer RETURNING;
// existing timestamps/UUIDs and every other field must match the preimage.
func expectTokenUpdate(ctx context.Context, tx pgx.Tx, p *preparedTokenUpdate, choice uuid.UUID, now pgtype.Timestamptz, activatesADE, provisional bool) (escrowBundle, error) {
	expected := p.bundle
	c, m := p.bundle.channel, p.request
	var base []byte
	if p.bundle.enrolment.present {
		base = p.bundle.enrolment.projection
	}
	err := tx.QueryRow(ctx, `WITH old AS (SELECT COALESCE($1::jsonb,to_jsonb(jsonb_populate_record(NULL::mdm_enrolments,jsonb_build_object('checked_out',false,'token_update_tally',0,'ddm_client_capabilities','{}'::jsonb,'ade',false)))))
 SELECT (coalesce || jsonb_build_object('id',$2::uuid,'normalised_id',$3::text,'device_channel_id',$4::text,'user_channel_id',$5::text,'enrolment_type',$6::text,'topic',$7::text,'push_magic',$8::text,'token_hex',$9::text,'enabled',true,'token_update_tally',(coalesce->>'token_update_tally')::integer+1,'last_seen_at',$10::timestamptz,'access_rights','[]'::jsonb,'server_capabilities','[]'::jsonb,'ddm_declarations_token',NULL,'updated_at',$10::timestamptz,'ade',(coalesce->>'ade')::boolean OR $11::boolean)) FROM old`, base, choice, c.NormalisedID, c.DeviceChannelID, pgconv.EmptyToNullText(c.UserChannelID), c.Type, m.Topic, m.PushMagic, m.Token.String(), now, activatesADE).Scan(&expected.enrolment.projection)
	if err != nil {
		return expected, err
	}
	if provisional {
		if err = tx.QueryRow(ctx, `SELECT $1::jsonb || jsonb_build_object('supervised',true)`, expected.enrolment.projection).Scan(&expected.enrolment.projection); err != nil {
			return expected, err
		}
	}
	expected.enrolment.present = true
	expected.enrolment.id = choice
	if len(m.UnlockToken) != 0 {
		expected.token, err = expectedEscrowToken(ctx, tx, c.DeviceChannelID, "unlock", p.sealed, now)
		if err != nil {
			return expected, err
		}
	}
	// Derive the view's exact intended target from the BEFORE device and the
	// BEFORE-constructed enrolment postimage. This is not post-write readback.
	var targets []byte
	err = tx.QueryRow(ctx, `WITH e AS (SELECT * FROM jsonb_populate_record(NULL::mdm_enrolments,$1::jsonb))
 SELECT jsonb_build_array(jsonb_build_object('enrolment_id',e.id,'normalised_id',e.normalised_id,'device_channel_id',e.device_channel_id,'user_channel_id',e.user_channel_id,'enrolment_type',e.enrolment_type,'enabled',e.enabled,'checked_out',e.checked_out,'platform',d.platform,'model_family',d.model_family,'operating_system',CASE d.platform WHEN 'macos' THEN 'macOS' WHEN 'ios' THEN 'iOS' WHEN 'tvos' THEN 'tvOS' WHEN 'watchos' THEN 'watchOS' WHEN 'visionos' THEN 'visionOS' ELSE NULL::text END,'os_version',CASE WHEN d.platform IS NOT NULL THEN d.os_version ELSE NULL::text END,'channel',CASE WHEN e.user_channel_id IS NULL THEN 'device' ELSE 'user' END,'enrollment',CASE WHEN e.enrolment_type IN ('user-enrollment','user-enrollment-device') THEN 'user' WHEN e.supervised IS TRUE THEN 'supervised' ELSE 'device' END,'scope',CASE WHEN e.user_channel_id IS NULL THEN 'system' ELSE 'user' END,'supervision_known',e.supervised IS NOT NULL,'supervised',e.supervised IS TRUE,'ade',e.ade,'shared_ipad',d.shared_ipad)) FROM e JOIN mdm_devices d USING(device_channel_id)`, expected.enrolment.projection).Scan(&targets)
	if err != nil {
		return expected, err
	}
	err = tx.QueryRow(ctx, `SELECT $1::jsonb || jsonb_build_object('targets',$2::jsonb)`, expected.lifecycle, targets).Scan(&expected.lifecycle)
	if err != nil {
		return expected, err
	}
	if c.UserChannelID != "" {
		// Creation time is retained for existing users; new defaults are bound
		// only to the actual successful UpsertMDMUser outcome.
		err = tx.QueryRow(ctx, `SELECT $1::jsonb || jsonb_build_object('user',COALESCE(NULLIF($1::jsonb->'user','null'::jsonb),to_jsonb(jsonb_populate_record(NULL::mdm_users,'{}'::jsonb))) || jsonb_build_object('user_channel_id',$2::text,'device_channel_id',$3::text,'short_name',$4::text,'long_name',$5::text,'updated_at',$6::timestamptz))`, expected.lifecycle, c.UserChannelID, c.DeviceChannelID, pgconv.EmptyToNullText(m.UserShortName), pgconv.EmptyToNullText(m.UserLongName), now).Scan(&expected.lifecycle)
	}
	return expected, err
}

func compareTokenPostimage(ctx context.Context, tx pgx.Tx, p *preparedTokenUpdate, expected escrowBundle) error {
	if !p.valid(ctx) || p.lockedTx != tx {
		return ErrUnauthenticated
	}
	actual, err := fetchEscrowBundle(ctx, tx, p.bundle.channel, p.bundle.signer, p.purpose)
	if err != nil {
		return err
	}
	if !sameEscrowBundle(actual, expected) {
		return mdmboundary.ErrEscrowUnavailable
	}
	return nil
}
