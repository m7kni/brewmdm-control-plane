package checkin

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// These are exact SQL-choice transcripts, including NULL/ABSENT choices. JSONB
// projections retain all persisted columns, not just rows later used for crypto.
// They contain ciphertext and public lifecycle metadata, never opened material.
type escrowBundle struct {
	envelope  txentry.EnvelopeSnapshot
	channel   mdmboundary.EnrolmentChannel
	signer    [32]byte
	lifecycle []byte
	enrolment escrowEnrolment
	token     escrowSelected
	plan      escrowPlan
	wifi      escrowSelected
}
type escrowEnrolment struct {
	projection []byte
	id         uuid.UUID
	present    bool
}
type escrowSelected struct {
	projection []byte
	id         uuid.UUID
	present    bool
	sealed     brewcrypto.SealedEndpointSecret
}
type escrowPlan struct {
	projection      []byte
	id              uuid.UUID
	present         bool
	appPreservation bool
	wifiDigest      []byte
}

// A reader is private and used only outside resource callbacks. Locked compare
// callers supply their existing transaction, never a late pool acquisition.
type escrowReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func fetchEscrowEnvelope(ctx context.Context, r escrowReader, lock bool) (txentry.EnvelopeSnapshot, error) {
	var e txentry.EnvelopeSnapshot
	sql := `SELECT instance_id::text,envelope_revision,dek_generation,wrapping_key_version,aad_version,nonce,ciphertext,tag FROM instance_dek_envelopes WHERE singleton`
	if lock {
		sql += ` FOR SHARE`
	}
	err := r.QueryRow(ctx, sql).Scan(&e.InstanceID, &e.Revision, &e.DEKGeneration, &e.WrappingKeyVersion, &e.AADVersion, &e.Nonce, &e.Ciphertext, &e.Tag)
	return e, err
}

func fetchEscrowBundle(ctx context.Context, tx pgx.Tx, channel mdmboundary.EnrolmentChannel, signer [32]byte, purpose escrowPurpose) (escrowBundle, error) {
	b := escrowBundle{channel: channel, signer: signer}
	var err error
	b.envelope, err = fetchEscrowEnvelope(ctx, tx, false)
	if err != nil {
		return b, err
	}
	var instance string
	if err = tx.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		return b, err
	}
	if instance != b.envelope.InstanceID {
		return b, mdmboundary.ErrEscrowUnavailable
	}
	// Channel, all current associations, exact signer, its issued challenge and
	// lineage barrier, and channel retirement are independent presence witnesses.
	// The device projection includes the actual authentication generation. RTS
	// additionally depends on the complete target projection, not eligibility here.
	err = tx.QueryRow(ctx, `SELECT jsonb_build_object(
 'device',(SELECT to_jsonb(d) FROM mdm_devices d WHERE d.device_channel_id=$1),
 'user',(SELECT to_jsonb(u) FROM mdm_users u WHERE u.user_channel_id=NULLIF($3,'') AND u.device_channel_id=$1),
 'associations',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.certificate_sha256) FROM mdm_certificate_auth_associations a WHERE a.device_channel_id=$1),
 'identity',(SELECT to_jsonb(i) FROM mdm_scep_identities i WHERE i.certificate_sha256=$2),
 'issued',(SELECT to_jsonb(i) FROM mdm_issued_profile_identities i WHERE i.certificate_sha256=$2),
 'challenge',(SELECT to_jsonb(c) FROM mdm_scep_challenges c JOIN mdm_issued_profile_identities i ON i.challenge_sha256=c.digest WHERE i.certificate_sha256=$2),
 'rights',(SELECT to_jsonb(r) FROM mdm_issued_profile_rights r JOIN mdm_issued_profile_identities i USING(challenge_sha256) WHERE i.certificate_sha256=$2),
 'retiredChannel',(SELECT to_jsonb(r) FROM mdm_retired_device_channels r WHERE r.device_channel_id=$1),
 'retiredLineage',(SELECT to_jsonb(r) FROM mdm_retired_profile_lineages r JOIN mdm_issued_profile_identities i USING(challenge_sha256) WHERE i.certificate_sha256=$2),
 'targets',(SELECT jsonb_agg(to_jsonb(t) ORDER BY t.enrolment_id) FROM mdm_enrolment_validation_target t JOIN mdm_enrolments e ON e.id=t.enrolment_id WHERE e.normalised_id=$4))`, channel.DeviceChannelID, signer[:], channel.UserChannelID, channel.NormalisedID).Scan(&b.lifecycle)
	if err != nil {
		return b, err
	}
	var device, kind string
	var user *string
	err = tx.QueryRow(ctx, `SELECT to_jsonb(e),id,device_channel_id,user_channel_id,enrolment_type FROM mdm_enrolments e WHERE normalised_id=$1`, channel.NormalisedID).Scan(&b.enrolment.projection, &b.enrolment.id, &device, &user, &kind)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return b, err
	}
	b.enrolment.present = err == nil
	if b.enrolment.present && (device != channel.DeviceChannelID || kind != channel.Type || (user == nil) != (channel.UserChannelID == "") || user != nil && *user != channel.UserChannelID) {
		return b, mdmboundary.ErrEscrowUnavailable
	}
	kind = "bootstrap"
	if purpose == escrowTokenUpdate {
		kind = "unlock"
	}
	if purpose != escrowRTS {
		b.token, err = fetchEscrowToken(ctx, tx, channel.DeviceChannelID, kind)
		return b, err
	}
	// This is exactly the production whole-choice order, not a lookup by old ID.
	// Even an absent enrolment/plan is an actual negative selector result.
	err = tx.QueryRow(ctx, `SELECT to_jsonb(p),p.id,p.app_preservation,p.wifi_sha256 FROM mdm_return_to_service_plans p WHERE p.enrolment_id=$1 AND p.device_channel_id=$2 AND $3::boolean ORDER BY (state='approved') DESC,approved_at DESC,id DESC LIMIT 1`, b.enrolment.id, channel.DeviceChannelID, b.enrolment.present).Scan(&b.plan.projection, &b.plan.id, &b.plan.appPreservation, &b.plan.wifiDigest)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return b, err
	}
	b.plan.present = err == nil
	if !b.plan.present {
		return b, nil
	}
	b.wifi, err = fetchEscrowWiFi(ctx, tx, b.plan.id)
	if err != nil {
		return b, err
	}
	if b.plan.appPreservation {
		b.token, err = fetchEscrowToken(ctx, tx, channel.DeviceChannelID, "bootstrap")
	}
	return b, err
}
func fetchEscrowToken(ctx context.Context, r escrowReader, channel, kind string) (escrowSelected, error) {
	var s escrowSelected
	err := r.QueryRow(ctx, `SELECT to_jsonb(e),id,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_device_escrow e WHERE device_channel_id=$1 AND token_kind=$2`, channel, kind).Scan(&s.projection, &s.id, &s.sealed.DEKGeneration, &s.sealed.AADVersion, &s.sealed.Nonce, &s.sealed.Ciphertext, &s.sealed.Tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	s.present = err == nil
	if err == nil && s.id != escrowRecordID(kind, channel) {
		return s, mdmboundary.ErrEscrowUnavailable
	}
	return s, err
}
func fetchEscrowWiFi(ctx context.Context, r escrowReader, plan uuid.UUID) (escrowSelected, error) {
	var s escrowSelected
	err := r.QueryRow(ctx, `SELECT to_jsonb(w),record_id,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_return_to_service_wifi w WHERE plan_id=$1`, plan).Scan(&s.projection, &s.id, &s.sealed.DEKGeneration, &s.sealed.AADVersion, &s.sealed.Nonce, &s.sealed.Ciphertext, &s.sealed.Tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	s.present = err == nil
	if err == nil && s.id != rtsWiFiRecordID(plan) {
		return s, mdmboundary.ErrEscrowUnavailable
	}
	return s, err
}
func sameEscrowBundle(a, b escrowBundle) bool { return reflect.DeepEqual(a, b) }

// authenticateEscrowBundle is a closed cryptographic operation over preloaded
// bytes. It cannot read SQL, resolve a key, or acquire a connection. Its outputs
// are operation-local and provisional, never current signer/actor authority.
func authenticateEscrowBundle(ctx context.Context, c *brewcrypto.TxCipher, scope *txentry.EnvelopeScope, p *preparedEscrow, input []byte) error {
	p.material.mu.Lock()
	defer p.material.mu.Unlock()
	var err error
	switch p.purpose {
	case escrowTokenUpdate, escrowSetBootstrap:
		if len(input) != 0 {
			kind := "bootstrap"
			if p.purpose == escrowTokenUpdate {
				kind = "unlock"
			}
			p.sealed, err = c.SealMDMEscrow(ctx, scope, escrowRecordID(kind, p.bundle.channel.DeviceChannelID).String(), input)
		}
	case escrowGetBootstrap, escrowRTS:
		if p.bundle.token.present {
			p.material.bootstrap, err = c.OpenMDMEscrow(ctx, scope, p.bundle.token.id.String(), p.bundle.token.sealed)
			if err != nil {
				return err
			}
		}
		if p.purpose == escrowRTS && p.bundle.wifi.present {
			p.material.wifi, err = c.OpenMDMEscrow(ctx, scope, p.bundle.wifi.id.String(), p.bundle.wifi.sealed)
			if err == nil && !reflect.DeepEqual(sha256Bytes(p.material.wifi), p.bundle.plan.wifiDigest) {
				return mdmboundary.ErrEscrowUnavailable
			}
		}
	default:
		return mdmboundary.ErrEscrowUnavailable
	}
	return err
}
func sha256Bytes(b []byte) []byte { d := sha256.Sum256(b); return d[:] }
