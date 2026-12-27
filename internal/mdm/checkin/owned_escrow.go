package checkin

import (
	"bytes"
	"context"
	"crypto/x509"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/mdm"
)

func (service *PostgresService) lockPreparedEscrow(ctx context.Context, tx pgx.Tx, p *preparedEscrow) error {
	if !p.valid(ctx, p.purpose) {
		return ErrUnauthenticated
	}
	if err := lockMDMDeviceChannel(ctx, tx, p.bundle.channel.DeviceChannelID); err != nil {
		return err
	}
	if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{p.bundle.channel.DeviceChannelID}, CertificateSHA256: [][]byte{p.bundle.signer[:]}, RequireIssuedIdentity: true}); err != nil {
		return err
	}
	// A profile return never participates in bootstrap escrow, including after completion or certificate renewal.
	id, err := profileReturnForSigner(ctx, tx, p.bundle.signer)
	if err != nil {
		return err
	}
	if id != uuid.Nil {
		return ErrUnauthenticated
	}
	return lockEscrowEnvelope(ctx, tx, p)
}

// No pool, callback or crypto is reachable from this supplied-tx observation.
// The owned caller holds the channel/lineage/target prefix, has opened these
// relations before writes/flush, and retains the request's original signer.
func recheckEscrowSigner(ctx context.Context, tx pgx.Tx, p *preparedEscrow, der []byte, enabled bool) error {
	if !p.valid(ctx, p.purpose) || p.lockedTx != tx {
		return ErrUnauthenticated
	}
	var valid bool
	var now time.Time
	err := tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM mdm_certificate_auth_associations a
 JOIN mdm_scep_identities i USING(certificate_sha256)
 JOIN mdm_issued_profile_identities l USING(certificate_sha256)
 WHERE a.device_channel_id=$1 AND a.certificate_sha256=$2 AND i.device_channel_id=$1
 AND i.certificate_der=$3 AND i.certificate_sha256=sha256($3::bytea)
 AND i.revoked_at IS NULL AND i.expires_at>clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$1)
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=l.challenge_sha256)
 AND (NOT $4::boolean OR EXISTS(SELECT 1 FROM mdm_enrolments e WHERE e.normalised_id=$5 AND e.device_channel_id=$1 AND e.enabled AND NOT e.checked_out))),clock_timestamp()`, p.bundle.channel.DeviceChannelID, p.bundle.signer[:], der, enabled, p.bundle.channel.NormalisedID).Scan(&valid, &now)
	if err != nil {
		return err
	}
	if !valid || now.Before(p.notBefore) || !now.Before(p.notAfter) {
		return ErrUnauthenticated
	}
	return nil
}

func sealedEscrow(s brewcrypto.SealedEndpointSecret) mdmboundary.EscrowCiphertext {
	return mdmboundary.EscrowCiphertext{DEKGeneration: s.DEKGeneration, AADVersion: s.AADVersion, Nonce: s.Nonce, Ciphertext: s.Ciphertext, Tag: s.Tag}
}

// Construct the exact intended row BEFORE the write, never from its readback.
func expectedEscrowToken(ctx context.Context, tx pgx.Tx, channel, kind string, sealed brewcrypto.SealedEndpointSecret, now pgtype.Timestamptz) (escrowSelected, error) {
	s := escrowSelected{id: escrowRecordID(kind, channel), present: true, sealed: sealed}
	err := tx.QueryRow(ctx, `SELECT jsonb_build_object('id',$1::uuid,'device_channel_id',$2::text,'token_kind',$3::text,'dek_generation',$4::integer,'aad_version',$5::smallint,'nonce',$6::bytea,'ciphertext',$7::bytea,'tag',$8::bytea,'updated_at',$9::timestamptz)`, s.id, channel, kind, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, now).Scan(&s.projection)
	return s, err
}

func compareOwnedEscrow(ctx context.Context, tx pgx.Tx, p *preparedEscrow, expected escrowBundle) error {
	if !p.valid(ctx, p.purpose) || p.lockedTx != tx {
		return ErrUnauthenticated
	}
	b, err := fetchEscrowBundle(ctx, tx, p.bundle.channel, p.bundle.signer, p.purpose)
	if err != nil {
		return err
	}
	if !sameEscrowBundle(b, expected) {
		return mdmboundary.ErrEscrowUnavailable
	}
	return nil
}

func (service *PostgresService) SetBootstrapTokenWithCertificate(ctx context.Context, cert *x509.Certificate, message *mdm.SetBootstrapToken) error {
	return retryOwnedTokenWrite(ctx, func() error { return service.setBootstrapTokenOnce(ctx, cert, message) })
}

func (service *PostgresService) setBootstrapTokenOnce(ctx context.Context, cert *x509.Certificate, message *mdm.SetBootstrapToken) error {
	if service.escrow == nil || cert == nil {
		return ErrUnauthenticated
	}
	der := append([]byte(nil), cert.Raw...)
	p, err := service.escrow.prepareSetBootstrap(ctx, der, message)
	if err != nil {
		return err
	}
	defer p.close()
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = service.lockPreparedEscrow(ctx, tx, &p.preparedEscrow); err != nil {
		return err
	}
	if err = compareBootstrapLocked(ctx, tx, p); err != nil {
		return err
	}
	if err = recheckEscrowSigner(ctx, tx, &p.preparedEscrow, der, false); err != nil {
		return err
	}
	var instant time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&instant); err != nil {
		return err
	}
	now := pgconv.Timestamptz(instant.UTC())
	expected := p.bundle
	expected.token, err = expectedEscrowToken(ctx, tx, p.bundle.channel.DeviceChannelID, "bootstrap", p.sealed, now)
	if err != nil {
		return err
	}
	params, err := escrowParams(expected.token.id, p.bundle.channel.DeviceChannelID, "bootstrap", sealedEscrow(p.sealed), now)
	if err != nil {
		return err
	}
	if err = mdmdb.New(tx).UpsertMDMDeviceEscrow(ctx, params); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return err
	}
	if !p.valid(ctx) {
		return ErrUnauthenticated
	}
	if err = compareOwnedEscrow(ctx, tx, &p.preparedEscrow, expected); err != nil {
		return err
	}
	if err = recheckEscrowSigner(ctx, tx, &p.preparedEscrow, der, false); err != nil {
		return err
	}
	// Check expiry after escrow writes and any deferred waits. Refusal rolls
	// back both the fresh ciphertext and the handoff transition.
	if err = completeADEReturnEscrow(ctx, tx, p, der); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (service *PostgresService) GetBootstrapTokenWithCertificate(ctx context.Context, cert *x509.Certificate, message *mdm.GetBootstrapToken) ([]byte, error) {
	if service.escrow == nil || cert == nil {
		return nil, ErrUnauthenticated
	}
	der := append([]byte(nil), cert.Raw...)
	p, err := service.escrow.prepareGetBootstrap(ctx, der, message)
	if err != nil {
		return nil, err
	}
	defer p.close()
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = service.lockPreparedEscrow(ctx, tx, &p.preparedEscrow); err != nil {
		return nil, err
	}
	if err = compareBootstrapLocked(ctx, tx, p); err != nil {
		return nil, err
	}
	if err = recheckEscrowSigner(ctx, tx, &p.preparedEscrow, der, true); err != nil {
		return nil, err
	}
	var body []byte
	p.material.mu.Lock()
	if p.valid(ctx) {
		body = bytes.Clone(p.material.bootstrap)
	} else {
		err = ErrUnauthenticated
	}
	p.material.mu.Unlock()
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			clear(body)
		}
	}()
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return nil, err
	}
	if !p.valid(ctx) {
		return nil, ErrUnauthenticated
	}
	if err = compareOwnedEscrow(ctx, tx, &p.preparedEscrow, p.bundle); err != nil {
		return nil, err
	}
	if err = recheckEscrowSigner(ctx, tx, &p.preparedEscrow, der, true); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	keep = true
	return body, nil
}

// An absent origin is an explicit manual selection, never a fallback from an
// ADE error. Both constructors use this guard before native authority DML.
func rejectUnconfiguredADE(ctx context.Context, tx pgx.Tx, digest []byte) error {
	var origin bool
	// Product assembly installs this relation with the root-owned schema. The
	// legacy constructor predates that schema; to_regclass is observation only.
	var relation *string
	if err := tx.QueryRow(ctx, `SELECT to_regclass('mdm_ade_profile_provenance')::text`).Scan(&relation); err != nil {
		return err
	}
	if relation == nil {
		return nil
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_profile_provenance p JOIN mdm_issued_profile_identities i USING(challenge_sha256) WHERE i.certificate_sha256=$1)`, digest).Scan(&origin); err != nil {
		return err
	}
	if origin {
		return ErrUnauthenticated
	}
	return nil
}
