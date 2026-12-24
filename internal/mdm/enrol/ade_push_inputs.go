package enrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// PreparedADEPushInputs owns public, request-local inputs and the ORIGINAL
// exact selector/custody images. It never contains a push private key.
type PreparedADEPushInputs struct {
	owner               *PreparedADEPushInputs
	ctx                 context.Context
	pool                *pgxpool.Pool
	coordinate, custody []byte
	custodyID           uuid.UUID
	topic               string
	leaf                *x509.Certificate
}

// PrepareADEPushInputs authenticates only the existing encrypted certificate,
// outside all held actor/channel resources. No Load/PublicKey/private-key open.
func PrepareADEPushInputs(ctx context.Context, pool *pgxpool.Pool, manager *brewcrypto.InstanceDEKManager, topic string) (*PreparedADEPushInputs, error) {
	if topic == "" {
		return nil, identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	push, err := prepareCurrentADEPushInputs(ctx, pool, manager, topic)
	return push, adeStage(obs.StepADEEnrolPushPrepare, err)
}

func prepareCurrentADEPushInputs(ctx context.Context, pool *pgxpool.Pool, manager *brewcrypto.InstanceDEKManager, expectedTopic string) (*PreparedADEPushInputs, error) {
	if !boundedIdentityContext(ctx) || pool == nil || manager == nil {
		return nil, identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	p := &PreparedADEPushInputs{ctx: ctx, pool: pool}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, adeStage(obs.StepADEEnrolPushPrepare, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var reference, version, selectedTopic string
	var expires time.Time
	err = tx.QueryRow(ctx, `SELECT to_jsonb(c),secret_reference,secret_version_locator,push_topic,expires_at FROM mdm_instance_credentials c WHERE credential_kind='push-certificate'`).Scan(&p.coordinate, &reference, &version, &selectedTopic, &expires)
	if err != nil {
		return nil, adeStage(obs.StepADEEnrolPushPrepare, err)
	}
	idText, ok := strings.CutPrefix(reference, "postgres:mdm-push-custody:")
	id, e := canonicalid.Read(idText)
	if !ok || e != nil || version != "2" || (expectedTopic != "" && selectedTopic != expectedTopic) {
		return nil, identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	p.custodyID = id
	p.topic = selectedTopic
	var certificateID uuid.UUID
	var custodyVersion int16
	var publicDER, publicDigest, certificateDigest []byte
	var sealed brewcrypto.SealedMDMPushCredential
	err = tx.QueryRow(ctx, `SELECT to_jsonb(c),custody_version,certificate_record_id,public_key_der,public_key_digest,certificate_digest,dek_generation,aad_version,certificate_nonce,certificate_ciphertext,certificate_tag FROM mdm_push_custody c WHERE custody_id=$1`, id).Scan(&p.custody, &custodyVersion, &certificateID, &publicDER, &publicDigest, &certificateDigest, &sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	if err != nil {
		return nil, adeStage(obs.StepADEEnrolPushPrepare, err)
	}
	if custodyVersion != 2 || certificateID == uuid.Nil || !bytes.Equal(publicDigest, hashADEPublic(publicDER)) {
		return nil, identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, adeStage(obs.StepADEEnrolPushPrepare, err)
	}
	// The pool-backed manager is reached only after the short read has released
	// its connection; MaxConns1 cannot re-enter a held transaction here.
	raw, err := manager.OpenMDMPushCredential(ctx, certificateID.String(), sealed)
	if err != nil {
		return nil, adeStage(obs.StepADEEnrolPushPrepare, err)
	}
	defer clear(raw)
	if !bytes.Equal(certificateDigest, hashADEPublic(raw)) {
		return nil, identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	public, err := x509.ParsePKIXPublicKey(publicDER)
	if err != nil {
		return nil, identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	facts, err := onboarding.ParsePushCertificate(raw, public, time.Now().UTC())
	if err != nil || facts.Topic != selectedTopic || !facts.ExpiresAt.Equal(expires.UTC()) {
		return nil, identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	p.leaf, err = x509.ParseCertificate(bytes.Clone(facts.DER))
	if err != nil || !boundedIdentityContext(ctx) {
		return nil, identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	p.owner = p
	return p, nil
}

func hashADEPublic(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
func (p *PreparedADEPushInputs) valid(ctx context.Context, pool *pgxpool.Pool) bool {
	return p != nil && p.owner == p && p.pool == pool && boundedIdentityContext(ctx) && ctx == p.ctx && p.leaf != nil
}

// PublicCertificate returns an independent PUBLIC leaf; it grants no authority
// without this same closed prepared owner at the issuer's held comparisons.
func (p *PreparedADEPushInputs) PublicCertificate() *x509.Certificate {
	if p == nil || p.owner != p || p.leaf == nil {
		return nil
	}
	c, err := x509.ParseCertificate(bytes.Clone(p.leaf.Raw))
	if err != nil {
		return nil
	}
	return c
}

// HeldPublicCertificate returns the prepared public leaf only after locking
// and comparing the original selector and custody in the issuing transaction.
func (p *PreparedADEPushInputs) HeldPublicCertificate(ctx context.Context, tx pgx.Tx, pool *pgxpool.Pool, topic string) (*x509.Certificate, error) {
	if !p.valid(ctx, pool) || p.topic != topic || p.compare(ctx, tx, true) != nil {
		return nil, ErrIdentityServiceUnavailable
	}
	return p.PublicCertificate(), nil
}

func (p *PreparedADEPushInputs) compare(ctx context.Context, tx pgx.Tx, lock bool) error {
	if p == nil || !p.valid(ctx, p.pool) || tx == nil {
		return identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	suffix := ""
	if lock {
		suffix = " FOR SHARE"
	}
	var coordinate, custody []byte
	// Lock the singleton selector, never a successor discovered after the wait.
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(c) FROM mdm_instance_credentials c WHERE credential_kind='push-certificate'`+suffix).Scan(&coordinate); err != nil {
		return adeStage(obs.StepADEEnrolPushPrepare, err)
	}
	if !bytes.Equal(coordinate, p.coordinate) {
		return identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushCustodyChanged)
	}
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(c) FROM mdm_push_custody c WHERE custody_id=$1`+suffix, p.custodyID).Scan(&custody); err != nil {
		return adeStage(obs.StepADEEnrolPushPrepare, err)
	}
	if !bytes.Equal(custody, p.custody) {
		return identityRefused(obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushCustodyChanged)
	}
	return nil
}
