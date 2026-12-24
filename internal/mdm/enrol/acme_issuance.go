package enrol

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
)

// Apple silicon can report a provisioning UDID here. Only serial is shared
// between the attestation, the ADE assignment and the enrolled device.
const acmeSerialMatches = `
 NOT EXISTS (SELECT 1 FROM mdm_ade_profile_provenance p WHERE p.challenge_sha256=$1 AND p.serial_number<>$2)
 AND NOT EXISTS (SELECT 1 FROM mdm_identity_renewal_attempts a
 LEFT JOIN mdm_enrolments e ON e.id=a.enrolment_id
 LEFT JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 WHERE a.challenge_sha256=$1 AND (d.serial_number IS DISTINCT FROM $2 OR a.target_protocol<>'acme'))`

func (s *ACMEIssuer) attest(ctx context.Context, tx pgx.Tx, o *acmeOrder, digest [32]byte, now time.Time, payload []byte) error {
	var req struct {
		Object string `json:"attObj"`
	}
	if json.Unmarshal(payload, &req) != nil {
		return ErrIdentityRefused
	}
	raw, err := acmeEncoding.DecodeString(req.Object)
	if err != nil {
		return ErrIdentityRefused
	}
	ev, err := verifyAppleEvidence(raw, o.token, s.root, now)
	if err != nil {
		return err
	}
	args := []any{digest[:], ev.serial, now, ev.spki[:], ev.leaf[:], ev.root[:], ev.udid, ev.sepos, o.id, o.account}
	var tag pgconn.CommandTag
	if s.serviceIssue != nil {
		tag, err = tx.Exec(ctx, `UPDATE mdm_service_acme_orders SET status='ready',attested_at=$3,attested_serial=$2,attested_spki_sha256=$4,
 attestation_leaf_sha256=$5,attestation_root_sha256=$6,attested_udid=NULLIF($7,''),attested_sepos_version=NULLIF($8,'')
 WHERE id=$9 AND account_id=$10 AND challenge_sha256=$1 AND status='pending' AND expires_at>clock_timestamp()
 AND EXISTS (
  SELECT 1 FROM mdm_service_ca_issuance_tokens t
  JOIN mdm_enrolments e ON e.id=t.enrolment_id
  JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
  WHERE t.token_sha256=$1 AND t.protocol='acme' AND t.consumed_at IS NULL AND t.expires_at>clock_timestamp()
  AND e.enrolment_type='device' AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
  AND d.serial_number=$2
 )`, args...)
	} else {
		tag, err = tx.Exec(ctx, `UPDATE mdm_acme_orders SET status='ready',attested_at=$3,attested_serial=$2,attested_spki_sha256=$4,
 attestation_leaf_sha256=$5,attestation_root_sha256=$6,attested_udid=NULLIF($7,''),attested_sepos_version=NULLIF($8,'')
 WHERE id=$9 AND account_id=$10 AND challenge_sha256=$1 AND status='pending' AND expires_at>clock_timestamp()
 AND EXISTS (SELECT 1 FROM mdm_scep_challenges WHERE digest=$1 AND protocol='acme' AND consumed_at IS NULL)
 AND `+acmeSerialMatches, args...)
	}
	if err != nil || tag.RowsAffected() != 1 {
		return ErrIdentityRefused
	}
	o.status = "ready"
	o.attestedAt = &now
	return nil
}

func (s *ACMEIssuer) finalize(ctx context.Context, o acmeOrder, payload []byte) error {
	var req struct{ CSR string }
	if json.Unmarshal(payload, &req) != nil {
		return ErrIdentityRefused
	}
	der, err := acmeEncoding.DecodeString(req.CSR)
	if err != nil {
		return ErrIdentityRefused
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || !suppliedkey.Supported(csr.PublicKey) || csr.CheckSignature() != nil {
		return ErrIdentityRefused
	}
	spki := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || !bytes.Equal(o.spki, spki[:]) {
		return ErrIdentityRefused
	}
	if s.serviceIssue != nil {
		return s.finalizeService(ctx, o, csr)
	}
	var now time.Time
	if err = s.pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	expires := s.authority.identityExpiry(now)
	if !expires.After(now) || now.Before(s.authority.Certificate.NotBefore) {
		return ErrIdentityRefused
	}
	// The CSR proves possession. Never import requested names or extensions.
	template := &x509.Certificate{SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: o.id.String()}, NotBefore: now, NotAfter: expires, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	raw, err := x509.CreateCertificate(rand.Reader, template, s.authority.Certificate, csr.PublicKey, s.authority.Key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return err
	}
	ok, err := s.store.consumeADE(ctx, o.identifier, cert, &o, tokenIssuer{})
	if err != nil || !ok {
		return ErrIdentityRefused
	}
	return nil
}

func (o *acmeOrder) protocol() string {
	if o == nil {
		return "scep"
	}
	return "acme"
}

// The native issuer owns commit. Only a ready order for this exact account,
// challenge and leaf key may advance with the immutable receipt and audit row.
func (o *acmeOrder) record(ctx context.Context, tx pgx.Tx, digest [32]byte, cert *x509.Certificate, mode string) error {
	if o == nil {
		return nil
	}
	cd := sha256.Sum256(cert.Raw)
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	var serial string
	err := tx.QueryRow(ctx, `UPDATE mdm_acme_orders SET status='valid',certificate_sha256=$1
 WHERE id=$2 AND account_id=$3 AND challenge_sha256=$4 AND attested_spki_sha256=$5 AND status='ready' AND expires_at>clock_timestamp()
 RETURNING attested_serial`, cd[:], o.id, o.account, digest[:], spki[:]).Scan(&serial)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO mdm_acme_enrolment_attestations(certificate_sha256,order_id,challenge_sha256,attestation_format,
 attested_spki_sha256,attested_serial,attested_udid,attested_sepos_version,attestation_leaf_sha256,attestation_root_sha256,freshness_verified_at)
 SELECT certificate_sha256,id,challenge_sha256,'apple',attested_spki_sha256,attested_serial,attested_udid,attested_sepos_version,
 attestation_leaf_sha256,attestation_root_sha256,attested_at FROM mdm_acme_orders
 WHERE id=$3 AND challenge_sha256=$1 AND attested_serial=$2 AND `+acmeSerialMatches, digest[:], serial, o.id)
	if err != nil || tag.RowsAffected() != 1 {
		return ErrIdentityRefused
	}
	return audit.NewPostgresAppender().Append(ctx, tx, audit.NewMDMEnrolmentACMEIdentityIssuedEvent(o.id, cd, mode))
}
