package enrol

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net/url"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// ServiceACMEPath is the device-origin route prefix for service certificate orders.
const ServiceACMEPath = "/mdm/v1/service-ca/acme/"

// ServiceACMEIssue consumes an issuance token and records the leaf in tx.
// The handler has checked the CSR's signature and matched the public key to
// Apple's attestation. The callback checks current eligibility and the attested
// serial against the live enrolment and returns the leaf and issuing intermediate.
type ServiceACMEIssue func(ctx context.Context, tx pgx.Tx, tokenDigest []byte, serial string, csr *x509.CertificateRequest) (leaf, issuer *x509.Certificate, err error)

// NewServiceACMEIssuer uses the pinned Apple attestation root and a separate
// service order store. It shares protocol handling and account keys with enrolment.
func NewServiceACMEIssuer(origin string, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, issue ServiceACMEIssue) (*ACMEIssuer, error) {
	root, err := pinnedAppleRoot()
	if err != nil {
		return nil, ErrIdentityServiceUnavailable
	}
	return NewServiceACMEIssuerWithAttestationRoot(origin, pool, custody, issue, root)
}

// NewServiceACMEIssuerWithAttestationRoot accepts explicit trust for a synthetic
// device fixture. The serving composition must use NewServiceACMEIssuer.
func NewServiceACMEIssuerWithAttestationRoot(origin string, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, issue ServiceACMEIssue, root *x509.Certificate) (*ACMEIssuer, error) {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		pool == nil || custody == nil || issue == nil || root == nil || !root.IsCA {
		return nil, ErrIdentityServiceUnavailable
	}
	return &ACMEIssuer{
		base: parsed.Scheme + "://" + parsed.Host + ServiceACMEPath, path: ServiceACMEPath,
		pool: pool, custody: custody, root: root, serviceIssue: issue,
	}, nil
}

// Keep each issuer's SQL literal at its call site so the query registry
// can attribute service and enrolment operations separately.
func serviceOrderExpiry(ctx context.Context, tx pgx.Tx, digest []byte) pgx.Row {
	return tx.QueryRow(ctx, `SELECT expires_at FROM mdm_service_ca_issuance_tokens
 WHERE token_sha256=$1 AND protocol='acme' AND consumed_at IS NULL AND expires_at>clock_timestamp()`, digest)
}

func insertServiceOrder(ctx context.Context, tx pgx.Tx, args []any) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_service_acme_orders(id,account_id,challenge_sha256,authz_id,challenge_id,challenge_token,expires_at,
 identifier_dek_generation,identifier_aad_version,identifier_nonce,identifier_ciphertext,identifier_tag)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, args...)
	return err
}

func serviceOrderResource(ctx context.Context, tx pgx.Tx, account uuid.UUID, kind string, id uuid.UUID) pgx.Row {
	return tx.QueryRow(ctx, `SELECT o.id,o.account_id,o.authz_id,o.challenge_id,o.challenge_token,o.status,o.expires_at,
 o.identifier_dek_generation,o.identifier_aad_version,o.identifier_nonce,o.identifier_ciphertext,o.identifier_tag,
 o.attested_at,o.attested_spki_sha256,o.certificate_der,clock_timestamp(),o.challenge_sha256,o.issuer_der
 FROM mdm_service_acme_orders o
 WHERE o.account_id=$1 AND o.expires_at>clock_timestamp()
 AND CASE $2::text WHEN 'authz' THEN o.authz_id WHEN 'chall' THEN o.challenge_id ELSE o.id END=$3`, account, kind, id)
}

func serviceAccountOrders(ctx context.Context, pool *pgxpool.Pool, account uuid.UUID) (pgx.Rows, error) {
	return pool.Query(ctx, `SELECT id FROM mdm_service_acme_orders
 WHERE account_id=$1 AND expires_at>clock_timestamp()
 ORDER BY expires_at DESC, id DESC LIMIT $2`, account, acmeIngressLimits.AccountOrdersLimit)
}

func (s *ACMEIssuer) finalizeService(ctx context.Context, o acmeOrder, csr *x509.CertificateRequest) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		digest := sha256.Sum256([]byte(o.identifier))
		var serial string
		if err := tx.QueryRow(ctx, `SELECT attested_serial FROM mdm_service_acme_orders
 WHERE id=$1 AND account_id=$2 AND challenge_sha256=$3 AND attested_spki_sha256=$4 AND status='ready'
 AND expires_at>clock_timestamp() FOR UPDATE`, o.id, o.account, digest[:], o.spki).Scan(&serial); err != nil {
			return err
		}
		leaf, issuer, err := s.serviceIssue(ctx, tx, digest[:], serial, csr)
		if err != nil {
			return err
		}
		if leaf == nil || issuer == nil || len(leaf.Raw) == 0 || len(issuer.Raw) == 0 {
			return ErrIdentityRefused
		}
		tag, err := tx.Exec(ctx, `UPDATE mdm_service_acme_orders SET status='valid',certificate_der=$2,issuer_der=$3
 WHERE id=$1 AND status='ready' AND expires_at>clock_timestamp()`, o.id, leaf.Raw, issuer.Raw)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrIdentityRefused
		}
		return nil
	})
}
