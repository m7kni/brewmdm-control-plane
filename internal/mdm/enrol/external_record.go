package enrol

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// errIssuerInactive reports a renewal whose issuer was retired while its CA was
// answering.
var errIssuerInactive = errors.New("enrolment issuer is no longer active")

// tokenIssuer names the CA a one-time token was reserved for. The zero value
// is the built-in CA; anything else is an operator's own CA.
type tokenIssuer struct{ external uuid.UUID }

func (issuer tokenIssuer) isExternal() bool { return issuer.external != uuid.Nil }

// protocol is the token's protocol value, which fences the issuance paths
// from each other.
func (issuer tokenIssuer) protocol(order *acmeOrder) string {
	if issuer.isExternal() {
		return "scep-external"
	}
	return order.protocol()
}

// challengeProtocol is the protocol value of a renewal's token, from the
// payload family its replacement profile carries.
func (issuer tokenIssuer) challengeProtocol(family string) string {
	if issuer.isExternal() {
		return "scep-external"
	}
	return family
}

// id is the issuer column of the token and of the identity it becomes: NULL
// for the built-in CA.
func (issuer tokenIssuer) id() pgtype.UUID {
	return pgtype.UUID{Bytes: issuer.external, Valid: issuer.isExternal()}
}

// notYetValid reports a certificate whose validity has not begun. An
// operator's CA keeps its own clock, and the relay has already bounded how far
// ahead of this server it may run, so only a built-in certificate is held to
// the database clock here.
func (issuer tokenIssuer) notYetValid(certificate *x509.Certificate, now time.Time) bool {
	return !issuer.isExternal() && now.Before(certificate.NotBefore)
}

// active reports whether the issuer may still give out identities. An operator's
// CA is held against a retirement or a replacement until the transaction ends,
// so a certificate is never recorded for an issuer the Owner has switched off.
// The built-in CA is always active.
func (issuer tokenIssuer) active(ctx context.Context, tx pgx.Tx) (bool, error) {
	if !issuer.isExternal() {
		return true, nil
	}
	var active bool
	err := tx.QueryRow(ctx, `SELECT true FROM mdm_enrolment_issuers WHERE id=$1 AND state='active' FOR SHARE`, issuer.id()).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return active, err
}

// record appends the fact that an operator's CA issued this identity. The
// built-in paths record nothing here.
func (issuer tokenIssuer) record(ctx context.Context, tx pgx.Tx, certificate [32]byte) error {
	if !issuer.isExternal() {
		return nil
	}
	return audit.NewPostgresAppender().Append(ctx, tx, audit.NewMDMEnrolmentExternalIdentityIssuedEvent(issuer.external, certificate))
}

// ConsumeAndRecordExternal consumes a token reserved for an operator's CA and
// records the certificate that CA issued, in one transaction, with the same
// enrolment checks as ConsumeAndRecord. It reports false when the token is no
// longer usable, or when the issuer was retired while its CA was answering. The
// token must have been reserved for exactly this issuer.
func (store *PostgresIdentityStore) ConsumeAndRecordExternal(ctx context.Context, token string, issuer uuid.UUID, certificate *x509.Certificate) (bool, error) {
	if store == nil || store.pool == nil || !ExternalToken(token) || issuer == uuid.Nil || certificate == nil {
		return false, nil
	}
	reserved := tokenIssuer{external: issuer}
	if store.core != nil {
		return store.consumeADE(ctx, token, certificate, nil, reserved)
	}
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The order of the checks and locks is ConsumeAndRecord's.
	digest := sha256.Sum256([]byte(token))
	if held, err := issuerHoldsGrant(ctx, tx, digest); err != nil || !held {
		return false, err
	}
	if allowed, err := store.allowSignedInUser(ctx, tx, digest[:]); err != nil || !allowed {
		return false, err
	}
	if err := mdmboundary.LockProfileLineage(ctx, tx, digest[:]); err != nil {
		return false, err
	}
	if err := mdmboundary.RequireActiveProfileLineage(ctx, tx, digest[:]); err != nil {
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return false, nil
		}
		return false, err
	}
	if err := refuseLegacyADE(ctx, tx, digest); err != nil {
		return false, err
	}
	if active, err := reserved.active(ctx, tx); err != nil || !active {
		return false, err
	}
	consumed, err := tx.Exec(ctx, `UPDATE mdm_scep_challenges SET consumed_at=clock_timestamp()
WHERE digest=$1 AND protocol=$2 AND issuer_id=$3 AND consumed_at IS NULL AND expires_at>clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=digest)`, digest[:], reserved.protocol(nil), reserved.id())
	if err != nil || consumed.RowsAffected() != 1 {
		return false, err
	}
	certificateDigest := sha256.Sum256(certificate.Raw)
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,issuer_id) VALUES($1,$2,$3,$4)`,
		certificateDigest[:], certificate.Raw, certificate.NotAfter, reserved.id()); err != nil {
		return false, err
	}
	linked, err := tx.Exec(ctx, `INSERT INTO mdm_issued_profile_identities (certificate_sha256, challenge_sha256)
SELECT $1, challenge_sha256 FROM mdm_issued_profile_rights WHERE challenge_sha256 = $2`, certificateDigest[:], digest[:])
	if err != nil {
		return false, err
	}
	if linked.RowsAffected() != 1 {
		return false, ErrIdentityRefused
	}
	if err := reserved.record(ctx, tx, certificateDigest); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}
