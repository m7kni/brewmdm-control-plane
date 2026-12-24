package adebridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/authenticatemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func parsedCertificate(der []byte) (*x509.Certificate, [32]byte, error) {
	digest := sha256.Sum256(der)
	certificate, err := x509.ParseCertificate(der)
	if err != nil || len(der) == 0 {
		return nil, digest, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	return certificate, digest, nil
}

func (c *BridgeCore) maintenance(ctx context.Context, tx pgx.Tx, kind string, l *lockedOrigin, post projection) *Maintenance {
	m := &Maintenance{core: c, ctx: ctx, tx: tx, kind: kind, origin: l.origin, before: l.projection, expected: []projection{post}}
	m.owner = m
	context.AfterFunc(ctx, func() { m.closed.Store(true) })
	return m
}

// A provisional active SQL postimage never changes the original operation
// class. This lookup neither revalidates nor clears that initial operation.
func (c *BridgeCore) hasInitial(ctx context.Context, tx pgx.Tx, challenge [32]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.initial[initialKey{ctx, tx, challenge}] != nil
}

// Renew stores a successor identity in the SAME immutable challenge lineage.
// Its return is non-bearer provisional state, not SCEP delivery permission.
func (c *BridgeCore) Renew(ctx context.Context, tx pgx.Tx, predecessorDER, successorDER []byte) (*Maintenance, error) {
	return c.RenewFrom(ctx, tx, predecessorDER, successorDER, uuid.Nil)
}

// RenewFrom is Renew for a successor that the given operator's CA issued. The
// identity row names that issuer; uuid.Nil is the built-in CA.
func (c *BridgeCore) RenewFrom(ctx context.Context, tx pgx.Tx, predecessorDER, successorDER []byte, issuer uuid.UUID) (*Maintenance, error) {
	if c.enter(ctx, tx) != nil {
		return nil, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	return c.renewLocked(ctx, tx, predecessorDER, successorDER, pgtype.UUID{Bytes: issuer, Valid: issuer != uuid.Nil})
}
func (c *BridgeCore) renewLocked(ctx context.Context, tx pgx.Tx, predecessorDER, successorDER []byte, issuer pgtype.UUID) (*Maintenance, error) {
	_, predecessor, err := parsedCertificate(predecessorDER)
	if err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	successorCert, successor, err := parsedCertificate(successorDER)
	if err != nil || predecessor == successor {
		return nil, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	hint, err := originForSigner(ctx, tx, predecessor)
	if err != nil || hint.projection.state != "active" || c.hasInitial(ctx, tx, hint.origin.challenge) {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	l, err := c.lifecycleOrigin(ctx, tx, hint.origin.challenge, hint.origin.udid)
	if err != nil || !equalProjection(l.projection, hint.projection) || !equalOrigin(l.origin, hint.origin) {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	signer, generation, err := boundTuple(ctx, tx, l, predecessor)
	if err != nil || !bytes.Equal(signer.certificate.Raw, predecessorDER) || l.projection.actual == nil || !activeEnrolment(ctx, tx, l, *l.projection.actual) {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	// Open complete fixed renewal/tail inputs before DML. Identity conflict is
	// never repaired by overwriting DER, revocation, binding or another lineage.
	var exists bool
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_bridge_renewals WHERE successor_certificate_sha256=$1)`, successor[:]).Scan(&exists) != nil || exists {
		return nil, refused(obs.CauseADEEnrolBridgeOperationDuplicated)
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !signer.currentAt(now) || !issuer.Valid && now.Before(successorCert.NotBefore) || !now.Before(successorCert.NotAfter) {
		return nil, refused(obs.CauseADEEnrolBridgeExpired)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,issuer_id) VALUES($1,$2,$3,$4) ON CONFLICT(certificate_sha256) DO NOTHING`, successor[:], successorDER, successorCert.NotAfter, issuer); err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2) ON CONFLICT(certificate_sha256) DO NOTHING`, successor[:], l.origin.challenge[:]); err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	var exact bool
	if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_identities i JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE i.certificate_sha256=$1 AND i.certificate_der=$2 AND i.expires_at=$3 AND i.revoked_at IS NULL AND i.device_channel_id IS NULL AND p.challenge_sha256=$4)`, successor[:], successorDER, successorCert.NotAfter, l.origin.challenge[:]).Scan(&exact) != nil || !exact {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_renewals(successor_certificate_sha256,predecessor_certificate_sha256,challenge_sha256,device_channel_id,authentication_generation,actual_enrolment_id,accepted_at) VALUES($1,$2,$3,$4,$5,$6,$7)`, successor[:], predecessor[:], l.origin.challenge[:], l.origin.udid, generation, *l.projection.actual, now); err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	post := l.projection
	post.revision++
	post.updated = now
	detail := eventDetail{renewal: append([]byte(nil), successor[:]...)}
	if advanceEvent(ctx, tx, l.projection, post, "renewed", detail) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	m := c.maintenance(ctx, tx, "renewed", l, post)
	m.detail = detail
	m.signer = predecessor
	m.external = issuer.Valid
	m.successor = successor
	m.signerDER = append([]byte(nil), predecessorDER...)
	m.successorDER = append([]byte(nil), successorDER...)
	m.enrolment = post.actual
	return m, nil
}

// acceptActiveRenewalLocked validates actual raw bytes independently before its
// non-decoder mutation stage. There is no caller-created identity/authority DTO.
func (c *BridgeCore) acceptActiveRenewalLocked(ctx context.Context, tx pgx.Tx, signer [32]byte, channel string, raw []byte) (AuthDisposition, error) {
	if c.enter(ctx, tx) != nil {
		return "", refused(obs.CauseADEEnrolBridgePrecondition)
	}
	hint, err := originForSigner(ctx, tx, signer)
	if err != nil || hint.origin.udid != channel || hint.projection.state != "active" {
		return "", refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	identity, err := authenticatemessage.Decode(raw, hint.origin.udid)
	if err != nil || identity.UDID != hint.origin.udid || identity.SerialNumber != nil && *identity.SerialNumber != hint.origin.serial || !observedSerialMatches(ctx, tx, hint.origin) {
		return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	m, err := c.attachRenewalLocked(ctx, tx, signer, channel)
	if err != nil || c.RecheckMaintenance(ctx, tx, m) != nil {
		return "", refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	return AuthRenewalAttached, nil
}

// attachRenewalLocked is the NON-DECODER mutation stage. The eventual frozen
// Authenticate entry must first use its accepted raw presence/duplicate guard.
// There is intentionally no public alternate Authenticate/attachment route.
func (c *BridgeCore) attachRenewalLocked(ctx context.Context, tx pgx.Tx, signer [32]byte, channel string) (*Maintenance, error) {
	if c.enter(ctx, tx) != nil || !exactASCII(channel, 255) {
		return nil, refused(obs.CauseADEEnrolBridgePrecondition)
	}
	hint, err := originForSigner(ctx, tx, signer)
	if err != nil || hint.projection.state != "active" {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	l, err := c.lifecycleOrigin(ctx, tx, hint.origin.challenge, channel)
	if err != nil || !equalProjection(l.projection, hint.projection) || !equalOrigin(l.origin, hint.origin) || len(l.projection.current) != 32 || bytes.Equal(l.projection.current, signer[:]) {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	predecessor := [32]byte(l.projection.current)
	old, generation, err := boundTuple(ctx, tx, l, predecessor)
	if err != nil || l.projection.actual == nil || !activeEnrolment(ctx, tx, l, *l.projection.actual) {
		return nil, refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	var der []byte
	var expires time.Time
	if tx.QueryRow(ctx, `SELECT i.certificate_der,i.expires_at FROM mdm_ade_bridge_renewals r
 JOIN mdm_scep_identities i ON i.certificate_sha256=r.successor_certificate_sha256
 JOIN mdm_issued_profile_identities p ON p.certificate_sha256=i.certificate_sha256 AND p.challenge_sha256=r.challenge_sha256
 WHERE r.successor_certificate_sha256=$1 AND r.predecessor_certificate_sha256=$2 AND r.challenge_sha256=$3 AND r.device_channel_id=$4 AND r.authentication_generation=$5 AND r.actual_enrolment_id=$6 AND i.revoked_at IS NULL AND i.device_channel_id IS NULL`, signer[:], predecessor[:], l.origin.challenge[:], channel, generation, *l.projection.actual).Scan(&der, &expires) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	cert, digest, err := parsedCertificate(der)
	if err != nil || digest != signer || !expires.Equal(cert.NotAfter) {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !old.currentAt(now) || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, refused(obs.CauseADEEnrolBridgeExpired)
	}
	// Replace, NEVER add a second current association. All issued identity/link
	// history remains. This preserves exact-one ArchiveIssuedRights cardinality.
	result, err := tx.Exec(ctx, `DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id=$1 AND certificate_sha256=$2`, channel, predecessor[:])
	if err != nil || result.RowsAffected() != 1 {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	result, err = tx.Exec(ctx, `UPDATE mdm_scep_identities SET device_channel_id=$1 WHERE certificate_sha256=$2 AND device_channel_id IS NULL AND revoked_at IS NULL`, channel, signer[:])
	if err != nil || result.RowsAffected() != 1 {
		return nil, refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256,created_at) VALUES($1,$2,$3)`, channel, signer[:], now); err != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	post := l.projection
	post.revision++
	post.current = append([]byte(nil), signer[:]...)
	post.updated = now
	detail := eventDetail{renewal: append([]byte(nil), signer[:]...)}
	if advanceEvent(ctx, tx, l.projection, post, "renewal-attached", detail) != nil {
		return nil, refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	m := c.maintenance(ctx, tx, "renewal-attached", l, post)
	m.detail = detail
	m.signer = predecessor
	m.successor = signer
	m.signerDER = append([]byte(nil), old.certificate.Raw...)
	m.successorDER = append([]byte(nil), der...)
	m.enrolment = post.actual
	return m, nil
}

// RecheckActive is read-only over the caller's already-held lifecycle prefix.
// It deliberately does not require current ADE custody, sync age or an initial
// pending deadline. It cannot promote an in-flight initial operation.
func (c *BridgeCore) RecheckActive(ctx context.Context, tx pgx.Tx, signer [32]byte, channel string) error {
	if c.enter(ctx, tx) != nil || !exactASCII(channel, 255) || signer == [32]byte{} {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	l, err := originForSigner(ctx, tx, signer)
	if err != nil || l.origin.udid != channel || l.projection.state != "active" || l.projection.actual == nil {
		return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
	}
	c.mu.Lock()
	op := c.initial[initialKey{ctx, tx, l.origin.challenge}]
	c.mu.Unlock()
	if op != nil {
		return c.RecheckInitial(ctx, tx, op.prepared, l.origin.challenge)
	}
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return refused(obs.CauseADEEnrolBridgeSchemaUnavailable)
	}
	certificate, _, err := boundTuple(ctx, tx, l, signer)
	if err != nil || !activeEnrolment(ctx, tx, l, *l.projection.actual) {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !certificate.currentAt(now) {
		return refused(obs.CauseADEEnrolBridgeExpired)
	}
	return nil
}

// RecheckMaintenance consumes a private operation, not an output permission.
// Flush precedes all final freshness checks; only the owned outer Commit may
// follow a successful final tail. Failed/cancelled handles cannot be retried.
func (c *BridgeCore) RecheckMaintenance(ctx context.Context, tx pgx.Tx, m *Maintenance) error {
	if c.enter(ctx, tx) != nil || m == nil || m.owner != m || m.core != c || m.ctx != ctx || m.tx != tx || !m.closed.CompareAndSwap(false, true) {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	// Refuse rather than delegate an initial tail whose expected revision may
	// already differ. Retirement's origin is channel-only, so cover its entire
	// recorded lineage set as well as ordinary maintenance postimages.
	if c.hasInitial(ctx, tx, m.origin.challenge) {
		return refused(obs.CauseADEEnrolBridgeOperationDuplicated)
	}
	for _, p := range m.expected {
		if c.hasInitial(ctx, tx, p.challenge) {
			return refused(obs.CauseADEEnrolBridgeOperationDuplicated)
		}
	}
	for _, challenge := range m.lineages {
		if c.hasInitial(ctx, tx, challenge) {
			return refused(obs.CauseADEEnrolBridgeOperationDuplicated)
		}
	}
	if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return refused(obs.CauseADEEnrolBridgeSchemaUnavailable)
	}
	for _, p := range m.expected {
		if !sameProjection(ctx, tx, p) || !sameEvent(ctx, tx, p, m.kind, m.detail) {
			return refused(obs.CauseADEEnrolBridgeCandidatesChanged)
		}
	}
	if m.kind == "retired" {
		return c.recheckRetirement(ctx, tx, m)
	}
	if len(m.expected) != 1 {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	l := &lockedOrigin{origin: m.origin, projection: m.expected[0]}
	current := m.signer
	if m.kind == "renewal-attached" {
		current = m.successor
	}
	certificate, generation, err := boundTuple(ctx, tx, l, current)
	if err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if m.kind == "checked-out" {
		if !checkoutPostimage(ctx, tx, m) {
			return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
	} else {
		if m.enrolment == nil || !activeEnrolment(ctx, tx, l, *m.enrolment) || !sameRenewal(ctx, tx, m, generation) {
			return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
	}
	// Bind exact retained input DER again; no association-only proof and no
	// implicit current ADE token requirements for maintenance/termination.
	if m.kind == "checked-out" && !bytes.Equal(certificate.certificate.Raw, m.signerDER) {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	var other *x509.Certificate
	if m.kind == "renewed" || m.kind == "renewal-attached" {
		var der []byte
		var expiry time.Time
		digest := m.successor
		expected := m.successorDER
		if m.kind == "renewal-attached" {
			digest = m.signer
			expected = m.signerDER
		}
		if tx.QueryRow(ctx, `SELECT i.certificate_der,i.expires_at FROM mdm_scep_identities i JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE i.certificate_sha256=$1 AND p.challenge_sha256=$2 AND i.revoked_at IS NULL`, digest[:], m.origin.challenge[:]).Scan(&der, &expiry) != nil || !bytes.Equal(der, expected) {
			return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		parsed, d, e := parsedCertificate(der)
		if e != nil || d != digest || !parsed.NotAfter.Equal(expiry) {
			return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		other = parsed
		if m.kind == "renewed" && !bytes.Equal(certificate.certificate.Raw, m.signerDER) || m.kind == "renewal-attached" && !bytes.Equal(certificate.certificate.Raw, m.successorDER) {
			return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
	}
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || !certificate.currentAt(now) || other != nil && (!m.external && now.Before(other.NotBefore) || !now.Before(other.NotAfter)) {
		return refused(obs.CauseADEEnrolBridgeExpired)
	}
	return nil
}

func sameEvent(ctx context.Context, tx pgx.Tx, p projection, kind string, d eventDetail) bool {
	var valid bool
	return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_bridge_events WHERE challenge_sha256=$1 AND revision=$2 AND kind=$3 AND renewal_certificate_sha256 IS NOT DISTINCT FROM $4::bytea AND successor_challenge_sha256 IS NOT DISTINCT FROM $5::bytea AND retirement_id IS NOT DISTINCT FROM $6::uuid AND reason IS NOT DISTINCT FROM $7::text)`, p.challenge[:], p.revision, kind, d.renewal, d.successor, d.retirement, d.reason).Scan(&valid) == nil && valid
}
func sameRenewal(ctx context.Context, tx pgx.Tx, m *Maintenance, generation uuid.UUID) bool {
	var valid bool
	return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_bridge_renewals r JOIN mdm_scep_identities i ON i.certificate_sha256=r.successor_certificate_sha256 JOIN mdm_issued_profile_identities p ON p.certificate_sha256=i.certificate_sha256 AND p.challenge_sha256=r.challenge_sha256 WHERE r.successor_certificate_sha256=$1 AND r.predecessor_certificate_sha256=$2 AND r.challenge_sha256=$3 AND r.device_channel_id=$4 AND r.authentication_generation=$5 AND r.actual_enrolment_id=$6 AND i.certificate_der=$7 AND i.revoked_at IS NULL AND (($8='renewed' AND i.device_channel_id IS NULL) OR ($8='renewal-attached' AND i.device_channel_id=$4)))`, m.successor[:], m.signer[:], m.origin.challenge[:], m.origin.udid, generation, m.enrolment, m.successorDER, m.kind).Scan(&valid) == nil && valid
}
