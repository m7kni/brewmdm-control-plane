package enrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"reflect"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// NewADEIdentityStore binds configuration, not readiness or issuance authority.
// LoadAuthority installs this SAME concrete store for all native SCEP roles.
func NewADEIdentityStore(pool *pgxpool.Pool, core *adebridge.BridgeCore, prep *ade.CredentialPreparation) (*PostgresIdentityStore, error) {
	if prep == nil || !prep.MatchesConfiguration(pool, prep.InstanceID()) || !core.MatchesPool(pool) || !core.MatchesPreparation(prep) {
		return nil, ErrIdentityRefused
	}
	s := &PostgresIdentityStore{pool: pool, core: core, preparation: prep}
	s.owner = s
	return s, nil
}
func (s *PostgresIdentityStore) configuredADE() bool {
	return s != nil && s.owner == s && s.preparation != nil && s.preparation.MatchesConfiguration(s.pool, s.preparation.InstanceID()) && s.core.MatchesPool(s.pool) && s.core.MatchesPreparation(s.preparation)
}
func boundedIdentityContext(ctx context.Context) bool {
	v := reflect.ValueOf(ctx)
	if !v.IsValid() || !v.Comparable() {
		return false
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		if v.IsNil() {
			return false
		}
	}
	if ctx.Err() != nil {
		return false
	}
	_, ok := ctx.Deadline()
	return ok
}
func identityCertificate(c *x509.Certificate) (*x509.Certificate, error) {
	if c == nil {
		return nil, ErrIdentityRefused
	}
	p, e := x509.ParseCertificate(bytes.Clone(c.Raw))
	if e != nil {
		return nil, ErrIdentityRefused
	}
	return p, nil
}
func finiteIdentityTime(v pgtype.Timestamptz) bool {
	return v.Valid && v.InfinityModifier == pgtype.Finite && !v.Time.IsZero()
}

type identityReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}
type identityOrigin struct {
	ade        bool
	channel    string
	server     string
	transcript []byte
	lineages   [][]byte
}

func discoverIdentityOrigin(ctx context.Context, q identityReader, digest [32]byte) (*identityOrigin, error) {
	o := &identityOrigin{}
	var bridge bool
	err := q.QueryRow(ctx, `SELECT p.challenge_sha256 IS NOT NULL,b.challenge_sha256 IS NOT NULL,COALESCE(p.claimed_udid,''),COALESCE(p.server_id,''),
 jsonb_build_object('rights',to_jsonb(r),'origin',to_jsonb(p),'bridge',to_jsonb(b))
 FROM mdm_issued_profile_rights r LEFT JOIN mdm_ade_profile_provenance p USING(challenge_sha256) LEFT JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256) WHERE r.challenge_sha256=$1`, digest[:]).Scan(&o.ade, &bridge, &o.channel, &o.server, &o.transcript)
	if err != nil || o.ade != bridge {
		return nil, ErrIdentityRefused
	}
	if o.ade {
		var candidates []byte
		err = q.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(jsonb_build_object('origin',to_jsonb(p),'bridge',to_jsonb(b)) ORDER BY p.challenge_sha256),'[]'),array_agg(p.challenge_sha256 ORDER BY p.challenge_sha256)
 FROM mdm_ade_profile_provenance p LEFT JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256)
 WHERE EXISTS(SELECT 1 FROM mdm_ade_profile_provenance current WHERE current.challenge_sha256=$1 AND ((p.server_id=current.server_id AND p.serial_number=current.serial_number) OR p.claimed_udid=current.claimed_udid))`, digest[:]).Scan(&candidates, &o.lineages)
		if err != nil || len(o.lineages) == 0 {
			return nil, ErrIdentityRefused
		}
		o.transcript = append(o.transcript, candidates...)
	}
	return o, nil
}
func refuseLegacyADE(ctx context.Context, q identityReader, digest [32]byte) error {
	o, e := discoverIdentityOrigin(ctx, q, digest)
	if e != nil || o.ade {
		return ErrIdentityRefused
	}
	return nil
}
func sameIdentityOrigin(a, b *identityOrigin) bool {
	return a != nil && b != nil && a.ade == b.ade && a.channel == b.channel && a.server == b.server && bytes.Equal(a.transcript, b.transcript)
}

// All preparation has released its pool connection before this prefix starts.
// Merge candidate and current/requested native lineages BEFORE physical targets.
func lockIdentityPrefix(ctx context.Context, tx pgx.Tx, o *identityOrigin, digest [32]byte, channel string, signer []byte) error {
	if channel != "" {
		if e := mdmboundary.LockDeviceChannel(ctx, tx, channel); e != nil {
			return e
		}
		if e := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); e != nil {
			return e
		}
	}
	current, e := discoverIdentityOrigin(ctx, tx, digest)
	if e != nil || !sameIdentityOrigin(o, current) {
		return ErrIdentityRefused
	}
	set := map[string][]byte{string(digest[:]): digest[:]}
	for _, d := range o.lineages {
		set[string(d)] = d
	}
	rows, e := tx.Query(ctx, `SELECT DISTINCT p.challenge_sha256 FROM mdm_issued_profile_identities p LEFT JOIN mdm_certificate_auth_associations a USING(certificate_sha256) WHERE a.device_channel_id=$1 OR p.certificate_sha256=$2`, channel, signer)
	if e != nil {
		return e
	}
	for rows.Next() {
		var d []byte
		if e = rows.Scan(&d); e != nil {
			rows.Close()
			return e
		}
		set[string(d)] = d
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	ordered := make([][]byte, 0, len(set))
	for _, d := range set {
		if len(d) != sha256.Size {
			return ErrIdentityRefused
		}
		ordered = append(ordered, d)
	}
	sort.Slice(ordered, func(i, j int) bool { return bytes.Compare(ordered[i], ordered[j]) < 0 })
	for _, d := range ordered {
		if e = mdmboundary.LockProfileLineage(ctx, tx, d); e != nil {
			return e
		}
	}
	if e = mdmboundary.RequireActiveProfileLineage(ctx, tx, digest[:]); e != nil {
		return e
	}
	if channel != "" {
		plan := mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel}}
		if len(signer) != 0 {
			plan.CertificateSHA256 = [][]byte{signer}
			plan.RequireIssuedIdentity = true
		}
		if _, e = mdmboundary.LockTargetMutationScope(ctx, tx, plan); e != nil {
			return e
		}
	}
	current, e = discoverIdentityOrigin(ctx, tx, digest)
	if e != nil || !sameIdentityOrigin(o, current) {
		return ErrIdentityRefused
	}
	return nil
}

type identityBirth struct{ issued, linked pgtype.Timestamptz }

func readIdentityBirth(ctx context.Context, tx pgx.Tx, digest [32]byte) (identityBirth, error) {
	var b identityBirth
	err := tx.QueryRow(ctx, `SELECT i.issued_at,p.linked_at FROM mdm_scep_identities i LEFT JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE i.certificate_sha256=$1`, digest[:]).Scan(&b.issued, &b.linked)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, nil
	}
	return b, err
}
func bindIdentityBirth(ctx context.Context, tx pgx.Tx, digest [32]byte, before identityBirth) (identityBirth, error) {
	b, err := readIdentityBirth(ctx, tx, digest)
	if err != nil || !finiteIdentityTime(b.issued) || !finiteIdentityTime(b.linked) || before.issued.Valid && b.issued != before.issued || before.linked.Valid && b.linked != before.linked {
		return identityBirth{}, ErrIdentityRefused
	}
	return b, nil
}
func recheckIssuedPostimage(ctx context.Context, tx pgx.Tx, challenge [32]byte, c *x509.Certificate, b identityBirth, channel string) error {
	digest := sha256.Sum256(c.Raw)
	var exact bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_identities i JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE i.certificate_sha256=$1 AND i.certificate_der=$2 AND i.expires_at=$3 AND i.issued_at=$4 AND i.device_channel_id IS NOT DISTINCT FROM NULLIF($7::text,'') AND i.revoked_at IS NULL AND p.challenge_sha256=$5 AND p.linked_at=$6)`, digest[:], c.Raw, c.NotAfter, b.issued, challenge[:], b.linked, channel).Scan(&exact)
	if err != nil || !exact {
		return ErrIdentityRefused
	}
	return nil
}

// consumeADE consumes one token and records its identity. issuer names the CA
// that signed the certificate: the token must have been reserved for it, and
// the identity row keeps it.
func (s *PostgresIdentityStore) consumeADE(ctx context.Context, challenge string, certificate *x509.Certificate, order *acmeOrder, issuer tokenIssuer) (accepted bool, failure error) {
	if !s.configuredADE() || !boundedIdentityContext(ctx) {
		return false, ErrIdentityRefused
	}
	cert, err := identityCertificate(certificate)
	if err != nil {
		return false, err
	}
	digest, cd := sha256.Sum256([]byte(challenge)), sha256.Sum256(cert.Raw)
	if accepted, replaceErr := s.consumeReplacement(ctx, digest, cert, order, issuer); !errors.Is(replaceErr, pgx.ErrNoRows) {
		return accepted, replaceErr
	}
	origin, err := discoverIdentityOrigin(ctx, s.pool, digest)
	if err != nil {
		return false, err
	}
	var prepared *ade.PreparedCredential
	if origin.ade {
		prepared, err = s.preparation.Prepare(ctx)
		if err != nil {
			return false, err
		}
		defer prepared.Close()
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	if origin.ade && order == nil {
		defer func() { aderefusal.RecordBridge(s.pool, digest, "scep", "", nil, failure) }()
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if !origin.ade {
		if held, heldErr := issuerHoldsGrant(ctx, tx, digest); heldErr != nil || !held {
			return false, heldErr
		}
	}
	if allowed, signedInErr := s.allowSignedInUser(ctx, tx, digest[:]); signedInErr != nil || !allowed {
		return false, signedInErr
	}
	// AcceptIssued reads bridge assignment under the sync-state fence; take it
	// before the channel, lineage and enrolment prefix, because a sync or
	// assignment writer holding that row clears enrolment rows at commit.
	if origin.ade {
		if err = adesync.HoldBridgeAssignmentFence(ctx, tx, origin.server); err != nil {
			return false, err
		}
	}
	if err = lockIdentityPrefix(ctx, tx, origin, digest, origin.channel, nil); err != nil {
		return false, err
	}
	var expires pgtype.Timestamptz
	var beforeConsumed pgtype.Timestamptz
	if err = tx.QueryRow(ctx, `SELECT expires_at,consumed_at FROM mdm_scep_challenges WHERE digest=$1 AND protocol=$2 AND issuer_id IS NOT DISTINCT FROM $3 FOR UPDATE`, digest[:], issuer.protocol(order), issuer.id()).Scan(&expires, &beforeConsumed); err != nil || !finiteIdentityTime(expires) || beforeConsumed.Valid {
		return false, ErrIdentityRefused
	}
	if active, activeErr := issuer.active(ctx, tx); activeErr != nil || !active {
		return false, activeErr
	}
	if origin.ade {
		if err = s.core.AcceptIssued(ctx, tx, prepared, digest, cd); err != nil {
			return false, err
		}
	}
	var consumed, issued, linked pgtype.Timestamptz
	// Identical native consume predicate, with its successful timestamp retained.
	err = tx.QueryRow(ctx, `UPDATE mdm_scep_challenges SET consumed_at=clock_timestamp() WHERE digest=$1 AND protocol=$2 AND issuer_id IS NOT DISTINCT FROM $3 AND consumed_at IS NULL AND expires_at>clock_timestamp() AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=digest) RETURNING consumed_at`, digest[:], issuer.protocol(order), issuer.id()).Scan(&consumed)
	if err != nil || !finiteIdentityTime(consumed) {
		return false, ErrIdentityRefused
	}
	err = tx.QueryRow(ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,issuer_id) VALUES($1,$2,$3,$4) RETURNING issued_at`, cd[:], cert.Raw, cert.NotAfter, issuer.id()).Scan(&issued)
	if err != nil || !finiteIdentityTime(issued) {
		return false, ErrIdentityRefused
	}
	err = tx.QueryRow(ctx, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) SELECT $1,challenge_sha256 FROM mdm_issued_profile_rights WHERE challenge_sha256=$2 RETURNING linked_at`, cd[:], digest[:]).Scan(&linked)
	if err != nil || !finiteIdentityTime(linked) {
		return false, ErrIdentityRefused
	}
	mode := "initial"
	if origin.ade {
		mode = "ade"
	}
	if err = order.record(ctx, tx, digest, cert, mode); err != nil {
		return false, err
	}
	if err = issuer.record(ctx, tx, cd); err != nil {
		return false, err
	}
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return false, err
	}
	if err = recheckIssuedPostimage(ctx, tx, digest, cert, identityBirth{issued, linked}, ""); err != nil {
		return false, err
	}
	var exact bool
	var now time.Time
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_challenges WHERE digest=$1 AND expires_at=$2 AND consumed_at=$3),clock_timestamp()`, digest[:], expires, consumed).Scan(&exact, &now)
	if err != nil || !exact || issuer.notYetValid(cert, now) || !now.Before(cert.NotAfter) || !now.Before(expires.Time) {
		return false, ErrIdentityRefused
	}
	if origin.ade {
		err = s.core.RecheckInitial(ctx, tx, prepared, digest)
	} else {
		var current *identityOrigin
		current, err = discoverIdentityOrigin(ctx, tx, digest)
		if err == nil && !sameIdentityOrigin(origin, current) {
			err = ErrIdentityRefused
		}
	}
	if err = adeRecheckRefusal(ctx, err); err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func renewalSigner(ctx context.Context, q identityReader, signer *x509.Certificate) ([32]byte, string, []byte, error) {
	sd := sha256.Sum256(signer.Raw)
	var digest []byte
	var channel string
	var image []byte
	err := q.QueryRow(ctx, `SELECT p.challenge_sha256,i.device_channel_id,jsonb_build_object('identity',to_jsonb(i),'link',to_jsonb(p)) FROM mdm_scep_identities i JOIN mdm_issued_profile_identities p USING(certificate_sha256) JOIN mdm_certificate_auth_associations a ON a.certificate_sha256=i.certificate_sha256 AND a.device_channel_id=i.device_channel_id
 WHERE i.certificate_sha256=$1 AND i.certificate_der=$2 AND i.revoked_at IS NULL AND i.expires_at=$3 AND i.expires_at>clock_timestamp() AND EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=i.device_channel_id AND enabled)`, sd[:], signer.Raw, signer.NotAfter).Scan(&digest, &channel, &image)
	if err != nil || len(digest) != sha256.Size || channel == "" {
		return [32]byte{}, "", nil, ErrIdentityRefused
	}
	return [32]byte(digest), channel, image, nil
}

// renewADE records a successor in its predecessor's lineage. replacement is the
// token of a delivered replacement profile, reserved for issuer; without one
// the device renewed by itself, which only the built-in CA serves.
func (s *PostgresIdentityStore) renewADE(ctx context.Context, signer, certificate *x509.Certificate, replacement *[32]byte, order *acmeOrder, issuer tokenIssuer) error {
	if !s.configuredADE() || !boundedIdentityContext(ctx) {
		return ErrIdentityRefused
	}
	predecessor, err := identityCertificate(signer)
	if err != nil {
		return err
	}
	successor, err := identityCertificate(certificate)
	if err != nil {
		return err
	}
	challenge, channel, before, err := renewalSigner(ctx, s.pool, predecessor)
	if err != nil {
		return err
	}
	origin, err := discoverIdentityOrigin(ctx, s.pool, challenge)
	if err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	sd, cd := sha256.Sum256(predecessor.Raw), sha256.Sum256(successor.Raw)
	if err = lockIdentityPrefix(ctx, tx, origin, challenge, channel, sd[:]); err != nil {
		return err
	}
	current, ch, image, err := renewalSigner(ctx, tx, predecessor)
	if err != nil || current != challenge || ch != channel || !bytes.Equal(before, image) {
		return ErrIdentityRefused
	}
	if replacement != nil {
		var der []byte
		if err = tx.QueryRow(ctx, replacementPredecessor, replacement[:], issuer.protocol(order), issuer.id()).Scan(&der); err != nil || !bytes.Equal(der, predecessor.Raw) {
			return ErrIdentityRefused
		}
		if active, activeErr := issuer.active(ctx, tx); activeErr != nil {
			return activeErr
		} else if !active {
			return errIssuerInactive
		}
		consumed, consumeErr := tx.Exec(ctx, `UPDATE mdm_scep_challenges SET consumed_at=clock_timestamp()
WHERE digest=$1 AND protocol=$2 AND issuer_id IS NOT DISTINCT FROM $3 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, replacement[:], issuer.protocol(order), issuer.id())
		if consumeErr != nil || consumed.RowsAffected() != 1 {
			return ErrIdentityRefused
		}
	}
	birth, err := readIdentityBirth(ctx, tx, cd)
	if err != nil {
		return err
	}
	var maintenance *adebridge.Maintenance
	var successorChannel string
	if origin.ade {
		// Renew owns the native successor identity/link and exact history mutations.
		// No credential preparation is attempted for active-lineage maintenance.
		maintenance, err = s.core.RenewFrom(ctx, tx, predecessor.Raw, successor.Raw, issuer.external)
		if err != nil {
			return err
		}
	} else {
		// A native RenewalReq has no delivery attempt to name its target. Bind
		// the leaf to the current signer's channel without making it current.
		if replacement == nil {
			successorChannel = channel
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id,issuer_id) VALUES($1,$2,$3,NULLIF($4::text,''),$5) ON CONFLICT(certificate_sha256) DO NOTHING`, cd[:], successor.Raw, successor.NotAfter, successorChannel, issuer.id()); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2) ON CONFLICT(certificate_sha256) DO NOTHING`, cd[:], challenge[:]); err != nil {
			return err
		}
	}
	if replacement != nil {
		bound, bindErr := tx.Exec(ctx, `UPDATE mdm_identity_renewal_attempts SET successor_sha256=$2
WHERE challenge_sha256=$1 AND successor_sha256 IS NULL`, replacement[:], cd[:])
		if bindErr != nil || bound.RowsAffected() != 1 {
			return ErrIdentityRefused
		}
	}
	if replacement != nil {
		if err = order.record(ctx, tx, *replacement, successor, "replacement"); err != nil {
			return err
		}
		if err = issuer.record(ctx, tx, cd); err != nil {
			return err
		}
	}
	birth, err = bindIdentityBirth(ctx, tx, cd, birth)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return err
	}
	if err = recheckIssuedPostimage(ctx, tx, challenge, successor, birth, successorChannel); err != nil {
		return err
	}
	current, ch, image, err = renewalSigner(ctx, tx, predecessor)
	if err != nil || current != challenge || ch != channel || !bytes.Equal(before, image) {
		return ErrIdentityRefused
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil || now.Before(predecessor.NotBefore) || !now.Before(predecessor.NotAfter) || issuer.notYetValid(successor, now) || !now.Before(successor.NotAfter) {
		return ErrIdentityRefused
	}
	if maintenance != nil {
		err = s.core.RecheckMaintenance(ctx, tx, maintenance)
	} else {
		var o *identityOrigin
		o, err = discoverIdentityOrigin(ctx, tx, challenge)
		if err == nil && !sameIdentityOrigin(origin, o) {
			err = ErrIdentityRefused
		}
	}
	if err = adeRecheckRefusal(ctx, err); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
