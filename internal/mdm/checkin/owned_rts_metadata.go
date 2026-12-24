package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// rtsMetadata is a private discovery transcript, not prepared material, an
// actor/outer-transaction capability or a crypto-error-to-false permission.
// It reads precisely through the native early-return branch: ineligibility
// never opens the plan, envelope or secret relations or enters key custody.
type rtsMetadata struct {
	owner                      *rtsMetadata
	service                    *PostgresService
	ctx                        context.Context
	request                    *ReturnToServiceRequest
	digest                     [32]byte
	purpose                    string
	der                        []byte
	instance                   string
	lifecycle, enrolment, plan []byte
	signer                     mdmdb.GetMDMReturnToServiceSignerRow
	planID                     pgtype.UUID
	state, reason              string
	approved                   []byte
	approvedAt, expiresAt      pgtype.Timestamptz
	hasPlan                    bool
	notBefore, notAfter        time.Time
}

func (m *rtsMetadata) valid(ctx context.Context, service *PostgresService) bool {
	if m == nil || m.owner != m || m.purpose != "return-to-service-metadata" || service == nil || m.service != service || m.request == nil || !comparableEscrowContext(ctx) || !comparableEscrowContext(m.ctx) || ctx != m.ctx || ctx.Err() != nil {
		return false
	}
	if _, ok := ctx.Deadline(); !ok {
		return false
	}
	digest, err := escrowRequestDigest(m.request)
	return err == nil && digest == m.digest
}

func (service *PostgresService) discoverRTSMetadata(ctx context.Context, der []byte, request *ReturnToServiceRequest) (*rtsMetadata, error) {
	if service.escrow == nil || !service.escrow.configured() || !comparableEscrowContext(ctx) || ctx.Err() != nil || request == nil {
		return nil, ErrUnauthenticated
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, ErrUnauthenticated
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	m := &rtsMetadata{service: service, ctx: ctx, request: request, purpose: "return-to-service-metadata", der: bytes.Clone(der), notBefore: cert.NotBefore, notAfter: cert.NotAfter}
	m.owner = m
	m.digest, err = escrowRequestDigest(request)
	if err != nil {
		return nil, err
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = m.read(ctx, tx); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	if !m.valid(ctx, service) {
		return nil, ErrUnauthenticated
	}
	return m, nil
}

func (m *rtsMetadata) read(ctx context.Context, tx pgx.Tx) error {
	if err := m.readSigner(ctx, tx); err != nil {
		return err
	}
	if m.reason != "" {
		return nil
	}
	return m.readPlan(ctx, tx)
}

func (m *rtsMetadata) readSigner(ctx context.Context, tx pgx.Tx) error {
	if !m.valid(ctx, m.service) {
		return ErrUnauthenticated
	}
	if err := tx.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&m.instance); err != nil {
		return err
	}
	if !m.service.escrow.MatchesConfiguration(m.service.pool, m.instance) {
		return ErrUnauthenticated
	}
	signer := sha256.Sum256(m.der)
	channel := m.request.UDID
	q := mdmdb.New(tx)
	var err error
	m.signer, err = q.GetMDMReturnToServiceSigner(ctx, mdmdb.GetMDMReturnToServiceSignerParams{DeviceChannelID: channel, CertificateSha256: signer[:], CertificateDer: m.der})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthenticated
	}
	if err != nil {
		return err
	}
	// This matches the relevant C/U projection of the normal RTS preparation,
	// without its E or ciphertext relations. Ineligible stops before plan reads.
	err = tx.QueryRow(ctx, `SELECT jsonb_build_object(
 'device',(SELECT to_jsonb(d) FROM mdm_devices d WHERE d.device_channel_id=$1),
 'user',NULL,
 'associations',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.certificate_sha256) FROM mdm_certificate_auth_associations a WHERE a.device_channel_id=$1),
 'identity',(SELECT to_jsonb(i) FROM mdm_scep_identities i WHERE i.certificate_sha256=$2),
 'issued',(SELECT to_jsonb(i) FROM mdm_issued_profile_identities i WHERE i.certificate_sha256=$2),
 'retiredChannel',(SELECT to_jsonb(r) FROM mdm_retired_device_channels r WHERE r.device_channel_id=$1),
 'retiredLineage',(SELECT to_jsonb(r) FROM mdm_retired_profile_lineages r JOIN mdm_issued_profile_identities i USING(challenge_sha256) WHERE i.certificate_sha256=$2),
 'targets',(SELECT jsonb_agg(to_jsonb(t) ORDER BY t.enrolment_id) FROM mdm_enrolment_validation_target t JOIN mdm_enrolments e ON e.id=t.enrolment_id WHERE e.normalised_id=$1)),
 (SELECT to_jsonb(e) FROM mdm_enrolments e WHERE normalised_id=$1)`, channel, signer[:]).Scan(&m.lifecycle, &m.enrolment)
	if err != nil {
		return err
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if now.Before(m.notBefore) || !now.Before(m.notAfter) {
		return ErrUnauthenticated
	}
	m.reason = ""
	if !rtsEligible(m.signer) {
		m.reason = "ineligible"
	}
	return nil
}

func (m *rtsMetadata) readPlan(ctx context.Context, tx pgx.Tx) error {
	if !m.valid(ctx, m.service) || !rtsEligible(m.signer) {
		return ErrUnauthenticated
	}
	signer := sha256.Sum256(m.der)
	channel := m.request.UDID
	var now time.Time
	err := tx.QueryRow(ctx, `SELECT to_jsonb(p),id,state,approved_certificate_sha256,approved_at,expires_at FROM mdm_return_to_service_plans p WHERE enrolment_id=$1 AND device_channel_id=$2 ORDER BY (state='approved') DESC,approved_at DESC,id DESC LIMIT 1`, m.signer.ID, channel).Scan(&m.plan, &m.planID, &m.state, &m.approved, &m.approvedAt, &m.expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		m.reason = "no-plan"
		return nil
	}
	if err != nil {
		return err
	}
	m.hasPlan = true
	if m.state != "approved" {
		m.reason = m.state
		if m.reason == "consumed" {
			m.reason = "already-consumed"
		}
		return nil
	}
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	switch {
	case !now.Before(m.expiresAt.Time):
		m.reason = "expired"
	case !bytes.Equal(m.approved, signer[:]):
		m.reason = "digest-mismatch"
	case !m.approvedAt.Valid || !m.expiresAt.Valid || now.Before(m.approvedAt.Time) || m.expiresAt.Time.Sub(m.approvedAt.Time) > time.Duration(returnToServiceLimits.MaximumPlanLifetimeSeconds)*time.Second:
		m.reason = "ineligible"
	default:
		// A bare agent-use foreign key does not authorise preparation.
		return requireRTSApproval(ctx, tx, m.planID)
	}
	return nil
}

// Compare only already-opened metadata. In particular, negative->positive
// changes REFUSE; they cannot trigger normal preparation while holding locks.
func (m *rtsMetadata) compare(ctx context.Context, tx pgx.Tx, service *PostgresService) error {
	if !m.valid(ctx, service) {
		return ErrUnauthenticated
	}
	fresh := &rtsMetadata{service: service, ctx: ctx, request: m.request, purpose: m.purpose, digest: m.digest, der: m.der, notBefore: m.notBefore, notAfter: m.notAfter}
	fresh.owner = fresh
	if err := fresh.readSigner(ctx, tx); err != nil {
		return err
	}
	if m.instance != fresh.instance || !reflect.DeepEqual(m.signer, fresh.signer) || !bytes.Equal(m.lifecycle, fresh.lifecycle) || !bytes.Equal(m.enrolment, fresh.enrolment) {
		return ErrUnauthenticated
	}
	// Reject a changed target BEFORE opening the newly relevant plan relation.
	if rtsEligible(m.signer) {
		if err := fresh.readPlan(ctx, tx); err != nil {
			return err
		}
	}
	if !bytes.Equal(m.plan, fresh.plan) || m.hasPlan != fresh.hasPlan {
		return ErrUnauthenticated
	}
	if m.reason != "" && m.reason != fresh.reason {
		return ErrUnauthenticated
	}
	// Passage of time may expire a formerly positive plan. Native expiry remains
	// a negative transition, never a path to decrypt/prepare inside this owner.
	if m.reason == "" && fresh.reason != "" && fresh.reason != "expired" {
		return ErrUnauthenticated
	}
	return nil
}

// Prepared C also records challenge/rights. Native early-negative selection
// never reads those unused relations. For positive matching only, compare the
// common exact projection; the normal preparation retains its additional C.
func sameRTSLifecycleMetadata(metadata, prepared []byte) bool {
	var a, b map[string]json.RawMessage
	if json.Unmarshal(metadata, &a) != nil || json.Unmarshal(prepared, &b) != nil {
		return false
	}
	delete(b, "challenge")
	delete(b, "rights")
	return reflect.DeepEqual(a, b)
}
func (m *rtsMetadata) matchesPrepared(ctx context.Context, p *preparedRTS) bool {
	return m.valid(ctx, m.service) && m.reason == "" && p != nil && p.valid(ctx) && m.instance == p.bundle.envelope.InstanceID && sameRTSLifecycleMetadata(m.lifecycle, p.bundle.lifecycle) && bytes.Equal(m.enrolment, p.bundle.enrolment.projection) && bytes.Equal(m.plan, p.bundle.plan.projection)
}
