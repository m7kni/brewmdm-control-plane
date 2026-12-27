package enrolmentlife

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

// Config is composed only by the server, never from an Owner request. Custody
// must be the current encrypted instance custody; there is no filesystem fallback.
type Config struct {
	Pool    *pgxpool.Pool
	Audit   audit.Appender
	Custody *onboarding.PostgresCustody
	Signer  enrol.ProfileSigner
	// SigningChain is ordered signer first, instance trust anchor last.
	SigningChain                   []*x509.Certificate
	Topic                          string
	CheckInURL, ServerURL, SCEPURL *url.URL
	// Organization optionally answers, through the issuing transaction, the
	// organisation name an issued profile shows. Nil, or an empty answer, leaves
	// it out.
	Organization func(context.Context, pgx.Tx) string
}
type Service struct {
	config  Config
	adeCore *adebridge.BridgeCore
}

func New(config Config) (*Service, error) {
	if config.Pool == nil || config.Audit == nil || config.Custody == nil || config.Signer == nil || len(config.SigningChain) == 0 {
		return nil, ErrUnavailable
	}
	return &Service{config: config}, nil
}

// auditAppender lets the inactive-retirement service share this service's audit
// appender instead of being composed with a second one.
func (s *Service) auditAppender() audit.Appender {
	if s == nil {
		return nil
	}
	return s.config.Audit
}

func requireBrowserLifecycleRequest(ctx context.Context, tx pgx.Tx, r IssueRequest) (time.Time, error) {
	if r.IdempotencyDigest == [32]byte{} || r.RequestFingerprint == [32]byte{} {
		return time.Time{}, ErrForbidden
	}
	return fresh(ctx, tx, r.OwnerUserID, r.SessionID)
}

// fresh is the enrolment lifecycle authority (its name predates #1550):
// identity.manage on the normal signed-in Owner or Admin session. Profile issue,
// enrolment retirement, inactive retirement and channel release are routine.
func fresh(ctx context.Context, tx pgx.Tx, owner, session uuid.UUID) (time.Time, error) {
	if owner == uuid.Nil || session == uuid.Nil {
		return time.Time{}, ErrForbidden
	}
	check := auth.RequireRoutineSessionCapability
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, ErrUnavailable
	}
	if err := check(ctx, tx, owner, session, now, authz.IdentityManage); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, ErrForbidden
		}
		return time.Time{}, ErrUnavailable
	}
	return oidcOwner(ctx, tx, owner, session, check, now)
}

const (
	retireAgentOperation             = "POST /api/v1/mdm/enrolment-retirements"
	releaseAgentOperation            = "POST /api/v1/mdm/enrolment-channel-releases"
	holdEndAgentOperation            = "POST /api/v1/mdm/enrolment-hold-ends"
	inactiveApplyAgentOperation      = "POST /api/v1/mdm/inactive-retirement/retirements"
	inactiveCandidatesAgentOperation = "GET /api/v1/mdm/inactive-retirement/candidates"
	inactiveReadAgentOperation       = "GET /api/v1/mdm/inactive-retirement/settings"
	inactiveWriteAgentOperation      = "PUT /api/v1/mdm/inactive-retirement/settings"
)

// requireLifecycleAuthority keeps the browser check and binds a delegated
// operation to its recorded method and route, not just the shared capability.
func requireLifecycleAuthority(ctx context.Context, tx pgx.Tx, r IssueRequest, operations ...string) (time.Time, error) {
	actor, delegated := auth.AdmittedAgent(ctx)
	if !delegated {
		return requireBrowserLifecycleRequest(ctx, tx, r)
	}
	if r.SessionID != uuid.Nil || r.OwnerUserID == uuid.Nil || actor.UserID != r.OwnerUserID.String() || r.IdempotencyDigest == [32]byte{} || r.RequestFingerprint == [32]byte{} {
		return time.Time{}, ErrForbidden
	}
	err := auth.RequireAgentGrant(ctx, tx, actor, authz.IdentityManage, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return time.Time{}, ErrForbidden
	}
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	var now time.Time
	err = tx.QueryRow(ctx, `SELECT clock_timestamp() FROM api_token_audit_events WHERE id=$1 AND request_operation=ANY($2::text[])`, actor.AgentGrant.UseID, operations).Scan(&now)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrForbidden
	}
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now.UTC(), nil
}

// oidcOwner closes the lifecycle authority under OIDC session authority: the
// same administrative rule, on the session's OIDC provenance that check has
// just proved, revalidated at a time read after the authority-row waits.
func oidcOwner(ctx context.Context, tx pgx.Tx, owner, session uuid.UUID, check func(context.Context, pgx.Tx, uuid.UUID, uuid.UUID, time.Time, authz.Capability) error, now time.Time) (time.Time, error) {
	err := auth.RequireAdministrativeSession(ctx, tx, owner.String(), session.String())
	if err == nil {
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return time.Time{}, ErrUnavailable
		}
		err = check(ctx, tx, owner, session, now, authz.IdentityManage)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) || errors.Is(err, auth.ErrOwnerSessionUnavailable) || errors.Is(err, auth.ErrOwnerSessionForbidden) {
		return time.Time{}, ErrForbidden
	}
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now.UTC(), nil
}

func lockKey(ctx context.Context, tx pgx.Tx, domain string, digest [32]byte) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, domain+hex.EncodeToString(digest[:]))
	return err
}
func validCertificates(now time.Time, certificates ...*x509.Certificate) bool {
	for _, c := range certificates {
		if c == nil || now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			return false
		}
	}
	return len(certificates) > 0
}

// A signer returning bytes is not proof that it signed the requested profile.
// Bind both the content and the complete embedded certificate set to the current
// instance authority, and verify the signature/chain at database time. No system
// roots or CMS-provided trust anchor can authorize another signer.
func verifyProfile(profile enrol.Profile, chain []*x509.Certificate, now time.Time) bool {
	return enrol.VerifyProfile(profile, chain, now)
}

func (s *Service) Issue(ctx context.Context, r IssueRequest) (IssueResult, error) {
	if s == nil || s.config.Pool == nil {
		return IssueResult{}, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := s.config.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return IssueResult{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	result, err := s.issueTx(ctx, tx, r, issueAuthority, nil)
	if err != nil || result.Delivery != "issued" {
		return result, err
	}
	if tx.Commit(ctx) != nil {
		clear(result.Profile)
		return IssueResult{}, ErrUnavailable
	}
	return result, nil
}

// ObserveReturnIssuer checks routine profile issuance authority for
// advisory Return to Service choices, in a read-only snapshot. It does not test
// the destructive route's step-up window. An agent credential also needs its
// enrolment profile permission, as RequireReturnIssuer checks again.
func ObserveReturnIssuer(ctx context.Context, tx pgx.Tx, reader auth.Session) error {
	actor, session, err := auth.OperationIdentity(reader)
	if err != nil || reader.ReadGrant != nil {
		return ErrForbidden
	}
	if grant := reader.AgentGrant; grant != nil {
		err := auth.RequireEnrolmentProfileIssuer(ctx, tx, actor, grant.TokenID, grant.UseID, false)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return ErrUnavailable
		}
		return nil
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return ErrUnavailable
	}
	if err := auth.RequireSessionCapabilityRead(ctx, tx, actor, session, now, authz.IdentityManage); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	if err := auth.RequireOIDCAdministrativeSessionRead(ctx, tx, actor, session, now); err != nil {
		return ErrForbidden
	}
	return nil
}

// RequireReturnIssuer checks the secondary profile right on the destructive
// route's original credential use, including on receipt replay.
func RequireReturnIssuer(ctx context.Context, tx pgx.Tx, r IssueRequest) (time.Time, error) {
	actor, delegated := auth.AdmittedAgent(ctx)
	if !delegated {
		return requireBrowserLifecycleRequest(ctx, tx, r)
	}
	if r.SessionID != uuid.Nil || actor.UserID != r.OwnerUserID.String() || auth.RequireAgentGrant(ctx, tx, actor, authz.DeviceDestructive, true, authz.IdentityManage) != nil || auth.RequireEnrolmentProfileIssuer(ctx, tx, r.OwnerUserID, actor.AgentGrant.TokenID, actor.AgentGrant.UseID, true) != nil {
		return time.Time{}, ErrForbidden
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now.UTC(), nil
}

// IssueReturnTx shares the Owner issuer, budget and audit but never commits
// independently or returns bytes from a previous issuance.
func (s *Service) IssueReturnTx(ctx context.Context, tx pgx.Tx, r IssueRequest, push *enrol.PreparedADEPushInputs) (IssueResult, error) {
	if s == nil || tx == nil || push == nil || r.Platform != enrol.PlatformIOS {
		return IssueResult{}, ErrUnavailable
	}
	result, err := s.issueTx(ctx, tx, r, RequireReturnIssuer, push)
	if err == nil && result.Delivery != "issued" {
		return IssueResult{}, ErrUnavailable
	}
	return result, err
}

func (s *Service) issueTx(ctx context.Context, tx pgx.Tx, r IssueRequest, authority func(context.Context, pgx.Tx, IssueRequest) (time.Time, error), push *enrol.PreparedADEPushInputs) (IssueResult, error) {
	// The route refuses an unnamed or unknown platform as a schema error first;
	// reaching here without one is a caller defect, never an issuance.
	variant, err := enrol.OTAVariant(r.Platform)
	if err != nil {
		return IssueResult{}, ErrUnavailable
	}
	r.RequestFingerprint = platformFingerprint(r.RequestFingerprint, r.Platform)
	var agentUse *uuid.UUID
	agent, delegated := auth.AdmittedAgent(ctx)
	if delegated {
		agentUse = &agent.AgentGrant.UseID
		if r.IdempotencyDigest != [32]byte{} {
			r.IdempotencyDigest = agentIdempotencyDigest(r.IdempotencyDigest, agent.AgentGrant.TokenID)
		}
	}
	if _, err = authority(ctx, tx, r); err != nil {
		return IssueResult{}, err
	}
	if err = lockKey(ctx, tx, "brewmdm.mdm-profile-issue/v1:", r.IdempotencyDigest); err != nil {
		return IssueResult{}, ErrUnavailable
	}
	if _, err = authority(ctx, tx, r); err != nil {
		return IssueResult{}, err
	}
	receipt, found, err := readIssue(ctx, tx, r)
	if err != nil {
		return IssueResult{}, err
	}
	if found {
		if _, err = authority(ctx, tx, r); err != nil {
			return IssueResult{}, err
		}
		return IssueResult{SchemaVersion: 1, Delivery: "not-reissued", Platform: r.Platform, Receipt: receipt}, nil
	}
	repository, err := onboarding.NewPostgresRepository(tx)
	if err != nil || repository.Lock(ctx) != nil {
		return IssueResult{}, ErrUnavailable
	}
	custody, err := s.config.Custody.WithTransaction(tx)
	if err != nil {
		return IssueResult{}, ErrUnavailable
	}
	topic, err := custody.Topic(ctx)
	if err != nil || (s.config.Topic != "" && topic != s.config.Topic) {
		return IssueResult{}, ErrUnavailable
	}
	var leaf *x509.Certificate
	if push != nil {
		leaf, err = push.HeldPublicCertificate(ctx, tx, s.config.Pool, topic)
		if err != nil || leaf == nil {
			return IssueResult{}, ErrUnavailable
		}
	} else {
		credential, loadErr := custody.Load(ctx)
		if loadErr != nil || credential.Certificate == nil || credential.Certificate.Leaf == nil {
			return IssueResult{}, ErrUnavailable
		}
		leaf = credential.Certificate.Leaf
	}
	now, err := authority(ctx, tx, r)
	if err != nil {
		return IssueResult{}, err
	}
	if delegated {
		if err = requireAgentIssueBudget(ctx, tx, agent.AgentGrant.TokenID, now); err != nil {
			return IssueResult{}, err
		}
	}
	chain := append([]*x509.Certificate{leaf}, s.config.SigningChain...)
	if !validCertificates(now, chain...) {
		return IssueResult{}, ErrUnavailable
	}
	issuance, challengeDigest, err := enrol.ReserveDeviceProfile(ctx, tx, enrol.AccessRights, now)
	if err != nil {
		return IssueResult{}, ErrUnavailable
	}
	ids := make([]uuid.UUID, 4)
	for i := range ids {
		ids[i], err = uuid.NewRandom()
		if err != nil {
			return IssueResult{}, ErrUnavailable
		}
	}
	receipt = IssueReceipt{IssuanceID: ids[0], IssuedByOwnerUserID: r.OwnerUserID, IssuedAt: now, ExpiresAt: now.Add(profileLifetime), ProfileUUID: ids[1], MDMUUID: ids[2], SCEPUUID: ids[3], AccessRights: enrol.AccessRights}
	organization := ""
	if s.config.Organization != nil {
		organization = s.config.Organization(ctx, tx)
	}
	config := enrol.Config{Variant: variant, Organization: organization, CheckInURL: s.config.CheckInURL, ServerURL: s.config.ServerURL, SCEPURL: s.config.SCEPURL, PushCertificate: leaf, Issuance: issuance, Identifier: enrol.ProfileIdentifier, ProfileUUID: receipt.ProfileUUID.String(), MDMUUID: receipt.MDMUUID.String(), SCEPUUID: receipt.SCEPUUID.String()}
	profile, err := enrol.Generate(ctx, config, s.config.Signer)
	defer clear(profile.Payload)
	if err != nil || len(profile.Signed) == 0 || len(profile.Signed) > MaxProfileBytes {
		clear(profile.Signed)
		return IssueResult{}, ErrUnavailable
	}
	committed := false
	defer func() {
		if !committed {
			clear(profile.Signed)
		}
	}()
	if !verifyProfile(profile, s.config.SigningChain, now) {
		return IssueResult{}, ErrUnavailable
	}
	if err = enrol.RetainRenewalProfile(ctx, tx, challengeDigest, config); err != nil {
		return IssueResult{}, ErrUnavailable
	}
	digest := sha256.Sum256(profile.Signed)
	receipt.ProfileSHA256 = hex.EncodeToString(digest[:])
	if !receipt.Valid() {
		return IssueResult{}, ErrUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at,agent_use_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, receipt.IssuanceID, r.IdempotencyDigest[:], r.OwnerUserID, r.RequestFingerprint[:], challengeDigest[:], receipt.ProfileUUID, receipt.MDMUUID, receipt.SCEPUUID, digest[:], receipt.AccessRights, now, receipt.ExpiresAt, agentUse)
	if err != nil {
		return IssueResult{}, ErrUnavailable
	}
	// Links the committed issuance to the exact credential use; the audit event
	// below names the Owner and is linked to the same use.
	if err = auth.RecordAgentResource(ctx, tx, receipt.IssuanceID.String()); err != nil {
		return IssueResult{}, ErrUnavailable
	}
	entry, err := audit.NewMDMEnrolmentProfileIssued(r.OwnerUserID, receipt.IssuanceID, audit.MDMProfileIssueData{SchemaVersion: 1, ProfileUUID: receipt.ProfileUUID, ProfileSHA256: receipt.ProfileSHA256, AccessRights: receipt.AccessRights, IssuedAt: now, ExpiresAt: receipt.ExpiresAt})
	if err != nil || s.config.Audit.Append(ctx, tx, entry) != nil {
		return IssueResult{}, ErrUnavailable
	}
	current, err := authority(ctx, tx, r)
	if err != nil {
		return IssueResult{}, err
	}
	if !current.Before(receipt.ExpiresAt) || !validCertificates(current, chain...) || ctx.Err() != nil {
		return IssueResult{}, ErrUnavailable
	}
	committed = true
	return IssueResult{SchemaVersion: 1, Delivery: "issued", Platform: r.Platform, Receipt: receipt, Profile: profile.Signed}, nil
}

func readIssue(ctx context.Context, tx pgx.Tx, r IssueRequest) (IssueReceipt, bool, error) {
	var receipt IssueReceipt
	var fingerprint, digest []byte
	err := tx.QueryRow(ctx, `SELECT id,actor_user_id,request_fingerprint,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at FROM mdm_profile_issuance_receipts WHERE idempotency_digest=$1`, r.IdempotencyDigest[:]).Scan(&receipt.IssuanceID, &receipt.IssuedByOwnerUserID, &fingerprint, &receipt.ProfileUUID, &receipt.MDMUUID, &receipt.SCEPUUID, &digest, &receipt.AccessRights, &receipt.IssuedAt, &receipt.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return receipt, false, nil
	}
	if err != nil {
		return IssueReceipt{}, false, ErrUnavailable
	}
	if receipt.IssuedByOwnerUserID != r.OwnerUserID || len(fingerprint) != 32 || [32]byte(fingerprint) != r.RequestFingerprint {
		return IssueReceipt{}, false, ErrConflict
	}
	receipt.IssuedAt = receipt.IssuedAt.UTC()
	receipt.ExpiresAt = receipt.ExpiresAt.UTC()
	receipt.ProfileSHA256 = hex.EncodeToString(digest)
	if !receipt.Valid() {
		return IssueReceipt{}, false, ErrUnavailable
	}
	return receipt, true, nil
}
