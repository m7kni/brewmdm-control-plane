package filevault

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// AgentRevealOperation is the exact admitted use that may redeem an approval.
const AgentRevealOperation = "POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal"

// AgentRevealReview describes only what the issuer approves, never key material.
type AgentRevealReview struct {
	ReviewID        uuid.UUID `json:"reviewId"`
	CredentialID    uuid.UUID `json:"credentialId"`
	CredentialName  string    `json:"credentialName"`
	EnrolmentID     uuid.UUID `json:"enrolmentId"`
	DeviceChannelID string    `json:"deviceChannelId"`
	ReasonCode      string    `json:"reasonCode"`
	PRKGeneration   int64     `json:"prkGeneration"`
	EscrowedAt      time.Time `json:"escrowedAt"`
	LastConfirmedAt time.Time `json:"lastConfirmedAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
}

// AgentRevealApproval is the once-returned reference for one approved use.
type AgentRevealApproval struct {
	ApprovalID uuid.UUID `json:"approvalId"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

type agentRevealApproval struct {
	handle, credential, useID uuid.UUID
	session                   uuid.NullUUID
	approved, expires         pgtype.Timestamptz
	device, reason            string
	tuple                     revealTuple
}

// The caller first holds credential and issuer authority. The slot lock never
// grants authority and never precedes a token lock.
func lockAgentRevealSlot(run *revealRun, tx pgx.Tx, actor uuid.UUID) (a agentRevealApproval, err error) {
	err = tx.QueryRow(run.ctx, `SELECT handle,credential_id,review_session_id,approved_at,expires_at,
 device_channel_id,reason_code,enrolment_id,authentication_generation,escrow_id,prk_generation
 FROM mdm_filevault_agent_reveal_approvals WHERE owner_user_id=$1 FOR UPDATE`, actor).
		Scan(&a.handle, &a.credential, &a.session, &a.approved, &a.expires, &a.device, &a.reason,
			&a.tuple.enrolmentID, &a.tuple.authenticationGeneration, &a.tuple.escrowID, &a.tuple.prkGeneration)
	return a, err
}

func requireRecentAgentCustody(run *revealRun, target lockedRevealTarget) error {
	if target.state != "escrowed_verified" || !target.confirmedEnrolment.Valid || target.confirmedEnrolment.UUID != target.tuple.enrolmentID ||
		!target.confirmedAt.Valid || target.confirmedAt.InfinityModifier != pgtype.Finite || target.confirmedAt.Time.After(run.now) {
		return ErrRevealForbidden
	}
	return run.sample(finiteRevealExpiry(target.confirmedAt.Time.Add(confirmationFreshness)))
}

func finiteRevealExpiry(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t, Valid: true}
}

func requireOrdinaryApprovalIssuer(run *revealRun, tx pgx.Tx, owner uuid.UUID) error {
	var ordinary bool
	if err := tx.QueryRow(run.ctx, `SELECT EXISTS (SELECT FROM access_assignments
 WHERE user_id=$1 AND role_source IS DISTINCT FROM 'emergency')`, owner).Scan(&ordinary); err != nil {
		return err
	}
	if !ordinary {
		return ErrRevealForbidden
	}
	return nil
}

type approvalBrowserAction struct {
	credentials                     RevealCredentials
	enrolment, credential, reviewID uuid.UUID
	reason                          string
}

type approvalBrowserAuthority struct {
	admission  revealAdmission
	credential uuid.UUID
	name       string
	expiry     pgtype.Timestamptz
}

func (s *RevealService) beginApprovalBrowser(ctx context.Context, action approvalBrowserAction) (*revealRun, revealAdmission, error) {
	if s == nil || s.pool == nil || s.custody == nil || action.enrolment == uuid.Nil || !validRevealCredentials(action.credentials) {
		return nil, revealAdmission{}, ErrRevealInvalid
	}
	if _, agent := auth.AdmittedAgent(ctx); agent {
		return nil, revealAdmission{}, ErrRevealForbidden
	}
	return s.admit(ctx, action.credentials)
}

func lockApprovalBrowserAuthority(run *revealRun, tx pgx.Tx, admission revealAdmission, action approvalBrowserAction) (approvalBrowserAuthority, error) {
	p := approvalBrowserAuthority{admission: admission, credential: action.credential}
	if action.reviewID != uuid.Nil {
		// Lookup only: another review can replace this slot before the token
		// lock. The locked slot is compared again before approving anything.
		if err := tx.QueryRow(run.ctx, `SELECT credential_id FROM mdm_filevault_agent_reveal_approvals
 WHERE owner_user_id=$1 AND handle=$2 AND review_session_id=$3 AND enrolment_id=$4`, admission.userID, action.reviewID, admission.sessionID, action.enrolment).Scan(&p.credential); err != nil {
			return p, err
		}
	}
	if err := tx.QueryRow(run.ctx, `SELECT name,expires_at FROM api_tokens
 WHERE id=$1 AND created_by_user_id=$2 AND revoked_at IS NULL FOR SHARE`, p.credential, admission.userID).Scan(&p.name, &p.expiry); err != nil {
		return p, err
	}
	if !p.expiry.Valid || p.expiry.InfinityModifier != pgtype.Finite {
		return p, ErrRevealForbidden
	}
	if err := run.sample(p.expiry); err != nil {
		return p, err
	}
	if err := run.reprove(tx, admission); err != nil {
		return p, err
	}
	if err := requireOrdinaryApprovalIssuer(run, tx, admission.userID); err != nil {
		return p, err
	}
	if err := auth.RequireFreshOIDCAdministrativeSession(run.ctx, tx, admission.userID, admission.sessionID, run.now); err != nil {
		return p, err
	}
	for _, scope := range []string{"agent:operations", auth.AgentDeviceSecretsScope} {
		var matched string
		if err := tx.QueryRow(run.ctx, `SELECT scope FROM api_token_scopes WHERE token_id=$1 AND scope=$2 FOR SHARE`, p.credential, scope).Scan(&matched); err != nil {
			return p, err
		}
	}
	return p, nil
}

// Hold the existing session and credential locks through the state change.
// Bound publication by the browser proof, without lending that session to the
// resulting one-shot approval.
func confirmApprovalBrowserTime(run *revealRun, tx pgx.Tx, p approvalBrowserAuthority) error {
	if err := run.sample(); err != nil {
		return err
	}
	if err := auth.RequireFreshOIDCAdministrativeSession(run.ctx, tx, p.admission.userID, p.admission.sessionID, run.now); err != nil {
		return err
	}
	var freshAt time.Time
	if err := tx.QueryRow(run.ctx, `SELECT fresh_at FROM sessions WHERE id=$1`, p.admission.sessionID).Scan(&freshAt); err != nil {
		return err
	}
	return run.sample(finiteRevealExpiry(freshAt.Add(authz.FreshnessWindow)))
}

func finishAgentRevealRun[T any](run *revealRun, result T, err error) (T, Publication, error) {
	err = run.classify(err)
	run.close()
	if err != nil {
		var empty T
		return empty, Publication{}, err
	}
	return result, run.publication(), nil
}

// ReviewAgentReveal creates a value-free single-device draft for the current
// issuing Owner or Admin's browser session. No recovery key is opened.
func (s *RevealService) ReviewAgentReveal(ctx context.Context, credentials RevealCredentials, enrolment, credential uuid.UUID, reason string) (AgentRevealReview, Publication, error) {
	if credential == uuid.Nil || !ValidRevealReason(reason) {
		return AgentRevealReview{}, Publication{}, ErrRevealInvalid
	}
	action := approvalBrowserAction{credentials: credentials, enrolment: enrolment, credential: credential, reason: reason}
	run, admission, err := s.beginApprovalBrowser(ctx, action)
	if err != nil {
		return AgentRevealReview{}, Publication{}, err
	}
	result, err := reviewAgentReveal(run, admission, action)
	return finishAgentRevealRun(run, result, err)
}

func reviewAgentReveal(run *revealRun, admission revealAdmission, action approvalBrowserAction) (AgentRevealReview, error) {
	tx, err := run.begin()
	if err != nil {
		return AgentRevealReview{}, err
	}
	p, err := lockApprovalBrowserAuthority(run, tx, admission, action)
	if err != nil {
		return AgentRevealReview{}, err
	}
	// One issuer lock serialises new slots. Do not cancel a live, approved
	// handoff just because its issuer opens a new review.
	slot, err := lockAgentRevealSlot(run, tx, admission.userID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return AgentRevealReview{}, err
	}
	if err = run.sample(); err != nil {
		return AgentRevealReview{}, err
	}
	if slot.approved.Valid && slot.expires.Time.After(run.now) {
		return AgentRevealReview{}, ErrRevealForbidden
	}
	var device string
	if err = tx.QueryRow(run.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, action.enrolment).Scan(&device); err != nil {
		return AgentRevealReview{}, err
	}
	if !validRevealDevice(device) {
		return AgentRevealReview{}, ErrRevealForbidden
	}
	target, err := lockRevealTarget(run, tx, device)
	if err != nil {
		return AgentRevealReview{}, err
	}
	if target.tuple.enrolmentID != action.enrolment {
		return AgentRevealReview{}, ErrRevealForbidden
	}
	if err = requireRecentAgentCustody(run, target); err != nil {
		return AgentRevealReview{}, err
	}
	if err = confirmApprovalBrowserTime(run, tx, p); err != nil {
		return AgentRevealReview{}, err
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return AgentRevealReview{}, ErrRevealDependency
	}
	lifetime := time.Duration(limits.MDMSecretRevealAssertionLifetimeSeconds) * time.Second //nolint:gosec // parsed, bounded reveal lifetime.
	expires := earliestApprovalExpiry(run.now.Add(lifetime), p.expiry.Time, target.confirmedAt.Time.Add(confirmationFreshness))
	handle := uuid.New()
	if _, err = tx.Exec(run.ctx, `DELETE FROM mdm_filevault_agent_reveal_approvals WHERE owner_user_id=$1`, admission.userID); err != nil {
		return AgentRevealReview{}, err
	}
	if _, err = tx.Exec(run.ctx, `INSERT INTO mdm_filevault_agent_reveal_approvals
 (owner_user_id,handle,credential_id,review_session_id,device_channel_id,enrolment_id,authentication_generation,escrow_id,prk_generation,reason_code,reviewed_at,expires_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, admission.userID, handle, p.credential, admission.sessionID, device, action.enrolment,
		target.tuple.authenticationGeneration, target.tuple.escrowID, target.tuple.prkGeneration, action.reason, run.now, expires); err != nil {
		return AgentRevealReview{}, err
	}
	if err = run.commit(); err != nil {
		return AgentRevealReview{}, err
	}
	return AgentRevealReview{ReviewID: handle, CredentialID: p.credential, CredentialName: p.name, EnrolmentID: action.enrolment, DeviceChannelID: device,
		ReasonCode: action.reason, PRKGeneration: target.tuple.prkGeneration, EscrowedAt: target.escrowedAt.UTC(), LastConfirmedAt: target.confirmedAt.Time.UTC(), ExpiresAt: expires.UTC()}, nil
}

func earliestApprovalExpiry(first, second, third time.Time) time.Time {
	if second.Before(first) {
		first = second
	}
	if third.Before(first) {
		first = third
	}
	return first
}

// ApproveAgentReveal turns a still-valid exact-session review into one
// approval. The same draft cannot be approved twice.
func (s *RevealService) ApproveAgentReveal(ctx context.Context, credentials RevealCredentials, enrolment, reviewID uuid.UUID) (AgentRevealApproval, Publication, error) {
	if reviewID == uuid.Nil {
		return AgentRevealApproval{}, Publication{}, ErrRevealInvalid
	}
	action := approvalBrowserAction{credentials: credentials, enrolment: enrolment, reviewID: reviewID}
	run, admission, err := s.beginApprovalBrowser(ctx, action)
	if err != nil {
		return AgentRevealApproval{}, Publication{}, err
	}
	result, err := approveAgentReveal(run, admission, action)
	return finishAgentRevealRun(run, result, err)
}

func approveAgentReveal(run *revealRun, admission revealAdmission, action approvalBrowserAction) (AgentRevealApproval, error) {
	tx, err := run.begin()
	if err != nil {
		return AgentRevealApproval{}, err
	}
	p, err := lockApprovalBrowserAuthority(run, tx, admission, action)
	if err != nil {
		return AgentRevealApproval{}, err
	}
	slot, err := lockAgentRevealSlot(run, tx, admission.userID)
	if err != nil {
		return AgentRevealApproval{}, err
	}
	if slot.handle != action.reviewID || slot.credential != p.credential || slot.approved.Valid || !slot.session.Valid ||
		slot.session.UUID != admission.sessionID || slot.tuple.enrolmentID != action.enrolment {
		return AgentRevealApproval{}, ErrRevealForbidden
	}
	if err = run.sample(slot.expires); err != nil {
		return AgentRevealApproval{}, err
	}
	target, err := lockRevealTarget(run, tx, slot.device)
	if err != nil {
		return AgentRevealApproval{}, err
	}
	if target.tuple != slot.tuple {
		return AgentRevealApproval{}, ErrRevealForbidden
	}
	if err = requireRecentAgentCustody(run, target); err != nil {
		return AgentRevealApproval{}, err
	}
	if err = confirmApprovalBrowserTime(run, tx, p); err != nil {
		return AgentRevealApproval{}, err
	}
	handle := uuid.New()
	updated, err := tx.Exec(run.ctx, `UPDATE mdm_filevault_agent_reveal_approvals SET handle=$1,approved_at=$2,review_session_id=NULL
 WHERE owner_user_id=$3 AND handle=$4 AND credential_id=$5 AND review_session_id=$6 AND enrolment_id=$7 AND approved_at IS NULL`,
		handle, run.now, admission.userID, action.reviewID, p.credential, admission.sessionID, action.enrolment)
	if err != nil {
		return AgentRevealApproval{}, err
	}
	if updated.RowsAffected() != 1 {
		return AgentRevealApproval{}, ErrRevealForbidden
	}
	if err = run.commit(); err != nil {
		return AgentRevealApproval{}, err
	}
	return AgentRevealApproval{ApprovalID: handle, ExpiresAt: slot.expires.Time.UTC()}, nil
}

// RevealApprovedAgent uses the real admitted credential and exact approved
// tuple. There is no reason-only bearer mode or browser authority fallback.
func (s *RevealService) RevealApprovedAgent(ctx context.Context, received time.Time, device string, handle uuid.UUID) (RevealedKey, Publication, error) {
	if s == nil || s.pool == nil || s.custody == nil || !validRevealDevice(device) || handle == uuid.Nil || received.IsZero() {
		return RevealedKey{}, Publication{}, ErrRevealInvalid
	}
	session, ok := auth.AdmittedAgent(ctx)
	if !ok {
		return RevealedKey{}, Publication{}, ErrRevealForbidden
	}
	actor, _, err := auth.OperationIdentity(session)
	if err != nil {
		return RevealedKey{}, Publication{}, ErrRevealForbidden
	}
	run, err := s.acquireRevealRun(ctx, received)
	if err != nil {
		return RevealedKey{}, Publication{}, err
	}
	result, err := s.redeemAgentApproval(run, session, actor, device, handle)
	return finishAgentRevealRun(run, result, err)
}

func (s *RevealService) redeemAgentApproval(run *revealRun, session auth.Session, actor uuid.UUID, device string, handle uuid.UUID) (RevealedKey, error) {
	tx, err := run.begin()
	if err != nil {
		return RevealedKey{}, err
	}
	if err = auth.RequireAgentDeviceSecrets(run.ctx, tx, session, RevealCapability, true); err != nil {
		return RevealedKey{}, err
	}
	if err = auth.RequireAgentGrant(run.ctx, tx, session, RevealCapability, true); err != nil {
		return RevealedKey{}, err
	}
	if err = requireOrdinaryApprovalIssuer(run, tx, actor); err != nil {
		return RevealedKey{}, err
	}
	grant := session.AgentGrant
	var expiry pgtype.Timestamptz
	if err = tx.QueryRow(run.ctx, `SELECT t.expires_at FROM api_tokens t JOIN api_token_audit_events e
 ON e.actor_token_id=t.id AND e.actor_user_id=t.created_by_user_id WHERE t.id=$1 AND e.id=$2 AND e.operation='use' AND e.request_operation=$3`,
		grant.TokenID, grant.UseID, AgentRevealOperation).Scan(&expiry); err != nil {
		return RevealedKey{}, err
	}
	if err = run.sample(expiry); err != nil {
		return RevealedKey{}, err
	}
	var slot agentRevealApproval
	if err = tx.QueryRow(run.ctx, `SELECT expires_at,reason_code,enrolment_id,authentication_generation,escrow_id,prk_generation
 FROM mdm_filevault_agent_reveal_approvals WHERE owner_user_id=$1 AND handle=$2 AND credential_id=$3 AND device_channel_id=$4
 AND approved_at IS NOT NULL AND review_session_id IS NULL FOR UPDATE`, actor, handle, grant.TokenID, device).
		Scan(&slot.expires, &slot.reason, &slot.tuple.enrolmentID, &slot.tuple.authenticationGeneration, &slot.tuple.escrowID, &slot.tuple.prkGeneration); err != nil {
		return RevealedKey{}, err
	}
	if !ValidRevealReason(slot.reason) {
		return RevealedKey{}, ErrRevealForbidden
	}
	if err = run.sample(slot.expires); err != nil {
		return RevealedKey{}, err
	}
	slot.handle, slot.useID = handle, grant.UseID
	return s.openAndRecord(run, tx, revealAdmission{userID: actor}, device, slot.reason, &slot)
}

// SweepExpiredAgentRevealApprovals reclaims a bounded batch without taking
// credential, user, or device locks or opening any custody.
func SweepExpiredAgentRevealApprovals(ctx context.Context, pool *pgxpool.Pool, limit int) (int64, error) {
	tag, err := pool.Exec(ctx, `WITH expired AS (
 SELECT owner_user_id FROM mdm_filevault_agent_reveal_approvals WHERE expires_at <= statement_timestamp()
 ORDER BY expires_at,owner_user_id LIMIT $1 FOR UPDATE SKIP LOCKED
 ) DELETE FROM mdm_filevault_agent_reveal_approvals a USING expired WHERE a.owner_user_id=expired.owner_user_id`, limit)
	return tag.RowsAffected(), err
}
