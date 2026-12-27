package ade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// CandidateAccountVerifier is the root-owned guarded ephemeral client seam.
// It must guard every exchange, including 401 refresh/retry, preserve denial
// causes, clear credential/session state and never share the active-client cache.
type CandidateAccountVerifier func(context.Context, []byte, CredentialCoordinates, func(context.Context) error) (AccountIdentity, error)
type OnboardingConfig struct {
	Enabled                bool
	Pool                   *pgxpool.Pool
	Preparation            *CredentialPreparation
	VerifyCandidateAccount CandidateAccountVerifier
}
type OnboardingService struct {
	config  OnboardingConfig
	custody *PostgresTokenCustody
	limits  OnboardingLimits
}

var onboardingJob = make(chan struct{}, 1)

func NewOnboardingService(c OnboardingConfig) (*OnboardingService, error) {
	limits, err := OnboardingLimitsV1()
	if err != nil {
		return nil, err
	}
	out := &OnboardingService{config: c, limits: limits}
	if !c.Enabled {
		return out, nil
	}
	if c.Pool == nil || c.Preparation == nil || c.Preparation.pool != c.Pool {
		return nil, ErrCustodyUnavailable
	}
	out.custody, err = NewPreparedTokenCustody(c.Pool, c.Preparation)
	if err != nil {
		return nil, err
	}
	return out, nil
}
func (s *OnboardingService) enabled() error {
	if s == nil || !s.config.Enabled {
		return ErrOnboardingDisabled
	}
	return nil
}
func (s *OnboardingService) operation(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, time.Duration(s.limits.OperationSeconds)*time.Second)
}
func acquireOnboardingJob() error {
	select {
	case onboardingJob <- struct{}{}:
		return nil
	default:
		return ErrOnboardingRateLimited
	}
}
func releaseOnboardingJob() { <-onboardingJob }
func operationDigest(verb, key string) string {
	v := sha256.Sum256([]byte("brewmdm.ade-onboarding.v1\x00" + verb + "\x00" + key))
	return hex.EncodeToString(v[:])
}

func actorOperationDigest(owner auth.Session, verb, key string) string {
	if owner.AgentGrant != nil {
		return operationDigest(verb+"\x00agent:"+owner.AgentGrant.TokenID.String(), key)
	}
	return operationDigest(verb, key)
}

// Revalidate the same mediated use or fresh browser proof at every authority
// boundary, including provider exchanges and the final commit checks.
func requireOnboardingActor(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) error {
	user, sid, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return auth.ErrSessionUnavailable
	}
	admitted, delegated := auth.AdmittedAgent(ctx)
	if session.AgentGrant != nil || delegated {
		if !delegated || session.AgentGrant == nil || admitted.UserID != session.UserID || *admitted.AgentGrant != *session.AgentGrant {
			return auth.ErrSessionUnavailable
		}
		return auth.RequireAgentGrant(ctx, tx, session, authz.ManageADECredential, true)
	}
	return auth.RequireFreshSessionCapability(ctx, tx, user, sid, now, authz.ManageADECredential)
}

func (s *OnboardingService) authorized(ctx context.Context, session auth.Session, f func(pgx.Tx, time.Time, *credentialOperation) error) error {
	return s.authorizedCommit(ctx, session, f, credentialTimeChecks{})
}
func (s *OnboardingService) authorizedCommit(ctx context.Context, session auth.Session, f func(pgx.Tx, time.Time, *credentialOperation) error, checks credentialTimeChecks) error {
	return s.authorizedPrepared(ctx, session, nil, f, checks)
}
func (s *OnboardingService) authorizedPrepared(ctx context.Context, session auth.Session, operation *credentialOperation, f func(pgx.Tx, time.Time, *credentialOperation) error, checks credentialTimeChecks) error {
	return s.authorizedWithBoundary(ctx, session, operation, f, checks, nil, pgx.Tx.Commit)
}

func (s *OnboardingService) authorizedWithBoundary(ctx context.Context, session auth.Session, operation *credentialOperation, f func(pgx.Tx, time.Time, *credentialOperation) error, checks credentialTimeChecks, prepare func(context.Context) (*PreparedCredential, error), commit func(pgx.Tx, context.Context) error) error {
	if err := s.enabled(); err != nil {
		return err
	}
	// Release the actor precheck before any custody preparation.
	if err := s.precheckOwner(ctx, session); err != nil {
		return err
	}
	if operation == nil {
		if prepare == nil {
			prepare = s.prepareCredentialOperation
		}
		prepared, prepareErr := prepare(ctx)
		if prepareErr != nil {
			return prepareErr
		}
		defer prepared.Close()
		if !prepared.valid(ctx) {
			return ErrCustodyUnavailable
		}
		operation = newCredentialOperation(prepared)
	}
	if !operation.prepared.valid(ctx) || operation.prepared.state.preparation != s.config.Preparation {
		return ErrCustodyUnavailable
	}
	tx, err := s.config.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrCustodyUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT set_config('lock_timeout',$1,true)`, time.Duration(s.limits.LockSeconds*int(time.Second)).String()); err != nil {
		return ErrCustodyUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrCustodyUnavailable
	}
	if err = requireOnboardingActor(ctx, tx, session, now); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrOnboardingForbidden
		}
		return ErrCustodyUnavailable
	}
	if operation.tokenReplacement != nil {
		if err = lockADEEligibilityEnrolments(ctx, tx, *operation.tokenReplacement, true); err != nil {
			return err
		}
	}
	if err = operation.prepared.CompareResources(ctx, tx); err != nil {
		// Custody's authenticated transcript can change while the onboarding
		// owner waits for the resource prefix. Expose the ceremony sentinel,
		// not the host-import vocabulary; other custody failures stay distinct.
		if errors.Is(err, ErrStaleImport) {
			return ErrOnboardingStale
		}
		return err
	}
	now, err = store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrCustodyUnavailable
	}
	if err = requireOnboardingActor(ctx, tx, session, now); err != nil {
		return ErrOnboardingForbidden
	}
	if err = f(tx, now.UTC(), operation); err != nil {
		return err
	}
	// Exact SQL-only own-write postimage, then recheck actor authority.
	if err = operation.prepared.compare(ctx, tx, operation.expected); err != nil {
		return err
	}
	// All DML, audit, output construction and locking postimages are complete.
	// Deferred validation may wait, so flush it BEFORE the last freshness tail.
	if err = flushCredentialConstraints(ctx, tx); err != nil {
		return err
	}
	if err = operation.prepared.compareHeld(ctx, tx, operation.expected); err != nil {
		return err
	}
	now, err = store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrCustodyUnavailable
	}
	// The actor rows were locked before the resource prefix.
	if err = requireOnboardingActor(ctx, tx, session, now); err != nil {
		return ErrOnboardingForbidden
	}
	now, err = store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrCustodyUnavailable
	}
	if err = checks.check(now); err != nil {
		return err
	}
	if err = (credentialTimeChecks{preparedAt: operation.prepared.state.bundle.observed, deadlines: operation.deadlines}).check(now); err != nil {
		return err
	}
	if err = requireOnboardingActor(ctx, tx, session, now); err != nil {
		return ErrOnboardingForbidden
	}
	if ctx.Err() != nil {
		return ErrCustodyUnavailable
	}
	if err = commit(tx, ctx); err != nil {
		return ErrCustodyUnavailable
	}
	return nil
}
func (s *OnboardingService) prepareCredentialOperation(ctx context.Context) (*PreparedCredential, error) {
	prepared, material, err := s.config.Preparation.prepare(ctx, credentialMaterialSelection{})
	material.close()
	return prepared, err
}

func (s *OnboardingService) precheckOwner(ctx context.Context, session auth.Session) error {
	tx, err := s.config.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrCustodyUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT set_config('lock_timeout',$1,true)`, time.Duration(s.limits.LockSeconds*int(time.Second)).String()); err != nil {
		return ErrCustodyUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrCustodyUnavailable
	}
	if err = requireOnboardingActor(ctx, tx, session, now); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrOnboardingForbidden
		}
		return ErrCustodyUnavailable
	}
	// This read-only authority precheck schedules no deferred DML, but retains
	// the same explicit flush/fresh/commit cutpoint as the final owners.
	if err = flushCredentialConstraints(ctx, tx); err != nil {
		return err
	}
	now, err = store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrCustodyUnavailable
	}
	if err = requireOnboardingActor(ctx, tx, session, now); err != nil {
		return ErrOnboardingForbidden
	}
	if ctx.Err() != nil || tx.Commit(ctx) != nil {
		return ErrCustodyUnavailable
	}
	return nil
}
func lockADEOnboarding(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(248159)`); err != nil {
		return ErrCustodyUnavailable
	}
	return nil
}

type onboardingSnapshot struct {
	repo        onboardingRepository
	intent      *onboardingIntent
	outcome     *onboardingTerminal
	coordinates CredentialCoordinates
	base        *onboardingBase
	incident    *string
}

func (s *OnboardingService) snapshot(ctx context.Context, tx pgx.Tx, mode string, locked bool, operation *credentialOperation) (onboardingSnapshot, error) {
	out := onboardingSnapshot{}
	// Refuse quarantine/missing-active history before opening any ceremony or key.
	if _, err := importCoordinates(ctx, tx, false); err != nil {
		return out, err
	}
	if locked {
		if err := lockADEOnboarding(ctx, tx); err != nil {
			return out, err
		}
	}
	repo, err := operation.repository(ctx, tx)
	if err != nil {
		return out, err
	}
	out.repo = repo
	out.intent, out.outcome, err = repo.head(ctx, locked)
	if err != nil {
		return out, err
	}
	out.coordinates, err = importCoordinates(ctx, tx, locked)
	if err != nil {
		return out, err
	}
	if out.coordinates.Reference == "" {
		return out, nil
	}
	if mode == "rotate-key" {
		facts, err := operation.prepared.rotationFacts(ctx, tx, out.coordinates)
		if err != nil {
			return out, err
		}
		out.base = &onboardingBase{Version: facts.Version, ServerUUID: facts.Account.ServerUUID, ServerName: facts.Account.ServerName, AccountHint: facts.Account.AccountHint, ExpiresAt: facts.ExpiresAt, PriorKeyID: &facts.PriorKeyID, PriorCertificateDigest: &facts.PriorCertificateDigest}
		out.incident = &facts.KeyIncident
		out.base.OrgID, err = tokenRowOrg(ctx, tx, out.coordinates.Version)
		return out, err
	}
	if err = operation.prepared.normal(ctx, false, time.Time{}); err != nil {
		return out, err
	}
	b := operation.prepared.state.view.tokens[out.coordinates.Version].value
	out.base = &onboardingBase{Version: out.coordinates.Version, ServerUUID: b.ServerUUID, ServerName: b.ServerName, AccountHint: b.AccountHint, ExpiresAt: b.ExpiresAt}
	if b.Onboarding != nil {
		key := b.Onboarding.KeyID
		cert := b.Onboarding.CertificateDigest
		out.base.PriorKeyID = &key
		out.base.PriorCertificateDigest = &cert
	}
	out.base.OrgID, err = tokenRowOrg(ctx, tx, out.coordinates.Version)
	return out, err
}
func baseEqual(a, b *onboardingBase) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Version == b.Version && a.ServerUUID == b.ServerUUID && a.ServerName == b.ServerName && a.AccountHint == b.AccountHint && a.OrgID == b.OrgID && a.ExpiresAt.Equal(b.ExpiresAt) && sameOptional(a.PriorKeyID, b.PriorKeyID) && sameOptional(a.PriorCertificateDigest, b.PriorCertificateDigest)
}
func (s *OnboardingService) pending(ctx context.Context, tx pgx.Tx, sessionID string, operation *credentialOperation) (onboardingSnapshot, error) {
	repo, err := operation.repository(ctx, tx)
	if err != nil {
		return onboardingSnapshot{}, err
	}
	i, outcome, err := repo.head(ctx, false)
	if err != nil {
		return onboardingSnapshot{}, err
	}
	if i == nil || i.SessionID != sessionID || outcome != nil {
		return onboardingSnapshot{}, ErrOnboardingStale
	}
	snap, err := s.snapshot(ctx, tx, i.Mode, false, operation)
	if err != nil {
		return snap, err
	}
	if !baseEqual(snap.base, i.Base) {
		return snap, ErrOnboardingStale
	}
	return snap, nil
}
func (s *OnboardingService) lockedPending(ctx context.Context, tx pgx.Tx, sessionID string, operation *credentialOperation) (onboardingSnapshot, error) {
	if err := lockADEOnboarding(ctx, tx); err != nil {
		return onboardingSnapshot{}, err
	}
	repo, err := operation.repository(ctx, tx)
	if err != nil {
		return onboardingSnapshot{}, err
	}
	i, outcome, err := repo.head(ctx, true)
	if err != nil {
		return onboardingSnapshot{}, err
	}
	if i == nil || i.SessionID != sessionID || outcome != nil {
		return onboardingSnapshot{}, ErrOnboardingStale
	}
	snap, err := s.snapshot(ctx, tx, i.Mode, true, operation)
	if err != nil {
		return snap, err
	}
	if !baseEqual(snap.base, i.Base) {
		return snap, ErrOnboardingStale
	}
	return snap, nil
}
func authenticatedIntentKey(ctx context.Context, r onboardingRepository, i onboardingIntent) (onboardingKeyPayload, error) {
	key, err := r.key(ctx, i.KeyID)
	if err != nil {
		return key, err
	}
	if key.CertificateDigest != i.CertificateDigest {
		clear(key.PrivateKey)
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	return key, nil
}
func (s *OnboardingService) result(ctx context.Context, r onboardingRepository, i onboardingIntent, now time.Time) (OnboardingStartResult, error) {
	key, err := authenticatedIntentKey(ctx, r, i)
	if err != nil {
		return OnboardingStartResult{}, err
	}
	defer clear(key.PrivateKey)
	if !now.Before(key.NotAfter) {
		return OnboardingStartResult{}, ErrOnboardingStale
	}
	if r.operation != nil {
		r.operation.deadlines = append(r.operation.deadlines, key.NotAfter)
	}
	return OnboardingStartResult{i.SessionID, i.Mode, publicCertificate(key), intentBaseVersion(i), i.Base != nil, i.PriorKeyIncident}, nil
}

func (s *OnboardingService) admitStart(ctx context.Context, session auth.Session) error {
	return s.authorized(ctx, session, func(tx pgx.Tx, now time.Time, _ *credentialOperation) error {
		if err := lockADEOnboarding(ctx, tx); err != nil {
			return err
		}
		var count int
		if tx.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_onboarding_attempts WHERE attempt_kind='start' AND attempted_at>$1`, now.Add(-time.Hour)).Scan(&count) != nil {
			return ErrCustodyUnavailable
		}
		if count >= s.limits.StartsPerHour {
			return ErrOnboardingRateLimited
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_attempts(attempt_kind) VALUES('start')`); err != nil {
			return ErrCustodyUnavailable
		}
		return nil
	})
}
func (s *OnboardingService) recordRefusal(ctx context.Context, owner auth.Session, sessionID string, reason error) {
	if ctx.Err() != nil || !canonicalid.Valid(sessionID) || reason == nil || errors.Is(reason, ErrOnboardingForbidden) || errors.Is(reason, ErrOnboardingDisabled) || errors.Is(reason, ErrOnboardingRateLimited) {
		return
	}
	code := "custody-unavailable"
	switch {
	case errors.Is(reason, ErrOnboardingUploadInvalid):
		code = "upload-invalid"
	case errors.Is(reason, ErrOnboardingInvalid):
		code = "invalid-request"
	case errors.Is(reason, ErrOnboardingStale), errors.Is(reason, ErrStaleImport):
		code = "stale"
	case errors.Is(reason, ErrOnboardingPending):
		code = "pending"
	case errors.Is(reason, ErrServerChanged):
		code = "server-change"
	case errors.Is(reason, ErrOnboardingAcknowledgment):
		code = "acknowledgment-required"
	case errors.Is(reason, ErrOnboardingProviderUnavailable):
		code = "provider-unavailable"
	}
	// A failed operation has no custody effects. Audit only authenticated retained
	// local intent IDs; never invent an ID or disclose a decoder/provider cause.
	_ = s.authorized(ctx, owner, func(tx pgx.Tx, _ time.Time, operation *credentialOperation) error {
		if err := lockADEOnboarding(ctx, tx); err != nil {
			return err
		}
		repo, err := operation.repository(ctx, tx)
		if err != nil {
			return err
		}
		intent, _, err := repo.head(ctx, true)
		if err != nil {
			return err
		}
		if intent == nil || intent.SessionID != sessionID {
			return ErrOnboardingStale
		}
		return auditOnboarding(ctx, tx, owner, "mdm.ade.onboarding.refused", sessionID, intent.RecordID, code)
	})
}

func auditOnboarding(ctx context.Context, tx pgx.Tx, session auth.Session, event, sessionID, recordID, reason string) error {
	data, err := json.Marshal(map[string]string{"sessionId": sessionID, "recordId": recordID, "reason": reason})
	if err != nil {
		return ErrCustodyUnavailable
	}
	var id string
	if tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at) VALUES($1,$2,$3,$4,clock_timestamp()) RETURNING id::text`, event, session.UserID, recordID, data).Scan(&id) != nil {
		return ErrCustodyUnavailable
	}
	if session.AgentGrant != nil {
		eventID, parseErr := canonicalid.Read(id)
		if parseErr != nil || audit.LinkAgentEvent(audit.WithAgentUse(ctx, session.AgentGrant.UseID), tx, eventID) != nil {
			return ErrCustodyUnavailable
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO outbox_events(topic,payload,created_at,available_at) VALUES('audit.event-recorded',jsonb_build_object('auditEventId',$1::text),clock_timestamp(),clock_timestamp())`, id); err != nil {
		return ErrCustodyUnavailable
	}
	return nil
}
