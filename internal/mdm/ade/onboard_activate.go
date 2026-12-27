package ade

import (
	"context"
	"reflect"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// Historical replay selects retained immutable outcomes independently of HEAD.
func (s *OnboardingService) replayTerminal(ctx context.Context, tx pgx.Tx, sessionID, op string, operation *credentialOperation) (*onboardingTerminal, *onboardingIntent, error) {
	repo, err := operation.repository(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	if _, _, err = repo.head(ctx, false); err != nil {
		return nil, nil, err
	}
	id, err := lookupOnboardingOperation(ctx, tx, "mdm_ade_onboarding_records", "record_id", op)
	if err != nil || id == "" {
		return nil, nil, err
	}
	var intentID string
	if tx.QueryRow(ctx, `SELECT intent_id::text FROM mdm_ade_onboarding_records WHERE record_id=$1 AND record_kind='terminal'`, id).Scan(&intentID) != nil {
		return nil, nil, ErrCustodyUnavailable
	}
	i, err := repo.intent(ctx, intentID)
	if err != nil {
		return nil, nil, err
	}
	if i.SessionID != sessionID {
		return nil, nil, ErrOnboardingStale
	}
	p, err := repo.outcome(ctx, i)
	if err != nil || p == nil || p.RecordID != id {
		return nil, nil, ErrCustodyUnavailable
	}
	return p, &i, nil
}
func (s *OnboardingService) verifyCompletedReplay(ctx context.Context, _ pgx.Tx, t onboardingTerminal, i onboardingIntent, request OnboardingActivateRequest, operation *credentialOperation) error {
	if t.Outcome != "completed" || t.CandidateID == nil || *t.CandidateID != request.CandidateID || t.ExpectedServerUUID == nil || *t.ExpectedServerUUID != request.ExpectedServerUUID || t.AccountHintAcknowledged != request.AcknowledgeAccountHintChange || t.InstalledVersion == nil {
		return ErrOnboardingStale
	}
	if !operation.prepared.valid(ctx) {
		return ErrCustodyUnavailable
	}
	id := *t.InstalledVersion
	x, ok := operation.prepared.state.view.tokens[id]
	if !ok || x.err != nil || operation.prepared.state.view.normalErrors[id] != nil || x.value.Onboarding == nil || x.value.Onboarding.IntentID != i.RecordID {
		return ErrCustodyUnavailable
	}
	return nil
}
func activationApproval(i onboardingIntent, p onboardingCandidate, request OnboardingActivateRequest) error {
	if request.ExpectedServerUUID != p.Account.ServerUUID || i.Base != nil && i.Base.ServerUUID != p.Account.ServerUUID {
		return ErrServerChanged
	}
	changed := i.Base != nil && accountHintNeedsAcknowledgment(i.Base.ServerUUID, i.Base.AccountHint, i.Base.OrgID, AccountIdentity{ServerUUID: p.Account.ServerUUID, AccountHint: p.Account.AccountHint, OrgID: p.Account.OrgID})
	if changed != request.AcknowledgeAccountHintChange {
		return ErrOnboardingAcknowledgment
	}
	return nil
}
func (s *OnboardingService) Activate(ctx context.Context, owner auth.Session, sessionID string, request OnboardingActivateRequest, idem string) (resultErr error) {
	if err := s.enabled(); err != nil {
		return err
	}
	if !canonicalid.Valid(sessionID) || !canonicalid.Valid(request.CandidateID) || !onboardingServerIdentifier(request.ExpectedServerUUID) || !idempotencyIdentity(idem) {
		return ErrOnboardingInvalid
	}
	ctx, cancel := s.operation(ctx)
	defer cancel()
	defer func() { s.recordRefusal(ctx, owner, sessionID, resultErr) }()
	op := actorOperationDigest(owner, "activate", idem)
	var p onboardingCandidate
	var i onboardingIntent
	var initialBundle credentialBundle
	var replay bool
	err := s.authorized(ctx, owner, func(tx pgx.Tx, now time.Time, operation *credentialOperation) error {
		terminal, intent, err := s.replayTerminal(ctx, tx, sessionID, op, operation)
		if err != nil {
			return err
		}
		if terminal != nil {
			err = s.verifyCompletedReplay(ctx, tx, *terminal, *intent, request, operation)
			replay = err == nil
			return err
		}
		snap, err := s.pending(ctx, tx, sessionID, operation)
		if err != nil {
			return err
		}
		i = *snap.intent
		initialBundle = operation.prepared.state.bundle
		key, err := authenticatedIntentKey(ctx, snap.repo, i)
		defer clear(key.PrivateKey)
		if err != nil {
			return err
		}
		p, err = snap.repo.candidate(ctx, request.CandidateID, i)
		if err != nil {
			return err
		}
		if !now.Before(p.Deadline) || !now.Before(p.ExpiresAt) {
			return ErrOnboardingStale
		}
		return activationApproval(i, p, request)
	})
	defer func() { clear(p.Token) }()
	if err != nil || replay {
		return err
	}
	if err = acquireOnboardingJob(); err != nil {
		return err
	}
	defer releaseOnboardingJob()
	materialPreparation, material, err := s.prepareOnboarding(ctx, owner, credentialMaterialSelection{candidateID: p.CandidateID})
	if err != nil {
		return err
	}
	defer material.close()
	if !sameCredentialBundle(initialBundle, materialPreparation.state.bundle) {
		materialPreparation.Close()
		return ErrOnboardingStale
	}
	candidateRow := materialPreparation.state.bundle.candidates[p.CandidateID]
	metadata := material.candidate
	metadata.Token = nil
	if !reflect.DeepEqual(metadata, p) {
		materialPreparation.Close()
		return ErrOnboardingStale
	}
	p = material.candidate
	material.candidate.Token = nil
	materialPreparation.Close()
	account, err := s.verifyAccount(ctx, owner, sessionID, p.Token, p.ExpiresAt, &p.CandidateID, &initialBundle)
	if err != nil {
		return err
	}
	if onboardingAccount(account) != p.Account {
		return ErrOnboardingStale
	}
	// Provider verification is over. Observe Tprep and preseal every immutable
	// output BEFORE beginning the final native-authority/resource transaction.
	prepared, finalMaterial, err := s.prepareOnboarding(ctx, owner, credentialMaterialSelection{})
	finalMaterial.close()
	if err != nil {
		return err
	}
	defer prepared.Close()
	if !sameCredentialBundle(initialBundle, prepared.state.bundle) {
		return ErrOnboardingStale
	}
	if !reflect.DeepEqual(candidateRow, prepared.state.bundle.candidates[p.CandidateID]) {
		return ErrOnboardingStale
	}
	preparedAt := prepared.state.bundle.observed
	tokenID := uuid.NewString()
	provenance := &onboardingProvenance{1, sessionID, i.RecordID, p.CandidateID, i.KeyID, i.CertificateDigest}
	binding := onboardingTokenBinding{tokenBinding{1, p.Token, account.ServerUUID, account.ServerName, account.AccountHint, p.ExpiresAt}, provenance}
	raw, err := marshalOnboarding(binding)
	if err != nil {
		return err
	}
	defer clear(raw)
	expected := request.ExpectedServerUUID
	candidateID := p.CandidateID
	receipt := onboardingTerminal{1, uuid.NewString(), prepared.state.preparation.instance, "terminal", i.RecordID, sessionID, i.Mode, "completed", intentBaseVersion(i), i.KeyID, preparedAt, op, &candidateID, &tokenID, &expected, request.AcknowledgeAccountHintChange}
	sealed, err := s.config.Preparation.sealDraft(ctx, prepared, credentialDraft{tokenID: tokenID, token: raw, terminal: &receipt})
	if err != nil {
		return err
	}
	installer := newCredentialOperation(prepared)
	installer.tokenReplacement = &adeEligibilityReplacement{account.ServerUUID, account.OrgID}
	return s.authorizedPrepared(ctx, owner, installer, func(tx pgx.Tx, _ time.Time, operation *credentialOperation) error {
		if err := lockADEOnboarding(ctx, tx); err != nil {
			return err
		}
		terminal, intent, err := s.replayTerminal(ctx, tx, sessionID, op, operation)
		if err != nil {
			return err
		}
		if terminal != nil {
			return s.verifyCompletedReplay(ctx, tx, *terminal, *intent, request, operation)
		}
		snap, err := s.lockedPending(ctx, tx, sessionID, operation)
		if err != nil {
			return err
		}
		if snap.intent.RecordID != i.RecordID {
			return ErrOnboardingStale
		}
		key, err := authenticatedIntentKey(ctx, snap.repo, *snap.intent)
		defer clear(key.PrivateKey)
		if err != nil {
			return err
		}
		retained, err := snap.repo.candidate(ctx, p.CandidateID, *snap.intent)
		if err != nil {
			return err
		}
		if err = activationApproval(*snap.intent, retained, request); err != nil {
			return err
		}
		if err = preparedTimeCheck(ctx, tx, preparedAt, retained.Deadline, retained.ExpiresAt); err != nil {
			return err
		}
		if err = operation.installToken(ctx, tx, tokenID, binding.tokenBinding, account.OrgID, sealed.token); err != nil {
			return err
		}
		if err = operation.insertState(ctx, tx, receipt.RecordID, "terminal", i.RecordID, op, sealed.state); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE mdm_ade_onboarding_head SET terminal_id=$1,updated_at=clock_timestamp() WHERE singleton AND intent_id=$2`, receipt.RecordID, i.RecordID); err != nil {
			return ErrCustodyUnavailable
		}
		operation.head(i.RecordID, &receipt.RecordID)
		return auditOnboarding(ctx, tx, owner, "mdm.ade.onboarding.completed", sessionID, receipt.RecordID, "accepted")
	}, credentialTimeChecks{preparedAt: preparedAt, deadlines: []time.Time{p.Deadline, p.ExpiresAt}})
}
func (s *OnboardingService) Abandon(ctx context.Context, owner auth.Session, sessionID string, request OnboardingAbandonRequest, idem string) (resultErr error) {
	if err := s.enabled(); err != nil {
		return err
	}
	if !canonicalid.Valid(sessionID) || !idempotencyIdentity(idem) || !request.AcknowledgePortalMayHaveChanged || request.ExpectedBaseVersion != nil && !canonicalid.Valid(*request.ExpectedBaseVersion) {
		return ErrOnboardingInvalid
	}
	ctx, cancel := s.operation(ctx)
	defer cancel()
	custodyAuthenticated := false
	defer func() {
		if custodyAuthenticated {
			s.recordRefusal(ctx, owner, sessionID, resultErr)
		}
	}()
	op := actorOperationDigest(owner, "abandon", idem)
	prepared, material, err := s.prepareOnboarding(ctx, owner, credentialMaterialSelection{})
	material.close()
	if err != nil {
		return err
	}
	defer prepared.Close()
	preparedAt := prepared.state.bundle.observed
	var receipt onboardingTerminal
	var sealed credentialSealedDraft
	if i, ok := prepared.state.view.intents[prepared.state.bundle.headIntent]; ok && i.err == nil && i.value.SessionID == sessionID && prepared.state.bundle.headTerminal == nil {
		intent := i.value
		receipt = onboardingTerminal{1, uuid.NewString(), prepared.state.preparation.instance, "terminal", intent.RecordID, sessionID, intent.Mode, "abandoned", intentBaseVersion(intent), intent.KeyID, preparedAt, op, nil, nil, nil, false}
		sealed, err = s.config.Preparation.sealDraft(ctx, prepared, credentialDraft{terminal: &receipt})
		if err != nil {
			return err
		}
	}
	return s.authorizedPrepared(ctx, owner, newCredentialOperation(prepared), func(tx pgx.Tx, _ time.Time, operation *credentialOperation) error {
		if err := lockADEOnboarding(ctx, tx); err != nil {
			return err
		}
		terminal, _, err := s.replayTerminal(ctx, tx, sessionID, op, operation)
		if err != nil {
			return err
		}
		if terminal != nil {
			if terminal.Outcome != "abandoned" || !sameOptional(terminal.BaseVersion, request.ExpectedBaseVersion) {
				return ErrOnboardingStale
			}
			return nil
		}
		repo, err := operation.repository(ctx, tx)
		if err != nil {
			return err
		}
		intent, terminal, err := repo.head(ctx, true)
		if err != nil {
			return err
		}
		if intent == nil || intent.SessionID != sessionID || terminal != nil || !sameOptional(intentBaseVersion(*intent), request.ExpectedBaseVersion) {
			return ErrOnboardingStale
		}
		key, err := authenticatedIntentKey(ctx, repo, *intent)
		defer clear(key.PrivateKey)
		if err != nil {
			return err
		}
		// A stale but authentic base may be abandoned. Current custody still must
		// authenticate; ONLY rotate-key may use the scoped continuity-only reader.
		if _, err = s.snapshot(ctx, tx, intent.Mode, true, operation); err != nil {
			return err
		}
		custodyAuthenticated = true
		if receipt.RecordID == "" || receipt.IntentID != intent.RecordID {
			return ErrOnboardingStale
		}
		if err = preparedTimeCheck(ctx, tx, preparedAt); err != nil {
			return err
		}
		if err = operation.insertState(ctx, tx, receipt.RecordID, "terminal", intent.RecordID, op, sealed.state); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE mdm_ade_onboarding_head SET terminal_id=$1,updated_at=clock_timestamp() WHERE singleton AND intent_id=$2`, receipt.RecordID, intent.RecordID); err != nil {
			return ErrCustodyUnavailable
		}
		operation.head(intent.RecordID, &receipt.RecordID)
		return auditOnboarding(ctx, tx, owner, "mdm.ade.onboarding.abandoned", sessionID, receipt.RecordID, "accepted")
	}, credentialTimeChecks{preparedAt: preparedAt})
}
