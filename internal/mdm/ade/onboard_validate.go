package ade

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

func candidatePreview(p onboardingCandidate, i onboardingIntent) OnboardingPreview {
	return OnboardingPreview{p.CandidateID, p.Deadline, p.Account.ServerUUID, p.Account.ServerName, p.ExpiresAt, p.Account.AccountHint, i.Base != nil && accountHintNeedsAcknowledgment(i.Base.ServerUUID, i.Base.AccountHint, i.Base.OrgID, AccountIdentity{ServerUUID: p.Account.ServerUUID, AccountHint: p.Account.AccountHint, OrgID: p.Account.OrgID})}
}

func (s *OnboardingService) exchangeGuard(owner auth.Session, sessionID string, expiry time.Time, candidateID *string, expected *credentialBundle) func(context.Context) error {
	return func(ctx context.Context) error {
		if ctx.Err() != nil {
			return ErrOnboardingStale
		}
		return s.authorizedCommit(ctx, owner, func(tx pgx.Tx, _ time.Time, operation *credentialOperation) error {
			if expected != nil && !sameCredentialBundle(*expected, operation.prepared.state.bundle) {
				return ErrOnboardingStale
			}
			snap, err := s.lockedPending(ctx, tx, sessionID, operation)
			if err != nil {
				return err
			}
			key, err := authenticatedIntentKey(ctx, snap.repo, *snap.intent)
			defer clear(key.PrivateKey)
			if err != nil {
				return err
			}
			if candidateID != nil {
				p, err := snap.repo.candidate(ctx, *candidateID, *snap.intent)
				if err != nil {
					return err
				}
				defer clear(p.Token)
				operation.deadlines = append(operation.deadlines, p.Deadline, p.ExpiresAt)
				if !p.ExpiresAt.Equal(expiry) {
					return ErrOnboardingStale
				}
			}
			return nil
		}, credentialTimeChecks{deadlines: []time.Time{expiry}})
	}
}
func (s *OnboardingService) verifyAccount(ctx context.Context, owner auth.Session, sessionID string, raw []byte, expiry time.Time, candidateID *string, expected *credentialBundle) (AccountIdentity, error) {
	ctx, cancel := s.operation(ctx)
	defer cancel()
	if s.config.VerifyCandidateAccount == nil {
		return AccountIdentity{}, ErrOnboardingProviderUnavailable
	}
	id := uuid.NewString()
	if candidateID != nil {
		id = *candidateID
	}
	account, err := s.config.VerifyCandidateAccount(ctx, raw, CredentialCoordinates{TokenCustodyReference, id}, s.exchangeGuard(owner, sessionID, expiry, candidateID, expected))
	if err != nil {
		switch {
		case errors.Is(err, ErrOnboardingForbidden), errors.Is(err, ErrOnboardingStale), errors.Is(err, ErrCustodyUnavailable), errors.Is(err, ErrConversionRequired):
			return AccountIdentity{}, err
		default:
			return AccountIdentity{}, ErrOnboardingProviderUnavailable
		}
	}
	if !onboardingServerIdentifier(account.ServerUUID) || !onboardingMetadataText(account.ServerName) || !onboardingMetadataText(account.AccountHint) {
		return AccountIdentity{}, ErrOnboardingProviderUnavailable
	}
	return account, nil
}

// validationBoundary separates custody preparation, commit acknowledgement and
// upload processing. The public entry point always binds the real operations;
// a synthetic witness can replace these edges without replacing admission.
type validationBoundary struct {
	prepare func(context.Context) (*PreparedCredential, error)
	commit  func(pgx.Tx, context.Context) error
	parse   func(context.Context, auth.Session, string, []byte, onboardingSnapshot, onboardingKeyPayload) ([]byte, time.Time, error)
}

// ErrValidationStepUp is only returned before admission, never after processing an upload.
var ErrValidationStepUp = errors.New("ADE validation needs fresh session authority")

func (s *OnboardingService) Validate(ctx context.Context, owner auth.Session, sessionID string, upload []byte, idem string) (OnboardingPreview, error) {
	return s.validate(ctx, owner, sessionID, upload, idem, validationBoundary{commit: pgx.Tx.Commit, parse: s.parseValidationUpload})
}

func (s *OnboardingService) validate(ctx context.Context, owner auth.Session, sessionID string, upload []byte, idem string, boundary validationBoundary) (result OnboardingPreview, resultErr error) {
	if err := s.enabled(); err != nil {
		return OnboardingPreview{}, err
	}
	if !canonicalid.Valid(sessionID) || !idempotencyIdentity(idem) {
		return OnboardingPreview{}, ErrOnboardingInvalid
	}
	ctx, cancel := s.operation(ctx)
	defer cancel()
	// The audit reader sees the same closed refusal as the HTTP caller.
	defer func() {
		if resultErr != nil && !errors.Is(resultErr, ErrValidationStepUp) && !errors.Is(resultErr, ErrOnboardingForbidden) {
			s.recordRefusal(ctx, owner, sessionID, ErrOnboardingUploadInvalid)
		}
	}()
	op := actorOperationDigest(owner, "validate", idem)
	uploadDigest := digest(upload)
	var pre onboardingSnapshot
	var key onboardingKeyPayload
	var replay *OnboardingPreview
	err := s.authorizedWithBoundary(ctx, owner, nil, func(tx pgx.Tx, now time.Time, operation *credentialOperation) error {
		var err error
		pre, err = s.lockedPending(ctx, tx, sessionID, operation)
		if err != nil {
			return err
		}
		key, err = authenticatedIntentKey(ctx, pre.repo, *pre.intent)
		if err != nil {
			return err
		}
		if err = checkValidationDebitKey(ctx, tx, *pre.intent, key); err != nil {
			return err
		}
		id, err := lookupOnboardingOperation(ctx, tx, "mdm_ade_onboarding_candidates", "candidate_id", op)
		if err != nil {
			return err
		}
		if id != "" {
			var intent string
			if tx.QueryRow(ctx, `SELECT intent_id::text FROM mdm_ade_onboarding_candidates WHERE candidate_id=$1`, id).Scan(&intent) != nil {
				return ErrCustodyUnavailable
			}
			if intent != pre.intent.RecordID {
				return ErrOnboardingStale
			}
			p, err := pre.repo.candidate(ctx, id, *pre.intent)
			if err != nil {
				return err
			}
			defer clear(p.Token)
			if p.UploadDigest != uploadDigest {
				return ErrOnboardingStale
			}
			if !now.Before(p.Deadline) || !now.Before(p.ExpiresAt) {
				return ErrOnboardingStale
			}
			operation.deadlines = append(operation.deadlines, p.Deadline, p.ExpiresAt)
			// This path returns only retained metadata, without processing the upload.
			value := candidatePreview(p, *pre.intent)
			replay = &value
			return nil
		}
		return s.appendValidationDebit(ctx, tx, now, *pre.intent)
	}, credentialTimeChecks{}, boundary.prepare, boundary.commit)
	defer clear(key.PrivateKey)
	if err != nil {
		if errors.Is(err, ErrOnboardingForbidden) && auth.StepUpRequired(ctx) {
			return OnboardingPreview{}, ErrValidationStepUp
		}
		return OnboardingPreview{}, err
	}
	if replay != nil {
		return *replay, nil
	}
	// Only a confirmed commit reaches upload processing. No later outcome, not
	// even a busy slot or an interrupted request, can refund the debit.
	if ctx.Err() != nil {
		return OnboardingPreview{}, ErrCustodyUnavailable
	}
	if err = acquireOnboardingJob(); err != nil {
		return OnboardingPreview{}, err
	}
	defer releaseOnboardingJob()
	if len(upload) == 0 || len(upload) > s.limits.CMSBytes {
		return OnboardingPreview{}, ErrOnboardingUploadInvalid
	}
	plain, expiry, err := boundary.parse(ctx, owner, sessionID, upload, pre, key)
	defer clear(plain)
	if err != nil {
		return OnboardingPreview{}, err
	}
	account, err := s.verifyAccount(ctx, owner, sessionID, plain, expiry, nil, &pre.repo.prepared.state.bundle)
	if err != nil {
		return OnboardingPreview{}, err
	}
	// Same-server continuity is enforced before staging as well as activation.
	if pre.intent.Base != nil && pre.intent.Base.ServerUUID != account.ServerUUID {
		return OnboardingPreview{}, ErrServerChanged
	}
	prepared, finalMaterial, err := s.prepareOnboarding(ctx, owner, credentialMaterialSelection{})
	finalMaterial.close()
	if err != nil {
		return OnboardingPreview{}, err
	}
	defer prepared.Close()
	if !sameCredentialBundle(pre.repo.prepared.state.bundle, prepared.state.bundle) {
		return OnboardingPreview{}, ErrOnboardingStale
	}
	preparedAt := prepared.state.bundle.observed
	p := onboardingCandidate{1, uuid.NewString(), prepared.state.preparation.instance, sessionID, pre.intent.RecordID, pre.intent.KeyID, intentBaseVersion(*pre.intent), pre.intent.CertificateDigest, uploadDigest, plain, onboardingAccount(account), expiry, preparedAt, preparedAt.Add(time.Duration(s.limits.CandidateSeconds) * time.Second), op}
	sealed, err := s.config.Preparation.sealDraft(ctx, prepared, credentialDraft{candidate: &p})
	if err != nil {
		return OnboardingPreview{}, err
	}
	var preview OnboardingPreview
	err = s.authorizedPrepared(ctx, owner, newCredentialOperation(prepared), func(tx pgx.Tx, _ time.Time, operation *credentialOperation) error {
		snap, err := s.lockedPending(ctx, tx, sessionID, operation)
		if err != nil {
			return err
		}
		currentKey, err := authenticatedIntentKey(ctx, snap.repo, *snap.intent)
		defer clear(currentKey.PrivateKey)
		if err != nil {
			return err
		}
		if snap.intent.RecordID != pre.intent.RecordID || currentKey.CertificateDigest != key.CertificateDigest {
			return ErrOnboardingStale
		}
		now, err := storeDatabaseInstant(ctx, tx)
		if err != nil {
			return err
		}
		if !now.Before(expiry) {
			return ErrOnboardingStale
		}
		id, err := lookupOnboardingOperation(ctx, tx, "mdm_ade_onboarding_candidates", "candidate_id", op)
		if err != nil {
			return err
		}
		if id != "" {
			p, e := snap.repo.candidate(ctx, id, *snap.intent)
			if e != nil {
				return e
			}
			defer clear(p.Token)
			if p.UploadDigest != uploadDigest || !now.Before(p.Deadline) || !now.Before(p.ExpiresAt) {
				return ErrOnboardingStale
			}
			preview = candidatePreview(p, *snap.intent)
			operation.deadlines = append(operation.deadlines, p.Deadline, p.ExpiresAt)
			return nil
		}
		if now.Before(preparedAt) {
			return ErrCustodyUnavailable
		}
		if err = operation.insertCandidate(ctx, tx, p, sealed.candidate); err != nil {
			return err
		}
		if err = auditOnboarding(ctx, tx, owner, "mdm.ade.onboarding.candidate-validated", sessionID, p.CandidateID, "accepted"); err != nil {
			return err
		}
		preview = candidatePreview(p, *snap.intent)
		return nil
	}, credentialTimeChecks{preparedAt: preparedAt, deadlines: []time.Time{expiry, p.Deadline}})
	if err != nil {
		return OnboardingPreview{}, err
	}
	return preview, nil
}
func (s *OnboardingService) parseValidationUpload(ctx context.Context, owner auth.Session, sessionID string, upload []byte, pre onboardingSnapshot, key onboardingKeyPayload) ([]byte, time.Time, error) {
	plain, err := s.openValidationUpload(ctx, owner, upload, pre, key)
	if err != nil {
		return nil, time.Time{}, err
	}
	var expiry time.Time
	err = s.authorized(ctx, owner, func(tx pgx.Tx, now time.Time, operation *credentialOperation) error {
		if _, err := s.pending(ctx, tx, sessionID, operation); err != nil {
			return err
		}
		token, err := ParseServerToken(plain, CredentialCoordinates{TokenCustodyReference, uuid.NewString()}, now)
		if err != nil {
			return ErrOnboardingUploadInvalid
		}
		expiry = token.expiresAt
		token.Clear()
		return nil
	})
	if err != nil {
		clear(plain)
		return nil, time.Time{}, err
	}
	return plain, expiry, nil
}

func (s *OnboardingService) openValidationUpload(ctx context.Context, owner auth.Session, upload []byte, pre onboardingSnapshot, key onboardingKeyPayload) ([]byte, error) {
	prepared, material, err := s.prepareOnboarding(ctx, owner, credentialMaterialSelection{keyID: key.KeyID})
	if err != nil {
		return nil, err
	}
	defer prepared.Close()
	defer material.close()
	if !sameCredentialBundle(pre.repo.prepared.state.bundle, prepared.state.bundle) {
		return nil, ErrOnboardingStale
	}
	if material.key.KeyID != key.KeyID || material.key.CertificateDigest != key.CertificateDigest || material.key.PublicKeyDigest != key.PublicKeyDigest {
		return nil, ErrCustodyUnavailable
	}
	key.PrivateKey = material.key.PrivateKey
	keyBytes, err := marshalOnboarding(key)
	if err != nil {
		return nil, err
	}
	defer clear(keyBytes)
	opened, private, cert, err := authenticateOnboardingKey(keyBytes, pre.repo.instance, key.KeyID)
	defer clear(opened.PrivateKey)
	if err != nil {
		return nil, ErrCustodyUnavailable
	}
	plain, err := decryptADEUpload(upload, private, cert)
	if err != nil {
		return nil, ErrOnboardingUploadInvalid
	}
	return plain, nil
}

func storeDatabaseInstant(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	var now time.Time
	if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return now, ErrCustodyUnavailable
	}
	return now.UTC(), nil
}
