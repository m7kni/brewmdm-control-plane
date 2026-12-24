package ade

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func (s *OnboardingService) Start(ctx context.Context, owner auth.Session, request OnboardingStartRequest, idem string) (OnboardingStartResult, error) {
	if err := s.enabled(); err != nil {
		return OnboardingStartResult{}, err
	}
	if !request.valid() || !idempotencyIdentity(idem) {
		return OnboardingStartResult{}, ErrOnboardingInvalid
	}
	ctx, cancel := s.operation(ctx)
	defer cancel()
	op := actorOperationDigest(owner, "start", idem)
	var result OnboardingStartResult
	var pre onboardingSnapshot
	var replay bool
	var generatedAt time.Time
	err := s.authorized(ctx, owner, func(tx pgx.Tx, now time.Time, operation *credentialOperation) error {
		var err error
		generatedAt = now
		pre, err = s.snapshot(ctx, tx, request.Mode, false, operation)
		if err != nil {
			return err
		}
		id, err := lookupOnboardingOperation(ctx, tx, "mdm_ade_onboarding_records", "record_id", op)
		if err != nil {
			return err
		}
		if id != "" {
			i, err := pre.repo.intent(ctx, id)
			if err != nil {
				return err
			}
			if i.Mode != request.Mode || !sameOptional(i.RotationReason, request.RotationReason) {
				return ErrOnboardingStale
			}
			// A retained terminal is independently authenticated before historical replay.
			if _, err = pre.repo.outcome(ctx, i); err != nil {
				return err
			}
			result, err = s.result(ctx, pre.repo, i, now)
			replay = err == nil
			return err
		}
		if pre.intent != nil && pre.outcome == nil {
			return ErrOnboardingPending
		}
		switch request.Mode {
		case "initial":
			if pre.base != nil {
				return ErrOnboardingStale
			}
		case "renew":
			if pre.base == nil || pre.base.PriorKeyID == nil {
				return ErrOnboardingStale
			}
		case "adopt-instance-key":
			if pre.base == nil || pre.base.PriorKeyID != nil {
				return ErrOnboardingStale
			}
		case "rotate-key":
			if pre.base == nil || pre.base.PriorKeyID == nil || pre.incident == nil {
				return ErrOnboardingStale
			}
			// Claims of a lost/unusable/expired key must match authenticated observation.
			reason := *request.RotationReason
			if reason == "key-missing" || reason == "key-unusable" || reason == "certificate-expired" {
				if *pre.incident != reason {
					return ErrOnboardingAcknowledgment
				}
			}
		}
		return nil
	})
	if err != nil {
		return OnboardingStartResult{}, err
	}
	if replay {
		return result, nil
	}
	if err = s.admitStart(ctx, owner); err != nil {
		return result, err
	}
	if err = acquireOnboardingJob(); err != nil {
		return result, err
	}
	defer releaseOnboardingJob()
	var key onboardingKeyPayload
	if request.Mode == "renew" {
		err = s.authorized(ctx, owner, func(tx pgx.Tx, now time.Time, operation *credentialOperation) error {
			repo, e := operation.repository(ctx, tx)
			if e != nil {
				return e
			}
			key, e = repo.key(ctx, *pre.base.PriorKeyID)
			if e != nil {
				return e
			}
			if key.CertificateDigest != *pre.base.PriorCertificateDigest {
				return ErrCustodyUnavailable
			}
			if !now.Before(key.NotAfter) {
				return ErrOnboardingStale
			}
			return nil
		})
	} else {
		key, err = generateOnboardingKey(pre.repo.instance, uuid.NewString(), generatedAt)
	}
	defer clear(key.PrivateKey)
	if err != nil {
		return result, err
	}
	if ctx.Err() != nil {
		return result, ErrOnboardingStale
	}
	incident := pre.incident
	if request.Mode == "rotate-key" && incident != nil && *incident == "key-usable" {
		incident = nil
		if *request.RotationReason == "key-compromised" {
			v := "key-compromised"
			incident = &v
		}
	}
	intent := onboardingIntent{Version: 1, RecordID: uuid.NewString(), InstanceID: pre.repo.instance, Kind: "intent", SessionID: uuid.NewString(), Mode: request.Mode, KeyID: key.KeyID, CertificateDigest: key.CertificateDigest, Base: pre.base, CreatedAt: generatedAt, OperationDigest: op, RotationReason: request.RotationReason, PriorKeyIncident: incident, AcknowledgePriorKeyIncident: request.Mode == "rotate-key"}
	if pre.outcome != nil {
		pred := pre.outcome.RecordID
		intent.PredecessorID = &pred
	}
	prepared, material, err := s.prepareOnboarding(ctx, owner, credentialMaterialSelection{})
	material.close()
	if err != nil {
		return OnboardingStartResult{}, err
	}
	defer prepared.Close()
	if !sameCredentialBundle(pre.repo.prepared.state.bundle, prepared.state.bundle) {
		return OnboardingStartResult{}, ErrOnboardingStale
	}
	intent.CreatedAt = prepared.state.bundle.observed
	if intent.CreatedAt.Before(key.CreatedAt) {
		return OnboardingStartResult{}, ErrCustodyUnavailable
	}
	draft := credentialDraft{intent: &intent}
	if request.Mode != "renew" {
		draft.key = &key
	}
	sealed, err := s.config.Preparation.sealDraft(ctx, prepared, draft)
	if err != nil {
		return OnboardingStartResult{}, err
	}
	err = s.authorizedPrepared(ctx, owner, newCredentialOperation(prepared), func(tx pgx.Tx, now time.Time, operation *credentialOperation) error {
		current, err := s.snapshot(ctx, tx, request.Mode, true, operation)
		if err != nil {
			return err
		}
		if !baseEqual(current.base, pre.base) {
			return ErrOnboardingStale
		}
		id, err := lookupOnboardingOperation(ctx, tx, "mdm_ade_onboarding_records", "record_id", op)
		if err != nil {
			return err
		}
		if id != "" {
			i, e := current.repo.intent(ctx, id)
			if e != nil {
				return e
			}
			if i.Mode != request.Mode || !sameOptional(i.RotationReason, request.RotationReason) {
				return ErrOnboardingStale
			}
			result, e = s.result(ctx, current.repo, i, now)
			return e
		}
		if current.intent != nil && current.outcome == nil {
			return ErrOnboardingPending
		}
		if (pre.intent == nil) != (current.intent == nil) || pre.intent != nil && pre.intent.RecordID != current.intent.RecordID {
			return ErrOnboardingStale
		}
		committedAt, e := storeDatabaseInstant(ctx, tx)
		if e != nil {
			return e
		}
		if committedAt.Before(key.CreatedAt) {
			return ErrCustodyUnavailable
		}
		if committedAt.Before(intent.CreatedAt) || !committedAt.Before(key.NotAfter) {
			return ErrOnboardingStale
		}
		if request.Mode != "renew" {
			if err = operation.insertKey(ctx, tx, key, sealed.key); err != nil {
				return err
			}
		}
		if err = operation.insertState(ctx, tx, intent.RecordID, "intent", intent.RecordID, op, sealed.state); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_head(singleton,intent_id,terminal_id) VALUES(true,$1,NULL) ON CONFLICT(singleton) DO UPDATE SET intent_id=EXCLUDED.intent_id,terminal_id=NULL,updated_at=clock_timestamp()`, intent.RecordID); err != nil {
			return ErrCustodyUnavailable
		}
		operation.head(intent.RecordID, nil)
		if err = auditOnboarding(ctx, tx, owner, "mdm.ade.onboarding.started", intent.SessionID, intent.RecordID, "accepted"); err != nil {
			return err
		}
		result = OnboardingStartResult{intent.SessionID, intent.Mode, publicCertificate(key), intentBaseVersion(intent), intent.Base != nil, intent.PriorKeyIncident}
		return nil
	}, credentialTimeChecks{preparedAt: intent.CreatedAt, deadlines: []time.Time{key.NotAfter}})
	if err != nil {
		return OnboardingStartResult{}, err
	}
	// Own-write head/history and native authority were revalidated after the
	// deferred flush in this same owner. After its confirmed Commit, transfer
	// only the already-constructed certificate; no post-commit preparation/read.
	return result, nil
}

func (s *OnboardingService) Recover(ctx context.Context, owner auth.Session) (OnboardingStartResult, error) {
	if err := s.enabled(); err != nil {
		return OnboardingStartResult{}, err
	}
	ctx, cancel := s.operation(ctx)
	defer cancel()
	var result OnboardingStartResult
	err := s.authorized(ctx, owner, func(tx pgx.Tx, now time.Time, operation *credentialOperation) error {
		repo, err := operation.repository(ctx, tx)
		if err != nil {
			return err
		}
		i, outcome, err := repo.head(ctx, false)
		if err != nil {
			return err
		}
		if i == nil || outcome != nil {
			return ErrOnboardingStale
		}
		snap, err := s.pending(ctx, tx, i.SessionID, operation)
		if err != nil {
			return err
		}
		result, err = s.result(ctx, snap.repo, *snap.intent, now)
		return err
	})
	if err != nil {
		return OnboardingStartResult{}, err
	}
	return result, nil
}

func (s *OnboardingService) Status(ctx context.Context, owner auth.Session) (OnboardingStatus, error) {
	var result OnboardingStatus
	if err := s.enabled(); err != nil {
		return result, err
	}
	ctx, cancel := s.operation(ctx)
	defer cancel()
	err := s.authorized(ctx, owner, func(tx pgx.Tx, now time.Time, operation *credentialOperation) error {
		snap, err := s.snapshot(ctx, tx, "", false, operation)
		if errors.Is(err, ErrConversionRequired) {
			result.State = "conversion-required"
			return nil
		}
		if errors.Is(err, ErrCustodyUnavailable) {
			result.State = "custody-inconsistent"
			return nil
		}
		if err != nil {
			return err
		}
		result.State = "not-configured"
		if snap.base != nil {
			b := snap.base
			result.State = "configured"
			result.ActiveVersion = &b.Version
			result.ServerUUID = &b.ServerUUID
			result.ServerName = &b.ServerName
			result.AccountHint = &b.AccountHint
			result.ExpiresAt = &b.ExpiresAt
			result.RenewalRequired = !now.Before(b.ExpiresAt.Add(-60 * 24 * time.Hour))
			if !now.Before(b.ExpiresAt) {
				result.State = "expired"
			}
			if b.PriorKeyID != nil {
				k, e := snap.repo.key(ctx, *b.PriorKeyID)
				defer clear(k.PrivateKey)
				if e != nil {
					return e
				}
				result.KeyRotationRequired = !now.Before(k.NotAfter)
			}
			var cursor *string
			if tx.QueryRow(ctx, `SELECT ade_cursor FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&cursor) != nil {
				return ErrCustodyUnavailable
			}
			result.InventoryStale = cursor == nil
		}
		if snap.intent != nil && snap.outcome == nil {
			pending, e := s.result(ctx, snap.repo, *snap.intent, now)
			if e != nil {
				return ErrCustodyUnavailable
			}
			result.Pending = &pending
			result.State = "pending"
			var candidateID string
			e = tx.QueryRow(ctx, `SELECT candidate_id::text FROM mdm_ade_onboarding_candidates WHERE intent_id=$1 ORDER BY created_at DESC,candidate_id DESC LIMIT 1`, snap.intent.RecordID).Scan(&candidateID)
			if e != nil && !errors.Is(e, pgx.ErrNoRows) {
				return ErrCustodyUnavailable
			}
			if e == nil {
				candidate, e := snap.repo.candidate(ctx, candidateID, *snap.intent)
				if e != nil {
					return e
				}
				defer clear(candidate.Token)
				preview := candidatePreview(candidate, *snap.intent)
				result.Candidate = &preview
			}
		}
		return nil
	})
	if err != nil {
		return OnboardingStatus{}, err
	}
	return result, nil
}
