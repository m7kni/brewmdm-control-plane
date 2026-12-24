package ade

import (
	"context"
	"maps"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

func (s *OnboardingService) prepareOnboarding(ctx context.Context, owner auth.Session, selection credentialMaterialSelection) (*PreparedCredential, *credentialMaterial, error) {
	if err := s.precheckOwner(ctx, owner); err != nil {
		return nil, &credentialMaterial{}, err
	}
	return s.config.Preparation.prepare(ctx, selection)
}

// Fixed data, never a permission callback in the final freshness tail.
type credentialTimeChecks struct {
	preparedAt time.Time
	deadlines  []time.Time
}

func (checks credentialTimeChecks) check(now time.Time) error {
	if !checks.preparedAt.IsZero() && now.Before(checks.preparedAt) {
		return ErrCustodyUnavailable
	}
	for _, deadline := range checks.deadlines {
		if !now.Before(deadline) {
			return ErrOnboardingStale
		}
	}
	return nil
}

type credentialOperation struct {
	prepared  *PreparedCredential
	expected  credentialBundle
	deadlines []time.Time
	// tokenReplacement makes the owning transaction lock the shared clear set
	// before its credential locks (see eligibility_lock.go).
	tokenReplacement *adeEligibilityReplacement
}

func newCredentialOperation(p *PreparedCredential) *credentialOperation {
	b := p.state.bundle
	b.tokens = maps.Clone(b.tokens)
	b.tokenCreated = maps.Clone(b.tokenCreated)
	b.keys = maps.Clone(b.keys)
	b.states = maps.Clone(b.states)
	b.candidates = maps.Clone(b.candidates)
	return &credentialOperation{prepared: p, expected: b}
}
func (o *credentialOperation) repository(ctx context.Context, r onboardingReader) (onboardingRepository, error) {
	repo, err := o.prepared.repository(ctx, r)
	repo.operation = o
	return repo, err
}

// Only these closed draft kinds can be presealed, outside any actor/ADE locks.
// Payload timestamps are immutable database observations, not patched afterward.
type credentialDraft struct {
	tokenID   string
	token     []byte
	key       *onboardingKeyPayload
	intent    *onboardingIntent
	terminal  *onboardingTerminal
	candidate *onboardingCandidate
}
type credentialSealedDraft struct {
	token                 brewcrypto.SealedMDMADEToken
	key, state, candidate brewcrypto.SealedADEOnboarding
}

func (p *CredentialPreparation) sealDraft(ctx context.Context, prepared *PreparedCredential, d credentialDraft) (credentialSealedDraft, error) {
	var out credentialSealedDraft
	if !prepared.valid(ctx) || prepared.state.preparation != p {
		return out, ErrCustodyUnavailable
	}
	var key, state, candidate []byte
	var err error
	if d.key != nil {
		key, err = marshalOnboarding(*d.key)
		if err != nil {
			return out, err
		}
		defer clear(key)
	}
	if d.intent != nil && d.terminal != nil {
		return out, ErrCustodyUnavailable
	}
	var stateID string
	if d.intent != nil {
		stateID = d.intent.RecordID
		state, err = marshalOnboarding(*d.intent)
	}
	if d.terminal != nil {
		stateID = d.terminal.RecordID
		state, err = marshalOnboarding(*d.terminal)
	}
	if err != nil {
		return out, err
	}
	defer clear(state)
	if d.candidate != nil {
		candidate, err = marshalOnboarding(*d.candidate)
		if err != nil {
			return out, err
		}
		defer clear(candidate)
	}
	err = txentry.WithinEnvelopeResources(ctx, p.pool, p.instance, func(scope *txentry.EnvelopeScope) error {
		e, err := scope.Snapshot(ctx, p.instance)
		if err != nil || !reflect.DeepEqual(e, prepared.state.bundle.envelope) {
			return ErrStaleImport
		}
		c, err := p.factory.Open(ctx, scope)
		if err != nil {
			return ErrCustodyUnavailable
		}
		defer c.Close()
		if len(d.token) > 0 {
			out.token, err = c.SealMDMADEToken(ctx, scope, d.tokenID, d.token)
			if err != nil {
				return err
			}
		}
		if d.key != nil {
			out.key, err = c.SealADEOnboardingKey(ctx, scope, d.key.KeyID, key)
			if err != nil {
				return err
			}
		}
		if stateID != "" {
			out.state, err = c.SealADEOnboardingState(ctx, scope, stateID, state)
			if err != nil {
				return err
			}
		}
		if d.candidate != nil {
			out.candidate, err = c.SealADEOnboardingCandidate(ctx, scope, d.candidate.CandidateID, candidate)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return credentialSealedDraft{}, ErrCustodyUnavailable
	}
	return out, nil
}
func (o *credentialOperation) insertKey(ctx context.Context, tx pgx.Tx, p onboardingKeyPayload, s brewcrypto.SealedADEOnboarding) error {
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_key_custody(key_id,dek_generation,aad_version,nonce,ciphertext,tag,created_at) VALUES($1,$2,$3,$4,$5,$6,$7)`, p.KeyID, s.DEKGeneration, s.AADVersion, s.Nonce, s.Ciphertext, s.Tag, adeExpiryDatabaseProjection(p.CreatedAt)); err != nil {
		return ErrCustodyUnavailable
	}
	o.expected.keys[p.KeyID] = credentialKeyRow{s, adeExpiryDatabaseProjection(p.CreatedAt)}
	return nil
}
func (o *credentialOperation) insertState(ctx context.Context, tx pgx.Tx, id, kind, intent, op string, s brewcrypto.SealedADEOnboarding) error {
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_records(record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, kind, intent, op, s.DEKGeneration, s.AADVersion, s.Nonce, s.Ciphertext, s.Tag); err != nil {
		return ErrCustodyUnavailable
	}
	o.expected.states[id] = credentialStateRow{s, kind, intent, op}
	return nil
}
func (o *credentialOperation) insertCandidate(ctx context.Context, tx pgx.Tx, p onboardingCandidate, s brewcrypto.SealedADEOnboarding) error {
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_candidates(candidate_id,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, p.CandidateID, p.IntentID, p.OperationDigest, s.DEKGeneration, s.AADVersion, s.Nonce, s.Ciphertext, s.Tag, adeExpiryDatabaseProjection(p.VerifiedAt)); err != nil {
		return ErrCustodyUnavailable
	}
	o.expected.candidates[p.CandidateID] = credentialCandidateRow{s, p.IntentID, p.OperationDigest, adeExpiryDatabaseProjection(p.VerifiedAt)}
	return nil
}

// installToken writes org as the row's org_id (NULL when empty); it is not
// part of the sealed binding.
func (o *credentialOperation) installToken(ctx context.Context, tx pgx.Tx, id string, b tokenBinding, org string, s brewcrypto.SealedMDMADEToken) error {
	if err := lockADEEligibilityEnrolments(ctx, tx, adeEligibilityReplacement{b.ServerUUID, org}, false); err != nil {
		return err
	}
	var created time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,$3,$4,$5,$6) RETURNING created_at`, id, s.DEKGeneration, s.AADVersion, s.Nonce, s.Ciphertext, s.Tag).Scan(&created); err != nil {
		return ErrCustodyUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name,org_id) VALUES('ade-token',$1,$2,$3,$4,$5,$6,NULLIF($7,'')) ON CONFLICT(credential_kind) DO UPDATE SET secret_reference=EXCLUDED.secret_reference,secret_version_locator=EXCLUDED.secret_version_locator,expires_at=EXCLUDED.expires_at,account_hint=EXCLUDED.account_hint,server_uuid=EXCLUDED.server_uuid,server_name=EXCLUDED.server_name,org_id=EXCLUDED.org_id,ade_cursor=NULL,ade_cursor_observed_at=NULL,updated_at=clock_timestamp()`, TokenCustodyReference, id, adeExpiryDatabaseProjection(b.ExpiresAt), b.AccountHint, b.ServerUUID, b.ServerName, org); err != nil {
		return ErrCustodyUnavailable
	}
	expiry := adeExpiryDatabaseProjection(b.ExpiresAt)
	o.expected.tokens[id] = s
	o.expected.tokenCreated[id] = created.UTC()
	o.expected.coordinates = CredentialCoordinates{TokenCustodyReference, id}
	o.expected.identity = AccountIdentity{ServerUUID: b.ServerUUID, ServerName: b.ServerName, AccountHint: b.AccountHint}
	o.expected.expiry = &expiry
	o.expected.quarantine = false
	return nil
}
func (o *credentialOperation) head(intent string, terminal *string) {
	o.expected.headIntent = intent
	o.expected.headTerminal = detached(terminal)
}
func (p *PreparedCredential) rotationFacts(ctx context.Context, tx pgx.Tx, c CredentialCoordinates) (PriorTokenRotationFacts, error) {
	if !p.valid(ctx) || c != p.state.bundle.coordinates {
		return PriorTokenRotationFacts{}, ErrCustodyUnavailable
	}
	b := p.state.bundle
	x, ok := p.state.view.tokens[c.Version]
	if b.quarantine {
		return PriorTokenRotationFacts{}, ErrConversionRequired
	}
	if !ok || x.err != nil || x.value.Onboarding == nil || p.state.view.historyErrors[c.Version] != nil || b.expiry == nil || x.value.ServerUUID != b.identity.ServerUUID || x.value.ServerName != b.identity.ServerName || x.value.AccountHint != b.identity.AccountHint || !adeExpiryDatabaseProjection(x.value.ExpiresAt).Equal(*b.expiry) {
		return PriorTokenRotationFacts{}, ErrCustodyUnavailable
	}
	provenance := x.value.Onboarding
	result := PriorTokenRotationFacts{c.Version, b.identity, x.value.ExpiresAt, provenance.KeyID, provenance.CertificateDigest, "key-usable"}
	key, exists := p.state.view.keys[provenance.KeyID]
	if !exists {
		result.KeyIncident = "key-missing"
		return result, nil
	}
	if key.err != nil {
		result.KeyIncident = "key-unusable"
		return result, nil
	}
	if key.value.CertificateDigest != provenance.CertificateDigest {
		return PriorTokenRotationFacts{}, ErrCustodyUnavailable
	}
	now, err := storeDatabaseInstant(ctx, tx)
	if err != nil {
		return result, err
	}
	if !now.Before(key.value.NotAfter) {
		result.KeyIncident = "certificate-expired"
	}
	return result, nil
}
func preparedTimeCheck(ctx context.Context, tx pgx.Tx, preparedAt time.Time, deadlines ...time.Time) error {
	now, err := storeDatabaseInstant(ctx, tx)
	if err != nil {
		return err
	}
	if now.Before(preparedAt) {
		return ErrCustodyUnavailable
	}
	for _, deadline := range deadlines {
		if !now.Before(deadline) {
			return ErrOnboardingStale
		}
	}
	return nil
}
