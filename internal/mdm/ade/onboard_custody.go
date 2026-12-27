package ade

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func decodeOnboardingTokenBinding(raw []byte, c CredentialCoordinates) (onboardingTokenBinding, error) {
	fields, err := object(raw)
	if err != nil || len(raw) > maxTokenBytes {
		return onboardingTokenBinding{}, ErrCustodyUnavailable
	}
	provenance, has := fields["onboarding"]
	var p *onboardingProvenance
	if has {
		if len(fields) != 7 || string(provenance) == "null" {
			return onboardingTokenBinding{}, ErrCustodyUnavailable
		}
		p = &onboardingProvenance{}
		if strictOnboardingJSON(provenance, p) != nil || p.Version != 1 || !canonicalid.Valid(p.SessionID) || !canonicalid.Valid(p.IntentID) || !canonicalid.Valid(p.CandidateID) || !canonicalid.Valid(p.KeyID) || !validDigest(p.CertificateDigest) {
			return onboardingTokenBinding{}, ErrCustodyUnavailable
		}
		delete(fields, "onboarding")
	}
	base, err := json.Marshal(fields)
	if err != nil {
		return onboardingTokenBinding{}, ErrCustodyUnavailable
	}
	defer clear(base)
	b, err := decodeTokenBinding(base, c)
	if err != nil {
		return onboardingTokenBinding{}, err
	}
	return onboardingTokenBinding{b, p}, nil
}

type onboardingHistory struct {
	repository onboardingRepository
	intent     onboardingIntent
	candidate  onboardingCandidate
	terminal   onboardingTerminal
}

// This private history authenticator supplies no OAuth authority. Its caller must
// also apply the strictly named normal-key or rotation-only key contract.
func (s *PostgresTokenCustody) authenticateOnboardingHistory(ctx context.Context, reader onboardingReader, version string, b onboardingTokenBinding) (onboardingHistory, error) {
	e, ok := s.envelope.(OnboardingEnvelope)
	if !ok || b.Onboarding == nil {
		return onboardingHistory{}, ErrCustodyUnavailable
	}
	r, err := newOnboardingRepository(ctx, reader, e)
	if err != nil {
		return onboardingHistory{}, err
	}
	p := b.Onboarding
	i, err := r.intent(ctx, p.IntentID)
	if err != nil {
		return onboardingHistory{}, err
	}
	if i.SessionID != p.SessionID || i.KeyID != p.KeyID || i.CertificateDigest != p.CertificateDigest {
		return onboardingHistory{}, ErrCustodyUnavailable
	}
	candidate, err := r.candidate(ctx, p.CandidateID, i)
	if err != nil {
		return onboardingHistory{}, err
	}
	fail := func() (onboardingHistory, error) {
		clear(candidate.Token)
		return onboardingHistory{}, ErrCustodyUnavailable
	}
	terminal, err := r.outcome(ctx, i)
	if err != nil || terminal == nil || terminal.Outcome != "completed" || terminal.CandidateID == nil || *terminal.CandidateID != p.CandidateID || terminal.InstalledVersion == nil || *terminal.InstalledVersion != version || !candidateMatchesBinding(candidate, b.tokenBinding) || terminal.TerminalAt.Before(candidate.VerifiedAt) || !terminal.TerminalAt.Before(candidate.Deadline) || !terminal.TerminalAt.Before(candidate.ExpiresAt) || terminal.ExpectedServerUUID == nil || *terminal.ExpectedServerUUID != candidate.Account.ServerUUID {
		return fail()
	}
	if i.Base != nil {
		if i.Base.ServerUUID != candidate.Account.ServerUUID {
			return fail()
		}
		// Authenticate one-hop predecessor continuity without recursively opening
		// historical CMS keys. Rotation must not make its successor depend on a
		// lost predecessor key, but sealed prior token facts remain mandatory.
		var priorSealed brewcrypto.SealedMDMADEToken
		if reader.QueryRow(ctx, `SELECT dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_ade_token_custody WHERE custody_id=$1`, i.Base.Version).Scan(&priorSealed.DEKGeneration, &priorSealed.AADVersion, &priorSealed.Nonce, &priorSealed.Ciphertext, &priorSealed.Tag) != nil {
			return fail()
		}
		priorRaw, err := s.envelope.OpenMDMADEToken(ctx, i.Base.Version, priorSealed)
		if err != nil {
			return fail()
		}
		prior, err := decodeOnboardingTokenBinding(priorRaw, CredentialCoordinates{TokenCustodyReference, i.Base.Version})
		clear(priorRaw)
		defer clear(prior.Token)
		if err != nil || prior.ServerUUID != i.Base.ServerUUID || prior.ServerName != i.Base.ServerName || prior.AccountHint != i.Base.AccountHint || !prior.ExpiresAt.Equal(i.Base.ExpiresAt) {
			return fail()
		}
		if (prior.Onboarding == nil) != (i.Base.PriorKeyID == nil) {
			return fail()
		}
		if prior.Onboarding != nil && (*i.Base.PriorKeyID != prior.Onboarding.KeyID || *i.Base.PriorCertificateDigest != prior.Onboarding.CertificateDigest) {
			return fail()
		}
	}
	changed := i.Base != nil && accountHintNeedsAcknowledgment(i.Base.ServerUUID, i.Base.AccountHint, i.Base.OrgID, AccountIdentity{ServerUUID: candidate.Account.ServerUUID, AccountHint: candidate.Account.AccountHint, OrgID: candidate.Account.OrgID})
	if changed != terminal.AccountHintAcknowledged {
		return fail()
	}
	// Authenticate the current head independently even during historical reads.
	// A later legitimate intent is fine; a same-intent omitted/wrong outcome is not.
	if _, _, err = r.head(ctx, false); err != nil {
		return fail()
	}
	return onboardingHistory{r, i, candidate, *terminal}, nil
}
func (s *PostgresTokenCustody) authenticateOnboardingProvenance(ctx context.Context, reader onboardingReader, version string, b onboardingTokenBinding) (onboardingHistory, error) {
	h, err := s.authenticateOnboardingHistory(ctx, reader, version, b)
	if err != nil {
		return h, err
	}
	defer clear(h.candidate.Token)
	key, err := h.repository.key(ctx, h.intent.KeyID)
	defer clear(key.PrivateKey)
	if err != nil || key.CertificateDigest != h.intent.CertificateDigest {
		return onboardingHistory{}, ErrCustodyUnavailable
	}
	return h, nil
}

// PriorTokenRotationFacts cannot be used as a TokenSource and deliberately
// contains neither token bytes, a private key nor a downloadable certificate.
type PriorTokenRotationFacts struct {
	Version                string
	Account                AccountIdentity
	ExpiresAt              time.Time
	PriorKeyID             string
	PriorCertificateDigest string
	KeyIncident            string
}

// AuthenticatePriorTokenForKeyRotation is accessible only from explicit
// rotate-key service paths. Normal Load/import/expiry/renewal never call it.
func (s *PostgresTokenCustody) AuthenticatePriorTokenForKeyRotation(ctx context.Context, reader onboardingReader, c CredentialCoordinates) (PriorTokenRotationFacts, error) {
	b, err := s.loadBindingEnvelopeFrom(ctx, reader, c)
	if err != nil {
		return PriorTokenRotationFacts{}, err
	}
	defer clear(b.Token)
	h, err := s.authenticateOnboardingHistory(ctx, reader, c.Version, b)
	if err != nil {
		return PriorTokenRotationFacts{}, err
	}
	defer clear(h.candidate.Token)
	result := PriorTokenRotationFacts{c.Version, AccountIdentity{ServerUUID: b.ServerUUID, ServerName: b.ServerName, AccountHint: b.AccountHint}, b.ExpiresAt, b.Onboarding.KeyID, b.Onboarding.CertificateDigest, "key-usable"}
	var exists bool
	if reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_onboarding_key_custody WHERE key_id=$1)`, result.PriorKeyID).Scan(&exists) != nil {
		return PriorTokenRotationFacts{}, ErrCustodyUnavailable
	}
	if !exists {
		result.KeyIncident = "key-missing"
		return result, nil
	}
	key, err := h.repository.key(ctx, result.PriorKeyID)
	defer clear(key.PrivateKey)
	if err != nil {
		result.KeyIncident = "key-unusable"
		return result, nil
	}
	// Authentication succeeds but contradicts provenance: never excuse it as loss.
	if key.CertificateDigest != result.PriorCertificateDigest {
		return PriorTokenRotationFacts{}, ErrCustodyUnavailable
	}
	var now time.Time
	if reader.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return PriorTokenRotationFacts{}, ErrCustodyUnavailable
	}
	if !now.Before(key.NotAfter) {
		result.KeyIncident = "certificate-expired"
	}
	return result, nil
}

func onboardingTablesPresent(ctx context.Context, r onboardingReader) (bool, error) {
	var exists bool
	if r.QueryRow(ctx, `SELECT to_regclass('public.mdm_ade_onboarding_head') IS NOT NULL`).Scan(&exists) != nil {
		return false, ErrCustodyUnavailable
	}
	return exists, nil
}

// The command preflight cannot yet open the envelope. It refuses pending or
// missing head state conservatively; importBase then authenticates complete
// immutable history before candidate source access.
func checkADEOnboardingPreflight(ctx context.Context, r onboardingReader) error {
	exists, err := onboardingTablesPresent(ctx, r)
	if err != nil || !exists {
		return err
	}
	var pending bool
	err = r.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_onboarding_records WHERE record_kind='intent' AND NOT EXISTS(SELECT 1 FROM mdm_ade_onboarding_records outcome WHERE outcome.record_kind='terminal' AND outcome.intent_id=mdm_ade_onboarding_records.record_id))`).Scan(&pending)
	if err != nil {
		return ErrCustodyUnavailable
	}
	if pending {
		return ErrOnboardingPending
	}
	return nil
}
func (s *PostgresTokenCustody) checkOnboardingImportState(ctx context.Context, r onboardingReader, locked bool) error {
	exists, err := onboardingTablesPresent(ctx, r)
	if err != nil || !exists {
		return err
	}
	e, ok := s.envelope.(OnboardingEnvelope)
	if !ok {
		return ErrCustodyUnavailable
	}
	repo, err := newOnboardingRepository(ctx, r, e)
	if err != nil {
		return err
	}
	intent, outcome, err := repo.head(ctx, locked)
	if err != nil {
		return err
	}
	if intent != nil && outcome == nil {
		return ErrOnboardingPending
	}
	return nil
}

func lookupOnboardingOperation(ctx context.Context, r onboardingReader, table, column, op string) (string, error) {
	// Call sites are internal closed table/column names; no request-controlled SQL.
	if (table != "mdm_ade_onboarding_records" || column != "record_id") && (table != "mdm_ade_onboarding_candidates" || column != "candidate_id") {
		return "", ErrCustodyUnavailable
	}
	var id string
	err := r.QueryRow(ctx, `SELECT `+column+`::text FROM `+table+` WHERE operation_digest=$1`, op).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", ErrCustodyUnavailable
	}
	return id, nil
}
