package ade

import (
	"context"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// CredentialFacts is authenticated historical metadata only. It grants neither
// actor authority nor current usability, assignment eligibility or admission.
type CredentialFacts struct {
	Reference, Version, ServerID string
	ExpiresAt                    time.Time
}
type CredentialPreparation struct {
	owner    *CredentialPreparation
	pool     *pgxpool.Pool
	factory  *brewcrypto.TxCipherFactory
	instance string
}

func (p *CredentialPreparation) configured() bool {
	return p != nil && p.owner == p && p.pool != nil && p.factory != nil && canonicalid.Valid(p.instance) && p.factory.InstanceID() == p.instance
}

// InstanceID reports constructor configuration only, never custody or authority.
func (p *CredentialPreparation) InstanceID() string {
	if !p.configured() {
		return ""
	}
	return p.instance
}

// MatchesConfiguration compares exact immutable configuration, without I/O.
func (p *CredentialPreparation) MatchesConfiguration(pool *pgxpool.Pool, instanceID string) bool {
	return pool != nil && instanceID != "" && p.configured() && p.pool == pool && p.instance == instanceID
}

// OwnsPrepared reports original open normal-purpose ownership, not context
// liveness, current resources, token usability, actor authority or commit proof.
func (p *CredentialPreparation) OwnsPrepared(value *PreparedCredential) bool {
	return p.configured() && value != nil && value.state != nil && value.state.owner == value && value.state.preparation == p && value.state.purpose == credentialPublicNormal && !value.state.closed.Load()
}

func NewCredentialPreparation(pool *pgxpool.Pool, f *brewcrypto.TxCipherFactory, instanceID string) (*CredentialPreparation, error) {
	if pool == nil || !canonicalid.Valid(instanceID) || f.InstanceID() == "" || f.InstanceID() != instanceID {
		return nil, ErrCustodyUnavailable
	}
	p := &CredentialPreparation{pool: pool, factory: f, instance: instanceID}
	p.owner = p
	return p, nil
}

type credentialPreparationPurpose uint8

const (
	credentialPurposeInvalid credentialPreparationPurpose = iota
	credentialCeremony
	credentialPublicNormal
)

type PreparedCredential struct{ state *preparedCredentialState }
type preparedCredentialState struct {
	owner       *PreparedCredential
	preparation *CredentialPreparation
	ctx         context.Context
	purpose     credentialPreparationPurpose
	closed      atomic.Bool
	bundle      credentialBundle
	facts       CredentialFacts
	view        credentialView
}
type authenticatedValue[T any] struct {
	value T
	err   error
}
type credentialView struct {
	tokens        map[string]authenticatedValue[onboardingTokenBinding]
	keys          map[string]authenticatedValue[onboardingKeyPayload]
	intents       map[string]authenticatedValue[onboardingIntent]
	terminals     map[string]authenticatedValue[onboardingTerminal]
	candidates    map[string]authenticatedValue[onboardingCandidate]
	historyErrors map[string]error
	normalErrors  map[string]error
	headError     error
}
type credentialMaterial struct {
	key       onboardingKeyPayload
	candidate onboardingCandidate
	token     *ServerToken
}

func (m *credentialMaterial) close() {
	if m != nil {
		clear(m.key.PrivateKey)
		clear(m.candidate.Token)
		m.token.Clear()
		*m = credentialMaterial{}
	}
}

type credentialMaterialSelection struct {
	keyID, candidateID string
	load               bool
}

// Interface equality is safe only when the actual values, including values
// nested in interface fields, are comparable. Reject typed nils before invoking
// any Context method; this is not a recovery policy for arbitrary Context bugs.
func comparableCredentialContext(ctx context.Context) bool {
	value := reflect.ValueOf(ctx)
	if !value.IsValid() || !value.Comparable() {
		return false
	}
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !value.IsNil()
	default:
		return true
	}
}
func (p *PreparedCredential) valid(ctx context.Context) bool {
	return p != nil && p.state != nil && p.state.owner == p && !p.state.closed.Load() && p.state.preparation.configured() && p.state.purpose != credentialPurposeInvalid && comparableCredentialContext(ctx) && comparableCredentialContext(p.state.ctx) && ctx == p.state.ctx && ctx.Err() == nil
}
func (p *PreparedCredential) Close() {
	if p != nil && p.state != nil && p.state.owner == p {
		p.state.closed.Store(true)
	}
}
func (p *PreparedCredential) Facts() CredentialFacts {
	if p == nil || p.state == nil || !p.valid(p.state.ctx) {
		return CredentialFacts{}
	}
	return p.state.facts
}
func (p *CredentialPreparation) Prepare(ctx context.Context) (*PreparedCredential, error) {
	out, m, err := p.prepare(ctx, credentialMaterialSelection{})
	defer m.close()
	if err != nil {
		return nil, err
	}
	var now time.Time
	if p.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		out.Close()
		return nil, ErrCustodyUnavailable
	}
	if err = out.normal(ctx, true, now); err != nil {
		out.Close()
		return nil, err
	}
	out.state.purpose = credentialPublicNormal
	return out, nil
}

// prepare is diagnostic/ceremony preparation, not a normal bridge grant. Its
// private disposable material output never becomes part of PreparedCredential.
func (p *CredentialPreparation) prepare(ctx context.Context, selection credentialMaterialSelection) (*PreparedCredential, *credentialMaterial, error) {
	material := &credentialMaterial{}
	fail := func() (*PreparedCredential, *credentialMaterial, error) {
		material.close()
		return nil, material, ErrCustodyUnavailable
	}
	if !p.configured() || !comparableCredentialContext(ctx) || ctx.Err() != nil {
		return fail()
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return fail()
	}
	// This transaction is completely released before entering envelope resources.
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fail()
	}
	b, err := fetchCredentialBundle(ctx, tx)
	if err == nil {
		err = tx.Commit(ctx)
	} else {
		_ = tx.Rollback(ctx)
	}
	if err != nil || b.envelope.InstanceID != p.instance {
		return fail()
	}
	var view credentialView
	// Quarantine/missing-active history is a refusal transcript, never an
	// authenticated binding. Preserve preflight refusal before any crypto.
	if !b.quarantine && (b.coordinates.Reference != "" || len(b.tokens) == 0) {
		err = txentry.WithinEnvelopeResources(ctx, p.pool, p.instance, func(scope *txentry.EnvelopeScope) error {
			e, eerr := scope.Snapshot(ctx, p.instance)
			if eerr != nil || !reflect.DeepEqual(e, b.envelope) {
				return ErrStaleImport
			}
			cipher, eerr := p.factory.Open(ctx, scope)
			if eerr != nil {
				return ErrCustodyUnavailable
			}
			defer cipher.Close()
			// Fixed pure authentication of preloaded bytes only. No SQL, repository,
			// callback injection, resolver, pool operation or lazy initialization here.
			view, eerr = authenticateCredentialBundle(ctx, cipher, scope, b, selection, material)
			return eerr
		})
	}
	if err != nil {
		return fail()
	}
	out := &PreparedCredential{}
	out.state = &preparedCredentialState{owner: out, preparation: p, ctx: ctx, purpose: credentialCeremony, bundle: b, view: view}
	if v, ok := view.tokens[b.coordinates.Version]; ok && v.err == nil {
		out.state.facts = CredentialFacts{b.coordinates.Reference, b.coordinates.Version, v.value.ServerUUID, v.value.ExpiresAt}
	}
	if !out.valid(ctx) {
		out.Close()
		return fail()
	}
	return out, material, nil
}

func authenticateCredentialBundle(ctx context.Context, c *brewcrypto.TxCipher, scope *txentry.EnvelopeScope, b credentialBundle, selection credentialMaterialSelection, m *credentialMaterial) (credentialView, error) {
	v := credentialView{tokens: map[string]authenticatedValue[onboardingTokenBinding]{}, keys: map[string]authenticatedValue[onboardingKeyPayload]{}, intents: map[string]authenticatedValue[onboardingIntent]{}, terminals: map[string]authenticatedValue[onboardingTerminal]{}, candidates: map[string]authenticatedValue[onboardingCandidate]{}, historyErrors: map[string]error{}, normalErrors: map[string]error{}}
	// Erase every plaintext even when decoding or graph authentication refuses.
	defer func() {
		for id, x := range v.tokens {
			clear(x.value.Token)
			x.value.Token = nil
			v.tokens[id] = x
		}
		for id, x := range v.keys {
			clear(x.value.PrivateKey)
			x.value.PrivateKey = nil
			v.keys[id] = x
		}
		for id, x := range v.candidates {
			clear(x.value.Token)
			x.value.Token = nil
			v.candidates[id] = x
		}
	}()
	for id, row := range b.tokens {
		raw, err := c.OpenMDMADEToken(ctx, scope, id, row)
		var x onboardingTokenBinding
		if err == nil {
			x, err = decodeOnboardingTokenBinding(raw, CredentialCoordinates{TokenCustodyReference, id})
		}
		clear(raw)
		v.tokens[id] = authenticatedValue[onboardingTokenBinding]{x, err}
	}
	for id, row := range b.keys {
		raw, err := c.OpenADEOnboardingKey(ctx, scope, id, row.Sealed)
		var x onboardingKeyPayload
		if err == nil {
			x, err = decodeCredentialKey(raw, b.envelope.InstanceID, id, row.Created)
		}
		clear(raw)
		v.keys[id] = authenticatedValue[onboardingKeyPayload]{x, err}
	}
	// Intent and terminal decoding are separate passes: map order is immaterial.
	for id, row := range b.states {
		if row.Kind != "intent" {
			continue
		}
		raw, err := c.OpenADEOnboardingState(ctx, scope, id, row.Sealed)
		var x onboardingIntent
		if err == nil {
			x, err = decodeCredentialIntent(raw, b.envelope.InstanceID, id, row.Kind, row.Intent, row.Operation)
		}
		clear(raw)
		v.intents[id] = authenticatedValue[onboardingIntent]{x, err}
	}
	for id, row := range b.states {
		if row.Kind != "terminal" {
			continue
		}
		raw, err := c.OpenADEOnboardingState(ctx, scope, id, row.Sealed)
		i, ok := v.intents[row.Intent]
		var x onboardingTerminal
		if err == nil && ok && i.err == nil {
			x, err = decodeCredentialTerminal(raw, b.envelope.InstanceID, id, row.Kind, row.Intent, row.Operation, i.value)
		} else {
			err = ErrCustodyUnavailable
		}
		clear(raw)
		v.terminals[id] = authenticatedValue[onboardingTerminal]{x, err}
	}
	for id, row := range b.candidates {
		raw, err := c.OpenADEOnboardingCandidate(ctx, scope, id, row.Sealed)
		i, ok := v.intents[row.Intent]
		var x onboardingCandidate
		if err == nil && ok && i.err == nil {
			x, err = decodeCredentialCandidate(raw, b.envelope.InstanceID, id, row.Intent, row.Operation, row.Created, i.value)
		} else {
			err = ErrCustodyUnavailable
		}
		clear(raw)
		v.candidates[id] = authenticatedValue[onboardingCandidate]{x, err}
	}
	outcomes := indexCredentialOutcomes(b, v)
	v.headError = v.checkHead(b, outcomes)
	for id, x := range v.tokens {
		err := x.err
		if err == nil && x.value.Onboarding != nil {
			err = v.checkHistory(id, x.value, outcomes)
		}
		v.historyErrors[id] = err
		if err == nil && x.value.Onboarding != nil {
			key, ok := v.keys[x.value.Onboarding.KeyID]
			if !ok || key.err != nil || key.value.CertificateDigest != x.value.Onboarding.CertificateDigest {
				err = ErrCustodyUnavailable
			}
		}
		v.normalErrors[id] = err
	}
	if selection.keyID != "" {
		x, ok := v.keys[selection.keyID]
		if !ok || x.err != nil {
			return v, ErrCustodyUnavailable
		}
		m.key = x.value
		m.key.PrivateKey = append([]byte(nil), x.value.PrivateKey...)
	}
	if selection.candidateID != "" {
		x, ok := v.candidates[selection.candidateID]
		if !ok || x.err != nil {
			return v, ErrCustodyUnavailable
		}
		m.candidate = x.value
		m.candidate.Token = append([]byte(nil), x.value.Token...)
	}
	if selection.load {
		x, ok := v.tokens[b.coordinates.Version]
		if !ok || x.err != nil || v.normalErrors[b.coordinates.Version] != nil {
			return v, ErrCustodyUnavailable
		}
		token, err := ParseServerToken(x.value.Token, b.coordinates, b.observed)
		if err != nil {
			return v, err
		}
		m.token = token
	}
	return v, nil
}

// This temporary index is built once from the complete preloaded state set.
// Presence deliberately includes undecodable terminals for the negative pending
// selector. Authentication/uniqueness is separately required when using an
// outcome. The index is not retained in PreparedCredential and contains no key
// or token material; the complete original sets still compare under locks.
type credentialOutcomeIndex map[string]authenticatedValue[onboardingTerminal]

func indexCredentialOutcomes(b credentialBundle, v credentialView) credentialOutcomeIndex {
	out := make(credentialOutcomeIndex)
	for id, row := range b.states {
		if row.Kind != "terminal" {
			continue
		}
		if _, duplicate := out[row.Intent]; duplicate {
			out[row.Intent] = authenticatedValue[onboardingTerminal]{err: ErrCustodyUnavailable}
			continue
		}
		x, ok := v.terminals[id]
		if !ok || x.err != nil {
			x = authenticatedValue[onboardingTerminal]{err: ErrCustodyUnavailable}
		}
		out[row.Intent] = x
	}
	return out
}
func (out credentialOutcomeIndex) outcome(id string) (*onboardingTerminal, error) {
	x, ok := out[id]
	if !ok {
		return nil, nil
	}
	if x.err != nil {
		return nil, ErrCustodyUnavailable
	}
	value := x.value
	return &value, nil
}
func (v credentialView) checkHead(b credentialBundle, outcomes credentialOutcomeIndex) error {
	if b.headIntent == "" {
		if len(b.states) != 0 {
			return ErrCustodyUnavailable
		}
		return nil
	}
	i, ok := v.intents[b.headIntent]
	if !ok || i.err != nil {
		return ErrCustodyUnavailable
	}
	for id, row := range b.states {
		if row.Kind != "intent" || id == b.headIntent {
			continue
		}
		// Match the actual negative pending selector: existence, not recursive
		// authentication of every historical predecessor's terminal graph.
		if _, terminalExists := outcomes[id]; !terminalExists {
			return ErrCustodyUnavailable
		}
	}
	out, err := outcomes.outcome(b.headIntent)
	if err != nil || (out == nil) != (b.headTerminal == nil) || out != nil && out.RecordID != *b.headTerminal {
		return ErrCustodyUnavailable
	}
	return nil
}
func (v credentialView) checkHistory(id string, x onboardingTokenBinding, outcomes credentialOutcomeIndex) error {
	fail := ErrCustodyUnavailable
	if v.headError != nil || x.Onboarding == nil {
		return fail
	}
	p := x.Onboarding
	i, ok := v.intents[p.IntentID]
	if !ok || i.err != nil || i.value.SessionID != p.SessionID || i.value.KeyID != p.KeyID || i.value.CertificateDigest != p.CertificateDigest {
		return fail
	}
	candidate, ok := v.candidates[p.CandidateID]
	if !ok || candidate.err != nil || candidate.value.IntentID != i.value.RecordID {
		return fail
	}
	t, err := outcomes.outcome(i.value.RecordID)
	a := candidate.value
	if err != nil || t == nil || t.Outcome != "completed" || t.CandidateID == nil || *t.CandidateID != p.CandidateID || t.InstalledVersion == nil || *t.InstalledVersion != id || !candidateMatchesBinding(a, x.tokenBinding) || t.TerminalAt.Before(a.VerifiedAt) || !t.TerminalAt.Before(a.Deadline) || !t.TerminalAt.Before(a.ExpiresAt) || t.ExpectedServerUUID == nil || *t.ExpectedServerUUID != a.Account.ServerUUID {
		return fail
	}
	if base := i.value.Base; base != nil {
		prior, ok := v.tokens[base.Version]
		if !ok || prior.err != nil || base.ServerUUID != a.Account.ServerUUID || prior.value.ServerUUID != base.ServerUUID || prior.value.ServerName != base.ServerName || prior.value.AccountHint != base.AccountHint || !prior.value.ExpiresAt.Equal(base.ExpiresAt) || (prior.value.Onboarding == nil) != (base.PriorKeyID == nil) {
			return fail
		}
		if prior.value.Onboarding != nil && (*base.PriorKeyID != prior.value.Onboarding.KeyID || *base.PriorCertificateDigest != prior.value.Onboarding.CertificateDigest) {
			return fail
		}
	}
	changed := i.value.Base != nil && accountHintNeedsAcknowledgment(i.value.Base.ServerUUID, i.value.Base.AccountHint, i.value.Base.OrgID, AccountIdentity{ServerUUID: a.Account.ServerUUID, AccountHint: a.Account.AccountHint, OrgID: a.Account.OrgID})
	if changed != t.AccountHintAcknowledged {
		return fail
	}
	return nil
}
func (p *PreparedCredential) normal(ctx context.Context, usable bool, now time.Time) error {
	if !p.valid(ctx) {
		return ErrCustodyUnavailable
	}
	b := p.state.bundle
	if b.quarantine {
		return ErrConversionRequired
	}
	if p.state.view.headError != nil {
		return ErrCustodyUnavailable
	}
	if b.coordinates.Reference != TokenCustodyReference || !canonicalid.Valid(b.coordinates.Version) || b.expiry == nil {
		return ErrCustodyUnavailable
	}
	x, ok := p.state.view.tokens[b.coordinates.Version]
	if !ok || x.err != nil || p.state.view.normalErrors[b.coordinates.Version] != nil || x.value.ServerUUID != b.identity.ServerUUID || x.value.ServerName != b.identity.ServerName || x.value.AccountHint != b.identity.AccountHint || !adeExpiryDatabaseProjection(x.value.ExpiresAt).Equal(*b.expiry) {
		return ErrCustodyUnavailable
	}
	if usable && !now.Before(x.value.ExpiresAt) {
		return failure("credential-load", "credential-expired", 0)
	}
	return nil
}
func (p *PreparedCredential) repository(ctx context.Context, r onboardingReader) (onboardingRepository, error) {
	if !p.valid(ctx) {
		return onboardingRepository{}, ErrCustodyUnavailable
	}
	return onboardingRepository{reader: r, instance: p.state.preparation.instance, prepared: p}, nil
}
func (p *PreparedCredential) key(ctx context.Context, id string) (onboardingKeyPayload, error) {
	if !p.valid(ctx) {
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	x, ok := p.state.view.keys[id]
	if !ok || x.err != nil {
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	x.value.CertificateDER = append([]byte(nil), x.value.CertificateDER...)
	x.value.PublicKeyDER = append([]byte(nil), x.value.PublicKeyDER...)
	return x.value, nil
}
func (p *PreparedCredential) intent(ctx context.Context, id string) (onboardingIntent, error) {
	if !p.valid(ctx) {
		return onboardingIntent{}, ErrCustodyUnavailable
	}
	x, ok := p.state.view.intents[id]
	if !ok || x.err != nil {
		return onboardingIntent{}, ErrCustodyUnavailable
	}
	return copyCredentialIntent(x.value), nil
}
func copyCredentialIntent(i onboardingIntent) onboardingIntent {
	if i.Base != nil {
		b := *i.Base
		b.PriorKeyID = detached(b.PriorKeyID)
		b.PriorCertificateDigest = detached(b.PriorCertificateDigest)
		i.Base = &b
	}
	i.PredecessorID = detached(i.PredecessorID)
	i.RotationReason = detached(i.RotationReason)
	i.PriorKeyIncident = detached(i.PriorKeyIncident)
	return i
}
func (p *PreparedCredential) terminal(ctx context.Context, id string, i onboardingIntent) (onboardingTerminal, error) {
	if !p.valid(ctx) {
		return onboardingTerminal{}, ErrCustodyUnavailable
	}
	x, ok := p.state.view.terminals[id]
	if !ok || x.err != nil || x.value.IntentID != i.RecordID {
		return onboardingTerminal{}, ErrCustodyUnavailable
	}
	t := x.value
	t.BaseVersion = detached(t.BaseVersion)
	t.CandidateID = detached(t.CandidateID)
	t.InstalledVersion = detached(t.InstalledVersion)
	t.ExpectedServerUUID = detached(t.ExpectedServerUUID)
	return t, nil
}
func (p *PreparedCredential) candidate(ctx context.Context, id string, i onboardingIntent) (onboardingCandidate, error) {
	if !p.valid(ctx) {
		return onboardingCandidate{}, ErrCustodyUnavailable
	}
	x, ok := p.state.view.candidates[id]
	if !ok || x.err != nil || x.value.IntentID != i.RecordID {
		return onboardingCandidate{}, ErrCustodyUnavailable
	}
	x.value.BaseVersion = detached(x.value.BaseVersion)
	return x.value, nil
}
