package ade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

type onboardingBase struct {
	Version                string    `json:"version"`
	ServerUUID             string    `json:"server_uuid"`
	ServerName             string    `json:"server_name"`
	AccountHint            string    `json:"account_hint"`
	ExpiresAt              time.Time `json:"expires_at"`
	PriorKeyID             *string   `json:"prior_key_id"`
	PriorCertificateDigest *string   `json:"prior_certificate_digest"`
	// OrgID is the base token row's org_id when the intent was opened; empty
	// when the row had none. Only the acknowledgment rule reads it.
	OrgID string `json:"org_id,omitempty"`
}
type onboardingIntent struct {
	Version                     int             `json:"version"`
	RecordID                    string          `json:"record_id"`
	InstanceID                  string          `json:"instance_id"`
	Kind                        string          `json:"kind"`
	SessionID                   string          `json:"session_id"`
	Mode                        string          `json:"mode"`
	KeyID                       string          `json:"key_id"`
	CertificateDigest           string          `json:"certificate_digest"`
	Base                        *onboardingBase `json:"base"`
	PredecessorID               *string         `json:"predecessor_id"`
	CreatedAt                   time.Time       `json:"created_at"`
	OperationDigest             string          `json:"operation_digest"`
	RotationReason              *string         `json:"rotation_reason"`
	PriorKeyIncident            *string         `json:"prior_key_incident"`
	AcknowledgePriorKeyIncident bool            `json:"acknowledge_prior_key_incident"`
}
type onboardingTerminal struct {
	Version                 int       `json:"version"`
	RecordID                string    `json:"record_id"`
	InstanceID              string    `json:"instance_id"`
	Kind                    string    `json:"kind"`
	IntentID                string    `json:"intent_id"`
	SessionID               string    `json:"session_id"`
	Mode                    string    `json:"mode"`
	Outcome                 string    `json:"outcome"`
	BaseVersion             *string   `json:"base_version"`
	KeyID                   string    `json:"key_id"`
	TerminalAt              time.Time `json:"terminal_at"`
	OperationDigest         string    `json:"operation_digest"`
	CandidateID             *string   `json:"candidate_id"`
	InstalledVersion        *string   `json:"installed_version"`
	ExpectedServerUUID      *string   `json:"expected_server_uuid"`
	AccountHintAcknowledged bool      `json:"account_hint_acknowledged"`
}

// Separate from the public AccountIdentity DTO, whose JSON intentionally omits
// the hint. Encrypted candidate custody must authenticate the complete tuple.
type onboardingAccount struct {
	ServerUUID  string `json:"server_uuid"`
	ServerName  string `json:"server_name"`
	AccountHint string `json:"account_hint"`
	// OrgID is optional: a candidate without it installs a row without
	// org_id, which no later import treats as a renewal.
	OrgID string `json:"org_id,omitempty"`
}
type onboardingCandidate struct {
	Version           int               `json:"version"`
	CandidateID       string            `json:"candidate_id"`
	InstanceID        string            `json:"instance_id"`
	SessionID         string            `json:"session_id"`
	IntentID          string            `json:"intent_id"`
	KeyID             string            `json:"key_id"`
	BaseVersion       *string           `json:"base_version"`
	CertificateDigest string            `json:"certificate_digest"`
	UploadDigest      string            `json:"upload_digest"`
	Token             []byte            `json:"token"`
	Account           onboardingAccount `json:"account"`
	ExpiresAt         time.Time         `json:"expires_at"`
	VerifiedAt        time.Time         `json:"verified_at"`
	Deadline          time.Time         `json:"deadline"`
	OperationDigest   string            `json:"operation_digest"`
}

func (onboardingCandidate) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE candidate redacted]")
}
func (onboardingIntent) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE intent redacted]")
}

type onboardingReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}
type onboardingRepository struct {
	reader    onboardingReader
	envelope  OnboardingEnvelope
	instance  string
	prepared  *PreparedCredential
	operation *credentialOperation
}

func newOnboardingRepository(ctx context.Context, r onboardingReader, e OnboardingEnvelope) (onboardingRepository, error) {
	out := onboardingRepository{reader: r, envelope: e}
	if r == nil || e == nil || r.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&out.instance) != nil || !canonicalid.Valid(out.instance) {
		return out, ErrCustodyUnavailable
	}
	return out, nil
}
func (r onboardingRepository) key(ctx context.Context, id string) (onboardingKeyPayload, error) {
	if r.prepared != nil {
		return r.prepared.key(ctx, id)
	}
	var sealed brewcrypto.SealedADEOnboarding
	var created time.Time
	if !canonicalid.Valid(id) || r.reader.QueryRow(ctx, `SELECT dek_generation,aad_version,nonce,ciphertext,tag,created_at FROM mdm_ade_onboarding_key_custody WHERE key_id=$1`, id).Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &created) != nil {
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	raw, err := r.envelope.OpenADEOnboardingKey(ctx, id, sealed)
	if err != nil {
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	defer clear(raw)
	return decodeCredentialKey(raw, r.instance, id, created)
}
func decodeCredentialKey(raw []byte, instance, id string, created time.Time) (onboardingKeyPayload, error) {
	p, _, _, err := authenticateOnboardingKey(raw, instance, id)
	if err != nil || !adeExpiryDatabaseProjection(p.CreatedAt).Equal(created) {
		clear(p.PrivateKey)
		return onboardingKeyPayload{}, ErrCustodyUnavailable
	}
	return p, nil
}
func (r onboardingRepository) stateRaw(ctx context.Context, id string) ([]byte, string, string, string, error) {
	var sealed brewcrypto.SealedADEOnboarding
	var kind, intent, op string
	if !canonicalid.Valid(id) || r.reader.QueryRow(ctx, `SELECT dek_generation,aad_version,nonce,ciphertext,tag,record_kind,intent_id::text,operation_digest FROM mdm_ade_onboarding_records WHERE record_id=$1`, id).Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &kind, &intent, &op) != nil {
		return nil, "", "", "", ErrCustodyUnavailable
	}
	raw, err := r.envelope.OpenADEOnboardingState(ctx, id, sealed)
	if err != nil {
		return nil, "", "", "", ErrCustodyUnavailable
	}
	return raw, kind, intent, op, nil
}
func (r onboardingRepository) intent(ctx context.Context, id string) (onboardingIntent, error) {
	if r.prepared != nil {
		return r.prepared.intent(ctx, id)
	}
	raw, kind, intent, op, err := r.stateRaw(ctx, id)
	if err != nil {
		return onboardingIntent{}, err
	}
	defer clear(raw)
	return decodeCredentialIntent(raw, r.instance, id, kind, intent, op)
}
func decodeCredentialIntent(raw []byte, instance, id, kind, intent, op string) (onboardingIntent, error) {
	var p onboardingIntent
	if !requiredOnboardingFields(raw, "version", "record_id", "instance_id", "kind", "session_id", "mode", "key_id", "certificate_digest", "base", "predecessor_id", "created_at", "operation_digest", "rotation_reason", "prior_key_incident", "acknowledge_prior_key_incident") || strictOnboardingJSON(raw, &p) != nil || p.Version != 1 || p.RecordID != id || p.InstanceID != instance || p.Kind != "intent" || kind != p.Kind || intent != id || op != p.OperationDigest || !validDigest(op) || !canonicalid.Valid(p.SessionID) || !canonicalid.Valid(p.KeyID) || !validDigest(p.CertificateDigest) || !utcInstant(p.CreatedAt) {
		return p, ErrCustodyUnavailable
	}
	req := OnboardingStartRequest{Mode: p.Mode, RotationReason: p.RotationReason}
	if p.Mode == "rotate-key" {
		ack := p.AcknowledgePriorKeyIncident
		req.AcknowledgePriorKeyIncident = &ack
		if p.PriorKeyIncident != nil {
			switch *p.PriorKeyIncident {
			case "key-missing", "key-unusable", "key-compromised", "certificate-expired":
			default:
				return p, ErrCustodyUnavailable
			}
		}
	}
	if !req.valid() || (p.Mode == "rotate-key" && p.PriorKeyIncident == nil && *p.RotationReason != "planned-rotation") || (p.Mode != "rotate-key" && (p.PriorKeyIncident != nil || p.AcknowledgePriorKeyIncident)) || (p.Base == nil) != (p.Mode == "initial") || (p.PredecessorID != nil && !canonicalid.Valid(*p.PredecessorID)) {
		return p, ErrCustodyUnavailable
	}
	if p.Base != nil {
		fields, _ := object(raw)
		// org_id is present exactly when the base row had one (omitempty).
		base := []string{"version", "server_uuid", "server_name", "account_hint", "expires_at", "prior_key_id", "prior_certificate_digest"}
		if p.Base.OrgID != "" {
			base = append(base, "org_id")
		}
		if !requiredOnboardingFields(fields["base"], base...) {
			return p, ErrCustodyUnavailable
		}
		b := p.Base
		if b.OrgID != "" && !ValidServerIdentifier(b.OrgID) || !canonicalid.Valid(b.Version) || !onboardingServerIdentifier(b.ServerUUID) || !onboardingMetadataText(b.ServerName) || !onboardingMetadataText(b.AccountHint) || !utcInstant(b.ExpiresAt) || (b.PriorKeyID == nil) != (b.PriorCertificateDigest == nil) || (b.PriorKeyID != nil && (!canonicalid.Valid(*b.PriorKeyID) || !validDigest(*b.PriorCertificateDigest))) {
			return p, ErrCustodyUnavailable
		}
		if (p.Mode == "renew" || p.Mode == "rotate-key") && b.PriorKeyID == nil || p.Mode == "adopt-instance-key" && b.PriorKeyID != nil {
			return p, ErrCustodyUnavailable
		}
	}
	return p, nil
}
func intentBaseVersion(p onboardingIntent) *string {
	if p.Base == nil {
		return nil
	}
	v := p.Base.Version
	return &v
}
func sameOptional(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
func (r onboardingRepository) terminalByID(ctx context.Context, id string, i onboardingIntent) (onboardingTerminal, error) {
	if r.prepared != nil {
		return r.prepared.terminal(ctx, id, i)
	}
	raw, kind, intent, op, err := r.stateRaw(ctx, id)
	if err != nil {
		return onboardingTerminal{}, err
	}
	defer clear(raw)
	return decodeCredentialTerminal(raw, r.instance, id, kind, intent, op, i)
}
func decodeCredentialTerminal(raw []byte, instance, id, kind, intent, op string, i onboardingIntent) (onboardingTerminal, error) {
	var p onboardingTerminal
	if !requiredOnboardingFields(raw, "version", "record_id", "instance_id", "kind", "intent_id", "session_id", "mode", "outcome", "base_version", "key_id", "terminal_at", "operation_digest", "candidate_id", "installed_version", "expected_server_uuid", "account_hint_acknowledged") || strictOnboardingJSON(raw, &p) != nil || p.Version != 1 || p.RecordID != id || p.InstanceID != instance || p.Kind != "terminal" || kind != p.Kind || intent != i.RecordID || p.IntentID != i.RecordID || p.SessionID != i.SessionID || p.Mode != i.Mode || p.KeyID != i.KeyID || !sameOptional(p.BaseVersion, intentBaseVersion(i)) || op != p.OperationDigest || !validDigest(op) || !utcInstant(p.TerminalAt) || p.TerminalAt.Before(i.CreatedAt) {
		return p, ErrCustodyUnavailable
	}
	switch p.Outcome {
	case "completed":
		if p.CandidateID == nil || p.InstalledVersion == nil || p.ExpectedServerUUID == nil || !canonicalid.Valid(*p.CandidateID) || !canonicalid.Valid(*p.InstalledVersion) || !onboardingServerIdentifier(*p.ExpectedServerUUID) {
			return p, ErrCustodyUnavailable
		}
	case "abandoned":
		if p.CandidateID != nil || p.InstalledVersion != nil || p.ExpectedServerUUID != nil || p.AccountHintAcknowledged {
			return p, ErrCustodyUnavailable
		}
	default:
		return p, ErrCustodyUnavailable
	}
	return p, nil
}

// A terminal outcome is looked up independently of the mutable head. The unique
// partial index makes concurrent completion/abandonment mutually exclusive.
func (r onboardingRepository) outcome(ctx context.Context, i onboardingIntent) (*onboardingTerminal, error) {
	var id string
	err := r.reader.QueryRow(ctx, `SELECT record_id::text FROM mdm_ade_onboarding_records WHERE record_kind='terminal' AND intent_id=$1`, i.RecordID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrCustodyUnavailable
	}
	p, err := r.terminalByID(ctx, id, i)
	if err != nil {
		return nil, err
	}
	return &p, nil
}
func (r onboardingRepository) head(ctx context.Context, lock bool) (*onboardingIntent, *onboardingTerminal, error) {
	query := `SELECT intent_id::text,terminal_id::text FROM mdm_ade_onboarding_head WHERE singleton`
	if lock {
		query += ` FOR UPDATE`
	}
	var id string
	var terminal *string
	err := r.reader.QueryRow(ctx, query).Scan(&id, &terminal)
	if errors.Is(err, pgx.ErrNoRows) {
		var history bool
		if r.reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_onboarding_records)`).Scan(&history) != nil || history {
			return nil, nil, ErrCustodyUnavailable
		}
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, ErrCustodyUnavailable
	}
	var otherPending bool
	if r.reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_onboarding_records i WHERE i.record_kind='intent' AND i.record_id<>$1 AND NOT EXISTS(SELECT 1 FROM mdm_ade_onboarding_records t WHERE t.record_kind='terminal' AND t.intent_id=i.record_id))`, id).Scan(&otherPending) != nil || otherPending {
		return nil, nil, ErrCustodyUnavailable
	}
	i, err := r.intent(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	outcome, err := r.outcome(ctx, i)
	if err != nil {
		return nil, nil, err
	}
	if (terminal == nil) != (outcome == nil) || terminal != nil && *terminal != outcome.RecordID {
		return nil, nil, ErrCustodyUnavailable
	}
	return &i, outcome, nil
}
func (r onboardingRepository) candidate(ctx context.Context, id string, i onboardingIntent) (onboardingCandidate, error) {
	if r.prepared != nil {
		return r.prepared.candidate(ctx, id, i)
	}
	var sealed brewcrypto.SealedADEOnboarding
	var intent, op string
	var created time.Time
	if !canonicalid.Valid(id) || r.reader.QueryRow(ctx, `SELECT dek_generation,aad_version,nonce,ciphertext,tag,intent_id::text,operation_digest,created_at FROM mdm_ade_onboarding_candidates WHERE candidate_id=$1`, id).Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &intent, &op, &created) != nil {
		return onboardingCandidate{}, ErrCustodyUnavailable
	}
	raw, err := r.envelope.OpenADEOnboardingCandidate(ctx, id, sealed)
	if err != nil {
		return onboardingCandidate{}, ErrCustodyUnavailable
	}
	defer clear(raw)
	return decodeCredentialCandidate(raw, r.instance, id, intent, op, created, i)
}
func decodeCredentialCandidate(raw []byte, instance, id, intent, op string, created time.Time, i onboardingIntent) (onboardingCandidate, error) {
	var p onboardingCandidate
	fail := func() (onboardingCandidate, error) {
		clear(p.Token)
		return onboardingCandidate{}, ErrCustodyUnavailable
	}
	limits, err := OnboardingLimitsV1()
	if err != nil {
		return fail()
	}
	if !requiredOnboardingFields(raw, "version", "candidate_id", "instance_id", "session_id", "intent_id", "key_id", "base_version", "certificate_digest", "upload_digest", "token", "account", "expires_at", "verified_at", "deadline", "operation_digest") || strictOnboardingJSON(raw, &p) != nil || p.Version != 1 || p.CandidateID != id || p.InstanceID != instance || p.IntentID != i.RecordID || intent != i.RecordID || p.SessionID != i.SessionID || p.KeyID != i.KeyID || p.CertificateDigest != i.CertificateDigest || !sameOptional(p.BaseVersion, intentBaseVersion(i)) || op != p.OperationDigest || !validDigest(op) || !validDigest(p.UploadDigest) || !utcInstant(p.ExpiresAt) || !utcInstant(p.VerifiedAt) || !utcInstant(p.Deadline) || !p.Deadline.Equal(p.VerifiedAt.Add(time.Duration(limits.CandidateSeconds)*time.Second)) || p.VerifiedAt.Before(i.CreatedAt) || !adeExpiryDatabaseProjection(p.VerifiedAt).Equal(created) || !onboardingServerIdentifier(p.Account.ServerUUID) || !onboardingMetadataText(p.Account.ServerName) || !onboardingMetadataText(p.Account.AccountHint) || p.Account.OrgID != "" && !ValidServerIdentifier(p.Account.OrgID) {
		return fail()
	}
	token, err := ParseServerToken(p.Token, CredentialCoordinates{TokenCustodyReference, id}, p.ExpiresAt.Add(-time.Nanosecond))
	if err != nil {
		return fail()
	}
	matches := token.expiresAt.Equal(p.ExpiresAt)
	token.Clear()
	if !matches {
		return fail()
	}
	return p, nil
}
func candidateMatchesBinding(p onboardingCandidate, b tokenBinding) bool {
	return bytes.Equal(p.Token, b.Token) && p.ExpiresAt.Equal(b.ExpiresAt) && p.Account.ServerUUID == b.ServerUUID && p.Account.ServerName == b.ServerName && p.Account.AccountHint == b.AccountHint
}

func marshalOnboarding(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	limits, e := OnboardingLimitsV1()
	if err != nil || e != nil || len(raw) == 0 || len(raw) > limits.PayloadBytes {
		clear(raw)
		return nil, ErrCustodyUnavailable
	}
	return raw, nil
}
func insertOnboardingCandidate(ctx context.Context, tx pgx.Tx, e OnboardingEnvelope, p onboardingCandidate) error {
	raw, err := marshalOnboarding(p)
	if err != nil {
		return err
	}
	defer clear(raw)
	sealed, err := e.SealADEOnboardingCandidate(ctx, p.CandidateID, raw)
	if err != nil {
		return ErrCustodyUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_candidates(candidate_id,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, p.CandidateID, p.IntentID, p.OperationDigest, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, adeExpiryDatabaseProjection(p.VerifiedAt))
	if err != nil {
		return ErrCustodyUnavailable
	}
	return nil
}
