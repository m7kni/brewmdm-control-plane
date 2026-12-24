package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Changes of the policy signing key. They name epochs and public fingerprints.
// The database admits no key material and no signature in them.
const (
	// PolicySigningKeyChanged is a new key becoming active.
	PolicySigningKeyChanged FoundationEventName = "policy.signing-key.changed"
	// PolicySigningKeyRetired is an old key ending, its private key erased.
	PolicySigningKeyRetired FoundationEventName = "policy.signing-key.retired"
)

// PolicySigningKey names the key a change replaced or a retirement ended, and
// who did it. Exactly one of Session and AgentCredential is set.
type PolicySigningKey struct {
	Actor, Session, AgentCredential uuid.UUID
	Epoch                           int64
	Fingerprint                     []byte
	// DevicesLeft is how many Macs accepted only this key at that moment.
	DevicesLeft int64
	At          time.Time
}

type policySigningKeyEntry struct {
	event           FoundationEventName
	fact            PolicySigningKey
	nextEpoch       int64
	nextFingerprint []byte
	chain           string
}

func (policySigningKeyEntry) auditEntry() {}

// NewPolicySigningKeyChanged records a change. signed is false when the old key
// could not sign for the new one, so no Mac can follow the change.
func NewPolicySigningKeyChanged(fact PolicySigningKey, nextEpoch int64, nextFingerprint []byte, signed bool) (Entry, error) {
	if nextEpoch != fact.Epoch+1 || len(nextFingerprint) != sha256.Size {
		return nil, errors.New("invalid policy signing key change audit")
	}
	chain := "broken"
	if signed {
		chain = "signed"
	}
	return newPolicySigningKeyEntry(policySigningKeyEntry{event: PolicySigningKeyChanged, fact: fact, nextEpoch: nextEpoch, nextFingerprint: nextFingerprint, chain: chain})
}

// NewPolicySigningKeyRetired records an old key ending.
func NewPolicySigningKeyRetired(fact PolicySigningKey) (Entry, error) {
	return newPolicySigningKeyEntry(policySigningKeyEntry{event: PolicySigningKeyRetired, fact: fact})
}

func newPolicySigningKeyEntry(entry policySigningKeyEntry) (Entry, error) {
	fact := entry.fact
	if fact.Actor == uuid.Nil || (fact.Session == uuid.Nil) == (fact.AgentCredential == uuid.Nil) || fact.Epoch <= 0 ||
		len(fact.Fingerprint) != sha256.Size || fact.DevicesLeft < 0 || !validAuditOccurredAt(fact.At) {
		return nil, errors.New("invalid policy signing key audit")
	}
	return entry, nil
}

func (entry policySigningKeyEntry) record() (postgresAuditRecord, error) {
	text := func(id uuid.UUID) string {
		if id == uuid.Nil {
			return ""
		}
		return id.String()
	}
	data, err := json.Marshal(struct {
		SchemaVersion   int    `json:"schemaVersion"`
		Epoch           int64  `json:"epoch"`
		Fingerprint     string `json:"fingerprint"`
		DevicesLeft     int64  `json:"devicesLeft"`
		SessionID       string `json:"sessionId,omitempty"`
		AgentCredential string `json:"agentCredentialId,omitempty"`
		NextEpoch       int64  `json:"nextEpoch,omitempty"`
		NextFingerprint string `json:"nextFingerprint,omitempty"`
		Chain           string `json:"chain,omitempty"`
	}{1, entry.fact.Epoch, hex.EncodeToString(entry.fact.Fingerprint), entry.fact.DevicesLeft, text(entry.fact.Session), text(entry.fact.AgentCredential),
		entry.nextEpoch, hex.EncodeToString(entry.nextFingerprint), entry.chain})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType: string(entry.event), actor: pgtype.UUID{Bytes: entry.fact.Actor, Valid: true}, occurredAt: entry.fact.At, data: data,
	}, nil
}
