package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const BrewfileSourceRevised FoundationEventName = "brewfile.source-revised"

type brewfileSourceRevisedEntry struct {
	actor, session, token, brewfile uuid.UUID
	previous, revision              uint64
	digest                          [sha256.Size]byte
}

func (brewfileSourceRevisedEntry) auditEntry() {}

// NewBrewfileSourceRevised retains identity and digest only, never source text.
func NewBrewfileSourceRevised(actor, session, brewfile string, previous, revision uint64, digest [sha256.Size]byte) (Entry, error) {
	a, ae := parseCanonicalAuditUUID(actor)
	s, se := parseCanonicalAuditUUID(session)
	b, be := parseCanonicalAuditUUID(brewfile)
	if ae != nil || se != nil || be != nil {
		return nil, errors.New("brewfile source audit entry is invalid")
	}
	e := brewfileSourceRevisedEntry{actor: a, session: s, brewfile: b, previous: previous, revision: revision, digest: digest}
	if err := e.validate(); err != nil {
		return nil, err
	}
	return e, nil
}

// NewAgentBrewfileSourceRevised records the credential acting for the grant's Owner.
func NewAgentBrewfileSourceRevised(actor, token, brewfile uuid.UUID, previous, revision uint64, digest [sha256.Size]byte) (Entry, error) {
	e := brewfileSourceRevisedEntry{actor: actor, token: token, brewfile: brewfile, previous: previous, revision: revision, digest: digest}
	if err := e.validate(); err != nil {
		return nil, err
	}
	return e, nil
}
func (e brewfileSourceRevisedEntry) validate() error {
	if e.actor == uuid.Nil || e.brewfile == uuid.Nil || (e.session == uuid.Nil) == (e.token == uuid.Nil) || e.previous == 0 || e.previous >= 1<<53-1 || e.revision != e.previous+1 {
		return errors.New("brewfile source audit entry is invalid")
	}
	return nil
}
func postgresBrewfileSourceRevisedEvent(e brewfileSourceRevisedEntry) (postgresAuditRecord, error) {
	if err := e.validate(); err != nil {
		return postgresAuditRecord{}, err
	}
	var session, token string
	if e.token == uuid.Nil {
		session = e.session.String()
	} else {
		token = e.token.String()
	}
	data, err := json.Marshal(struct {
		SessionID string `json:"sessionId,omitempty"`
		TokenID   string `json:"agentCredentialId,omitempty"`
		Previous  uint64 `json:"previousRevision"`
		Revision  uint64 `json:"configurationRevision"`
		Digest    string `json:"sourceDigest"`
	}{session, token, e.previous, e.revision, hex.EncodeToString(e.digest[:])})
	return postgresAuditRecord{eventType: string(BrewfileSourceRevised), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.brewfile, Valid: true}, data: data}, err
}
