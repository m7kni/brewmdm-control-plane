package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const AdvisoryRiskAccepted FoundationEventName = "vulnerability.risk-accepted"

type advisoryRiskAcceptedEntry struct {
	actor, session, credential, acceptance uuid.UUID
}

func (advisoryRiskAcceptedEntry) auditEntry() {}

// NewAdvisoryRiskAccepted attributes an acceptance without copying the Owner's reason into the audit stream.
func NewAdvisoryRiskAccepted(actor, session, credential, acceptance uuid.UUID) (Entry, error) {
	entry := advisoryRiskAcceptedEntry{actor, session, credential, acceptance}
	if !entry.valid() {
		return nil, errors.New("invalid advisory risk audit entry")
	}
	return entry, nil
}

func (e advisoryRiskAcceptedEntry) valid() bool {
	return e.actor != uuid.Nil && e.acceptance != uuid.Nil && (e.session == uuid.Nil) != (e.credential == uuid.Nil)
}

func (e advisoryRiskAcceptedEntry) record() (postgresAuditRecord, error) {
	if !e.valid() {
		return postgresAuditRecord{}, errors.New("invalid advisory risk audit entry")
	}
	key, id := "sessionId", e.session
	if e.credential != uuid.Nil {
		key, id = "agentCredentialId", e.credential
	}
	data, err := json.Marshal(map[string]string{key: id.String()})
	return postgresAuditRecord{eventType: string(AdvisoryRiskAccepted), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.acceptance, Valid: true}, data: data}, err
}
