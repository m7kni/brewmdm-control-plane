package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// CustomAttributeDefinitionsPublished names the actor and immutable definition
// set, never its definitions or any values reported by endpoints.
const CustomAttributeDefinitionsPublished FoundationEventName = "custom-attribute.definitions.published"

// CustomAttributeValueChanged records an authored set or clear, never the value.
const CustomAttributeValueChanged FoundationEventName = "custom-attribute.value.changed"

type customAttributeDefinitionsPublishedEntry struct {
	actor uuid.UUID
	setID uuid.UUID
	at    time.Time
}

func (customAttributeDefinitionsPublishedEntry) auditEntry() {}

// NewCustomAttributeDefinitionsPublished records a committed definition set publication.
func NewCustomAttributeDefinitionsPublished(actor, setID uuid.UUID, occurredAt time.Time) (Entry, error) {
	entry := customAttributeDefinitionsPublishedEntry{actor: actor, setID: setID, at: occurredAt}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry customAttributeDefinitionsPublishedEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.setID == uuid.Nil || !validAuditOccurredAt(entry.at) {
		return postgresAuditRecord{}, errors.New("invalid custom attribute definition publication audit")
	}
	return postgresAuditRecord{
		eventType:  string(CustomAttributeDefinitionsPublished),
		actor:      pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject:    pgtype.UUID{Bytes: entry.setID, Valid: true},
		occurredAt: entry.at,
		data:       []byte(`{}`),
	}, nil
}

type customAttributeValueChangedEntry struct {
	actor, device, definition uuid.UUID
	session, agentCredential  uuid.UUID
	kind                      string
	clear                     bool
	at                        time.Time
}

func (customAttributeValueChangedEntry) auditEntry() {}

// NewCustomAttributeValueChanged records the actor, device, definition and set
// or clear action. Exactly one of session (a browser session) and
// agentCredential (the token ID of an agent grant) names how the actor acted.
func NewCustomAttributeValueChanged(actor, session, agentCredential, device, definition uuid.UUID, kind string, cleared bool, at time.Time) (Entry, error) {
	entry := customAttributeValueChangedEntry{actor: actor, session: session, agentCredential: agentCredential, device: device, definition: definition, kind: kind, clear: cleared, at: at}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry customAttributeValueChangedEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.device == uuid.Nil || entry.definition == uuid.Nil || !validAuditOccurredAt(entry.at) || (entry.session == uuid.Nil) == (entry.agentCredential == uuid.Nil) || (entry.kind != "endpoint" && entry.kind != "enrolment") {
		return postgresAuditRecord{}, errors.New("invalid custom attribute value change audit")
	}
	operation := "set"
	if entry.clear {
		operation = "clear"
	}
	facts := map[string]string{"definitionId": entry.definition.String(), "subjectKind": entry.kind, "operation": operation}
	if entry.session != uuid.Nil {
		facts["sessionId"] = entry.session.String()
	} else {
		facts["agentCredentialId"] = entry.agentCredential.String()
	}
	data, err := json.Marshal(facts)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType: string(CustomAttributeValueChanged), actor: pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject: pgtype.UUID{Bytes: entry.device, Valid: true}, occurredAt: entry.at, data: data,
	}, nil
}
