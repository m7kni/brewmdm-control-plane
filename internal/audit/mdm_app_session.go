package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Management app session facts (#4394). The subject is the MDM enrolment, and a
// refusal of a value the server does not accept has none. No bootstrap value,
// token or digest is recorded.
const (
	MDMAppSessionCreated FoundationEventName = "mdm.app-session.created"
	MDMAppSessionEnded   FoundationEventName = "mdm.app-session.ended"
	MDMAppSessionRefused FoundationEventName = "mdm.app-session.refused"
)

type mdmAppSessionEntry struct {
	name               FoundationEventName
	enrolment, session uuid.UUID
	reason             string
	at                 time.Time
}

func (mdmAppSessionEntry) auditEntry() {}

// NewMDMAppSessionCreated records an exchanged bootstrap.
func NewMDMAppSessionCreated(enrolment, session uuid.UUID, at time.Time) (Entry, error) {
	if enrolment == uuid.Nil || session == uuid.Nil || !validAuditOccurredAt(at) {
		return nil, errors.New("invalid app session audit")
	}
	return mdmAppSessionEntry{name: MDMAppSessionCreated, enrolment: enrolment, session: session, at: at}, nil
}

// NewMDMAppSessionEnded records a session the server ended because no request
// ever used it: the app may not have received it.
func NewMDMAppSessionEnded(enrolment, session uuid.UUID, at time.Time) (Entry, error) {
	if enrolment == uuid.Nil || session == uuid.Nil || !validAuditOccurredAt(at) {
		return nil, errors.New("invalid app session audit")
	}
	return mdmAppSessionEntry{name: MDMAppSessionEnded, enrolment: enrolment, session: session, reason: "unreceived", at: at}, nil
}

// NewMDMAppSessionRefused records a refused bootstrap.
func NewMDMAppSessionRefused(at time.Time) (Entry, error) {
	if !validAuditOccurredAt(at) {
		return nil, errors.New("invalid app session audit")
	}
	return mdmAppSessionEntry{name: MDMAppSessionRefused, reason: "refused", at: at}, nil
}

// NewMDMAppSessionRateLimited records an exchange refused by the device's limit.
func NewMDMAppSessionRateLimited(enrolment uuid.UUID, at time.Time) (Entry, error) {
	if enrolment == uuid.Nil || !validAuditOccurredAt(at) {
		return nil, errors.New("invalid app session audit")
	}
	return mdmAppSessionEntry{name: MDMAppSessionRefused, enrolment: enrolment, reason: "rate-limited", at: at}, nil
}

func (e mdmAppSessionEntry) record() (postgresAuditRecord, error) {
	data, err := json.Marshal(struct {
		SchemaVersion int        `json:"schemaVersion"`
		SessionID     *uuid.UUID `json:"sessionId,omitempty"`
		Reason        string     `json:"reason,omitempty"`
	}{1, optionalAuditID(e.session), e.reason})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType:  string(e.name),
		subject:    pgtype.UUID{Bytes: e.enrolment, Valid: e.enrolment != uuid.Nil},
		occurredAt: e.at,
		data:       data,
	}, nil
}

func optionalAuditID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}
