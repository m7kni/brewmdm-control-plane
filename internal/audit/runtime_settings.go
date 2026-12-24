package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// RuntimeSettingChanged is one accepted Owner change to a runtime setting in
// the console's Settings section. It carries the setting key and the
// effective value before and after (the shipped default when none was
// stored) for browser changes. Agent events omit values. For the outbound
// mail connection either form records only configuration presence. There is
// no subject row, because a setting key is not a UUID.
const RuntimeSettingChanged FoundationEventName = "settings.runtime.changed"

// RuntimeSettingChangeFact is the closed fact set of one change.
type RuntimeSettingChangeFact struct {
	Actor    uuid.UUID
	Session  uuid.UUID
	Key      string
	Before   json.RawMessage
	After    json.RawMessage
	Revision int64
	At       time.Time
}

// runtimeSettingKey matches internal/runtimesettings and the schema CHECK.
var runtimeSettingKey = regexp.MustCompile(`^[a-z][a-zA-Z0-9]*(\.[a-z][a-zA-Z0-9]*){1,4}$`)

// runtimeSettingValueBytes bounds one recorded value.
const runtimeSettingValueBytes = 16 << 10

type runtimeSettingEntry struct {
	fact  RuntimeSettingChangeFact
	agent bool
}

func (runtimeSettingEntry) auditEntry() {}

// NewRuntimeSettingChanged validates the closed fact set.
func NewRuntimeSettingChanged(fact RuntimeSettingChangeFact) (Entry, error) {
	if !validRuntimeSettingChange(fact, false) {
		return nil, errors.New("invalid runtime setting audit")
	}
	return runtimeSettingEntry{fact: fact}, nil
}

// NewAgentRuntimeSettingChanged records an agent settings change without
// values or a browser session. Mail presence, if supplied, is the only exception.
func NewAgentRuntimeSettingChanged(fact RuntimeSettingChangeFact) (Entry, error) {
	if !validRuntimeSettingChange(fact, true) {
		return nil, errors.New("invalid agent runtime setting audit")
	}
	return runtimeSettingEntry{fact: fact, agent: true}, nil
}

func validRuntimeSettingValue(value json.RawMessage) bool {
	if len(value) == 0 || len(value) > runtimeSettingValueBytes || !json.Valid(value) {
		return false
	}
	switch bytes.TrimSpace(value)[0] {
	case 't', 'f', '"', '[', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return true
	}
	return false
}

func validRuntimeSettingChange(f RuntimeSettingChangeFact, agent bool) bool {
	if f.Actor == uuid.Nil || len(f.Key) > 96 || !runtimeSettingKey.MatchString(f.Key) || f.Revision <= 0 || !validAuditOccurredAt(f.At) {
		return false
	}
	if !agent {
		return f.Session != uuid.Nil && validRuntimeSettingValue(f.Before) && validRuntimeSettingValue(f.After)
	}
	if f.Session != uuid.Nil {
		return false
	}
	if f.Key == "mail.connection" {
		return mailPresenceFact(f.Before) && mailPresenceFact(f.After)
	}
	return len(f.Before) == 0 && len(f.After) == 0
}

func mailPresenceFact(value json.RawMessage) bool {
	return string(value) == `"configured"` || string(value) == `"unconfigured"`
}

func (e runtimeSettingEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validRuntimeSettingChange(f, e.agent) {
		return postgresAuditRecord{}, errors.New("invalid runtime setting audit")
	}
	data := struct {
		SchemaVersion int             `json:"schemaVersion"`
		SessionID     string          `json:"sessionId,omitempty"`
		Key           string          `json:"key"`
		Before        json.RawMessage `json:"before,omitempty"`
		After         json.RawMessage `json:"after,omitempty"`
		Revision      int64           `json:"revision"`
	}{SchemaVersion: 1, Key: f.Key, Before: f.Before, After: f.After, Revision: f.Revision}
	if f.Session != uuid.Nil {
		data.SessionID = f.Session.String()
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(RuntimeSettingChanged), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
