package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const HomebrewContainmentCleared FoundationEventName = "homebrew.containment-cleared"

type homebrewClearanceEntry struct {
	actor, device, execution uuid.UUID
	at                       time.Time
	status                   string
}

func (homebrewClearanceEntry) auditEntry() {}

func NewHomebrewContainmentCleared(actor, device, execution uuid.UUID, at time.Time, status string) (Entry, error) {
	if actor == uuid.Nil || device == uuid.Nil || execution == uuid.Nil || at.IsZero() ||
		(status != "compliant" && status != "not-evaluated") {
		return nil, errors.New("invalid Homebrew clearance audit event")
	}
	return homebrewClearanceEntry{actor: actor, device: device, execution: execution, at: at, status: status}, nil
}

func (entry homebrewClearanceEntry) record() (postgresAuditRecord, error) {
	data, err := json.Marshal(struct {
		ExecutionID string `json:"executionId"`
		Status      string `json:"status"`
	}{entry.execution.String(), entry.status})
	return postgresAuditRecord{
		eventType:  string(HomebrewContainmentCleared),
		actor:      pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject:    pgtype.UUID{Bytes: entry.device, Valid: true},
		occurredAt: entry.at,
		data:       data,
	}, err
}
