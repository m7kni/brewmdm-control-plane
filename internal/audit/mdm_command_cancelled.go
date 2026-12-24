package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMCommandCancelled records a pending MDM delivery withdrawn by an operator.
const MDMCommandCancelled FoundationEventName = "mdm.command.cancelled"

type mdmCommandCancelledEntry struct {
	actor, enrolment, queueID uuid.UUID
	at                        time.Time
}

func (mdmCommandCancelledEntry) auditEntry() {}

// NewMDMCommandCancelled records only the cancelling actor, enrolment and queue row.
func NewMDMCommandCancelled(actor, enrolment, queueID uuid.UUID, at time.Time) (Entry, error) {
	entry := mdmCommandCancelledEntry{actor, enrolment, queueID, at}
	if !entry.valid() {
		return nil, errors.New("invalid MDM command cancellation audit")
	}
	return entry, nil
}

func (e mdmCommandCancelledEntry) valid() bool {
	return e.actor != uuid.Nil && e.enrolment != uuid.Nil && e.queueID != uuid.Nil && validAuditOccurredAt(e.at)
}

func postgresMDMCommandCancelled(e mdmCommandCancelledEntry) (postgresAuditRecord, error) {
	if !e.valid() {
		return postgresAuditRecord{}, errors.New("invalid MDM command cancellation audit")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int       `json:"schemaVersion"`
		QueueID       uuid.UUID `json:"queueId"`
	}{1, e.queueID})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMCommandCancelled), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: data}, nil
}
