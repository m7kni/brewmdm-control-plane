package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// DeviceMessageSent records queueing, not delivery, display or acknowledgement.
const DeviceMessageSent FoundationEventName = "device-message.sent"

type deviceMessageEntry struct {
	actor, message, target uuid.UUID
	targetKind             string
	at                     time.Time
}

func (deviceMessageEntry) auditEntry() {}

// NewDeviceMessageSent identifies a single immutable send and its original target.
// Neither message text nor a target display name belongs in the audit trail.
func NewDeviceMessageSent(actor, message uuid.UUID, targetKind string, target uuid.UUID, at time.Time) (Entry, error) {
	if actor == uuid.Nil || message == uuid.Nil || target == uuid.Nil ||
		(targetKind != "device" && targetKind != "group") || !validAuditOccurredAt(at) {
		return nil, errors.New("invalid device message audit")
	}
	return deviceMessageEntry{actor: actor, message: message, target: target, targetKind: targetKind, at: at}, nil
}

func (e deviceMessageEntry) record() (postgresAuditRecord, error) {
	data, err := json.Marshal(struct {
		SchemaVersion int       `json:"schemaVersion"`
		TargetKind    string    `json:"targetKind"`
		TargetID      uuid.UUID `json:"targetId"`
	}{1, e.targetKind, e.target})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType:  string(DeviceMessageSent),
		actor:      pgtype.UUID{Bytes: e.actor, Valid: true},
		subject:    pgtype.UUID{Bytes: e.message, Valid: true},
		occurredAt: e.at,
		data:       data,
	}, nil
}
