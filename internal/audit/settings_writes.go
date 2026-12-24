package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// UserOriginControlUpdated records an accepted control write, not its value.
const UserOriginControlUpdated FoundationEventName = "command-analytics.user-origin.control-updated"

type userOriginControlEntry struct {
	actor, session uuid.UUID
}

func (userOriginControlEntry) auditEntry() {}

// NewUserOriginControlUpdated records an authorised control write without
// recording the new setting or any analytics data.
func NewUserOriginControlUpdated(actor, session uuid.UUID) (Entry, error) {
	if actor == uuid.Nil {
		return nil, errors.New("invalid user-origin control actor")
	}
	return userOriginControlEntry{actor: actor, session: session}, nil
}

func (e userOriginControlEntry) record() (postgresAuditRecord, error) {
	data := struct {
		SchemaVersion int    `json:"schemaVersion"`
		SessionID     string `json:"sessionId,omitempty"`
	}{SchemaVersion: 1}
	if e.session != uuid.Nil {
		data.SessionID = e.session.String()
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType: string(UserOriginControlUpdated), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, data: encoded,
	}, nil
}
