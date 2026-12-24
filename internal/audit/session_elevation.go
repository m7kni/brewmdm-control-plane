package audit

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// SessionElevationEnded: a user ended their session's elevated access before
// its step-up window closed (#1664). The actor is the user and the subject
// their session; no token, digest or lifetime is representable here.
const SessionElevationEnded FoundationEventName = "session.elevation.ended"

type sessionElevationEndedEntry struct {
	actor   uuid.UUID
	session uuid.UUID
	at      time.Time
}

func (sessionElevationEndedEntry) auditEntry() {}

// NewSessionElevationEnded records that user ended session's open step-up
// window at the given database time.
func NewSessionElevationEnded(user, session uuid.UUID, at time.Time) (Entry, error) {
	entry := sessionElevationEndedEntry{actor: user, session: session, at: at}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry sessionElevationEndedEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.session == uuid.Nil || !validAuditOccurredAt(entry.at) {
		return postgresAuditRecord{}, errors.New("session elevation audit entry is invalid")
	}
	return postgresAuditRecord{
		eventType:  string(SessionElevationEnded),
		actor:      pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject:    pgtype.UUID{Bytes: entry.session, Valid: true},
		occurredAt: entry.at,
		data:       []byte(`{"schemaVersion":1}`),
	}, nil
}
