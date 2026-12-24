package audit

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// OutboundMailTestRecorded records the outcome committed against one saved
// connection revision. It is not evidence of delivery to an inbox.
const OutboundMailTestRecorded FoundationEventName = "settings.outbound-mail.test-recorded"

// OutboundMailTestOutcome is the closed vocabulary for a recorded mail test.
type OutboundMailTestOutcome string

const (
	OutboundMailTestAccepted    OutboundMailTestOutcome = "accepted"
	OutboundMailTestNotAccepted OutboundMailTestOutcome = "not-accepted"
	OutboundMailTestUnknown     OutboundMailTestOutcome = "unknown"
)

// OutboundMailTestFact carries only the authenticated writer, revision and
// outcome. Omit Session only when the checked agent use supplies the link.
type OutboundMailTestFact struct {
	Actor    uuid.UUID
	Session  uuid.UUID
	Revision int64
	Outcome  OutboundMailTestOutcome
	At       time.Time
}

type outboundMailTestEntry struct{ fact OutboundMailTestFact }

func (outboundMailTestEntry) auditEntry() {}

// NewOutboundMailTestRecorded validates the closed fact before append.
func NewOutboundMailTestRecorded(fact OutboundMailTestFact) (Entry, error) {
	if !validOutboundMailTest(fact) {
		return nil, errors.New("invalid outbound mail test audit")
	}
	return outboundMailTestEntry{fact: fact}, nil
}

func validOutboundMailTest(f OutboundMailTestFact) bool {
	if f.Actor == uuid.Nil || f.Revision < 1 || !validAuditOccurredAt(f.At) {
		return false
	}
	switch f.Outcome {
	case OutboundMailTestAccepted, OutboundMailTestNotAccepted, OutboundMailTestUnknown:
		return true
	default:
		return false
	}
}

func validAdministrativeAuditSource(ctx context.Context, session uuid.UUID) bool {
	use, linked := ctx.Value(agentUseKey{}).(uuid.UUID)
	if session == uuid.Nil {
		return linked && use != uuid.Nil
	}
	return !linked
}

func (e outboundMailTestEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validOutboundMailTest(f) {
		return postgresAuditRecord{}, errors.New("invalid outbound mail test audit")
	}
	data := struct {
		SchemaVersion int                     `json:"schemaVersion"`
		Revision      int64                   `json:"revision"`
		Outcome       OutboundMailTestOutcome `json:"outcome"`
		SessionID     string                  `json:"sessionId,omitempty"`
	}{SchemaVersion: 1, Revision: f.Revision, Outcome: f.Outcome}
	if f.Session != uuid.Nil {
		data.SessionID = f.Session.String()
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(OutboundMailTestRecorded), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
