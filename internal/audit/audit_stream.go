package audit

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// The continuous audit log stream (#1572) decides where the whole audit log
// is sent, so every change of it is itself an audit fact: the destination set
// or replaced, paused, resumed and removed. A fact is attributed to the
// acting Owner or Admin, carries the transport and host only (never the
// endpoint path, never the shared secret) and has no subject row.
const (
	AuditStreamConfigured FoundationEventName = "audit.stream.configured"
	AuditStreamPaused     FoundationEventName = "audit.stream.paused"
	AuditStreamResumed    FoundationEventName = "audit.stream.resumed"
	AuditStreamRemoved    FoundationEventName = "audit.stream.removed"
)

// AuditStreamFact is the closed fact set of one change. Kind is "https" or
// "syslog-tls". Host is the destination host (and port for syslog). Created is
// true when the change made the first destination; SecretReplaced is true when
// a new shared secret was sealed. Both are false for pause, resume and remove.
type AuditStreamFact struct {
	Event          FoundationEventName
	Actor          uuid.UUID
	Kind           string
	Host           string
	Created        bool
	SecretReplaced bool
	At             time.Time
}

type auditStreamEntry struct{ fact AuditStreamFact }

func (auditStreamEntry) auditEntry() {}

// NewAuditStreamChanged validates the closed fact set.
func NewAuditStreamChanged(fact AuditStreamFact) (Entry, error) {
	if !validAuditStreamFact(fact) {
		return nil, errors.New("invalid audit stream audit")
	}
	return auditStreamEntry{fact}, nil
}

func validAuditStreamFact(f AuditStreamFact) bool {
	switch f.Event {
	case AuditStreamConfigured:
	case AuditStreamPaused, AuditStreamResumed, AuditStreamRemoved:
		if f.Created || f.SecretReplaced {
			return false
		}
	default:
		return false
	}
	return f.Actor != uuid.Nil && (f.Kind == "https" || f.Kind == "syslog-tls") &&
		f.Host != "" && len(f.Host) <= 255 && !strings.ContainsAny(f.Host, "\x00/@?# ") &&
		validAuditOccurredAt(f.At)
}

func (e auditStreamEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validAuditStreamFact(f) {
		return postgresAuditRecord{}, errors.New("invalid audit stream audit")
	}
	encoded, err := json.Marshal(struct {
		SchemaVersion  int    `json:"schemaVersion"`
		Kind           string `json:"kind"`
		Host           string `json:"host"`
		Created        bool   `json:"created"`
		SecretReplaced bool   `json:"secretReplaced"`
	}{1, f.Kind, f.Host, f.Created, f.SecretReplaced})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(f.Event), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
