package audit

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMUpdateLatestResolutionCommitted records a completed manual cohort
// evaluation, with or without a change to the stored resolution.
const MDMUpdateLatestResolutionCommitted FoundationEventName = "mdm.update-latest.resolution-committed"

type mdmUpdateLatestResolutionEntry struct {
	actor, session uuid.UUID
	scope          string
	revision       int64
	stored         bool
}

func (mdmUpdateLatestResolutionEntry) auditEntry() {}

// LatestResolutionAuditContext uses only the writer's rechecked actor source
// for the resolution and any hold fact. A browser has no credential use, even
// when a caller passed an audit context that already carried one.
func LatestResolutionAuditContext(ctx context.Context, use uuid.NullUUID) context.Context {
	if use.Valid {
		return WithAgentUse(ctx, use.UUID)
	}
	return context.WithValue(ctx, agentUseKey{}, struct{}{})
}

// NewMDMUpdateLatestResolutionCommittedEvent uses the rechecked actor and
// locked cohort's scope and revision. Pass the actual session ID for a browser,
// or uuid.Nil for a bearer whose use is linked by the appender.
func NewMDMUpdateLatestResolutionCommittedEvent(actor, session uuid.UUID, scope string, revision int64, stored bool) (Entry, error) {
	entry := mdmUpdateLatestResolutionEntry{actor: actor, session: session, scope: scope, revision: revision, stored: stored}
	if err := entry.validate(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry mdmUpdateLatestResolutionEntry) validate() error {
	if entry.actor == uuid.Nil || !mdmUpdateLatestRole(entry.scope) || entry.revision < 0 {
		return errors.New("enforce-latest resolution audit entry is invalid")
	}
	return nil
}

func (entry mdmUpdateLatestResolutionEntry) record() (postgresAuditRecord, error) {
	if err := entry.validate(); err != nil {
		return postgresAuditRecord{}, err
	}
	outcome := "unchanged"
	if entry.stored {
		outcome = "stored"
	}
	var sessionID string
	if entry.session != uuid.Nil {
		sessionID = entry.session.String()
	}
	data, err := json.Marshal(struct {
		SchemaVersion      int    `json:"schemaVersion"`
		Scope              string `json:"scope"`
		ResolutionRevision int64  `json:"resolutionRevision"`
		Outcome            string `json:"outcome"`
		SessionID          string `json:"sessionId,omitempty"`
	}{1, entry.scope, entry.revision, outcome, sessionID})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMUpdateLatestResolutionCommitted), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, data: data}, nil
}
