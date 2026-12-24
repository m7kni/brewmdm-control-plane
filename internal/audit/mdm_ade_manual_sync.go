package audit

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMADEManualSyncRequested records an Owner's admitted request, not the
// provider outcome. No provider identifiers, credentials or cursor are kept.
const MDMADEManualSyncRequested FoundationEventName = "mdm.ade.manual-sync-requested"

type mdmADEManualSyncEntry struct {
	actor uuid.UUID
	at    time.Time
}

func (mdmADEManualSyncEntry) auditEntry() {}

// NewMDMADEManualSyncRequested constructs the fact written at admission.
func NewMDMADEManualSyncRequested(actor uuid.UUID, at time.Time) (Entry, error) {
	entry := mdmADEManualSyncEntry{actor: actor, at: at}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (e mdmADEManualSyncEntry) record() (postgresAuditRecord, error) {
	if e.actor == uuid.Nil || !validAuditOccurredAt(e.at) {
		return postgresAuditRecord{}, errors.New("invalid manual ADE sync audit")
	}
	return postgresAuditRecord{
		eventType: string(MDMADEManualSyncRequested), actor: pgtype.UUID{Bytes: e.actor, Valid: true},
		occurredAt: e.at, data: []byte(`{"schemaVersion":1}`),
	}, nil
}
