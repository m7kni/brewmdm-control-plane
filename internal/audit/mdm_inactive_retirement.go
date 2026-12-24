package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Settings changes for reviewed retirement of inactive MDM enrolments. The two
// events are value-free on purpose: they say that the threshold or the exclusion
// list changed, by whom and at which settings revision, never to what. Neither
// the number of days nor any group identifier is recorded.
const (
	MDMInactiveRetirementThresholdChanged  FoundationEventName = "mdm.inactive-retirement.threshold-changed"
	MDMInactiveRetirementExclusionsChanged FoundationEventName = "mdm.inactive-retirement.exclusions-changed"
)

type mdmInactiveRetirementSettingsEntry struct {
	name     FoundationEventName
	actor    uuid.UUID
	revision int64
	at       time.Time
}

func (mdmInactiveRetirementSettingsEntry) auditEntry() {}

// NewMDMInactiveRetirementThresholdChanged records that the owner changed the
// inactivity threshold. revision is the settings revision the change produced.
func NewMDMInactiveRetirementThresholdChanged(actor uuid.UUID, revision int64, at time.Time) (Entry, error) {
	return newMDMInactiveRetirementSettings(MDMInactiveRetirementThresholdChanged, actor, revision, at)
}

// NewMDMInactiveRetirementExclusionsChanged records that the owner changed the
// excluded groups. revision is the settings revision the change produced.
func NewMDMInactiveRetirementExclusionsChanged(actor uuid.UUID, revision int64, at time.Time) (Entry, error) {
	return newMDMInactiveRetirementSettings(MDMInactiveRetirementExclusionsChanged, actor, revision, at)
}

func newMDMInactiveRetirementSettings(name FoundationEventName, actor uuid.UUID, revision int64, at time.Time) (Entry, error) {
	e := mdmInactiveRetirementSettingsEntry{name: name, actor: actor, revision: revision, at: at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e mdmInactiveRetirementSettingsEntry) record() (postgresAuditRecord, error) {
	if (e.name != MDMInactiveRetirementThresholdChanged && e.name != MDMInactiveRetirementExclusionsChanged) ||
		e.actor == uuid.Nil || e.revision < 1 || !validAuditOccurredAt(e.at) {
		return postgresAuditRecord{}, errors.New("invalid MDM inactive retirement settings audit")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int   `json:"schemaVersion"`
		Revision      int64 `json:"revision"`
	}{1, e.revision})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(e.name), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, occurredAt: e.at, data: data}, nil
}
