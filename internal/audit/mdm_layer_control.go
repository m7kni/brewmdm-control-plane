package audit

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMProfileAssignmentChanged FoundationEventName = "mdm.profile.assignment-changed"
	MDMCorrelationResolved      FoundationEventName = "mdm.correlation.resolved"
	MDMLayerComposerPaused      FoundationEventName = "mdm.layer.composer-paused"
	MDMLayerComposerResumed     FoundationEventName = "mdm.layer.composer-resumed"
)

type mdmLayerControlEntry struct {
	name       FoundationEventName
	actor      uuid.UUID
	subject    uuid.UUID
	data       []byte
	occurredAt time.Time
}

func (mdmLayerControlEntry) auditEntry() {}
func (entry mdmLayerControlEntry) record() (postgresAuditRecord, error) {
	hasSubject := entry.name == MDMCorrelationResolved || entry.name == MDMProfileAssignmentChanged
	if entry.actor == uuid.Nil || !validAuditOccurredAt(entry.occurredAt) || (!hasSubject && entry.name != MDMLayerComposerPaused && entry.name != MDMLayerComposerResumed) || hasSubject != (entry.subject != uuid.Nil) || !json.Valid(entry.data) {
		return postgresAuditRecord{}, errors.New("invalid MDM layer audit entry")
	}
	return postgresAuditRecord{eventType: string(entry.name), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.subject, Valid: entry.subject != uuid.Nil}, data: entry.data, occurredAt: entry.occurredAt}, nil
}
func NewMDMCorrelationResolved(actorUserID, resolutionID, resolution string, occurredAt time.Time) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil {
		return nil, err
	}
	subject, err := parseCanonicalAuditUUID(resolutionID)
	if err != nil {
		return nil, err
	}
	if resolution != "bind" && resolution != "unbind" {
		return nil, errors.New("invalid correlation resolution")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		Resolution    string `json:"resolution"`
	}{1, resolution})
	if err != nil {
		return nil, err
	}
	entry := mdmLayerControlEntry{name: MDMCorrelationResolved, actor: actor, subject: subject, data: data, occurredAt: occurredAt}
	_, err = entry.record()
	if err != nil {
		return nil, err
	}
	return entry, nil
}
func NewMDMComposerControl(actorUserID string, paused bool, reason string, occurredAt time.Time) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil {
		return nil, err
	}
	if paused && (strings.TrimSpace(reason) == "" || len(reason) > 512) {
		return nil, errors.New("invalid composer pause reason")
	}
	if !paused && reason != "" {
		return nil, errors.New("resume reason must be empty")
	}
	name := MDMLayerComposerResumed
	if paused {
		name = MDMLayerComposerPaused
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		Paused        bool   `json:"paused"`
		Reason        string `json:"reason,omitempty"`
	}{1, paused, reason})
	if err != nil {
		return nil, err
	}
	entry := mdmLayerControlEntry{name: name, actor: actor, data: data, occurredAt: occurredAt}
	_, err = entry.record()
	if err != nil {
		return nil, err
	}
	return entry, nil
}

// NewMDMProfileAssignmentChanged names the saved revision, before any
// devices receive it. The payload stays in the profile store.
func NewMDMProfileAssignmentChanged(user string, assignment uuid.UUID, revision int64, state string, at time.Time) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(user)
	if err != nil || assignment == uuid.Nil || revision < 1 || (state != "claim" && state != "retracted") || !validAuditOccurredAt(at) {
		return nil, errors.New("invalid profile assignment change")
	}
	data, err := json.Marshal(map[string]any{"schemaVersion": 1, "revision": revision, "state": state})
	if err != nil {
		return nil, err
	}
	return mdmLayerControlEntry{name: MDMProfileAssignmentChanged, actor: actor, subject: assignment, data: data, occurredAt: at}, nil
}
