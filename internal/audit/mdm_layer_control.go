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
	MDMCorrelationResolved  FoundationEventName = "mdm.correlation.resolved"
	MDMLayerComposerPaused  FoundationEventName = "mdm.layer.composer-paused"
	MDMLayerComposerResumed FoundationEventName = "mdm.layer.composer-resumed"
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
	if entry.actor == uuid.Nil || !validAuditOccurredAt(entry.occurredAt) || (entry.name != MDMCorrelationResolved && entry.name != MDMLayerComposerPaused && entry.name != MDMLayerComposerResumed) || (entry.name == MDMCorrelationResolved) != (entry.subject != uuid.Nil) || !json.Valid(entry.data) {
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
