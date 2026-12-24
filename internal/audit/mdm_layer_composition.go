package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMProfileLayerComposed  FoundationEventName = "mdm.profile.layer-composed"
	MDMLayerTargetingCarried FoundationEventName = "mdm.layer.targeting-carried"
	MDMLayerUnitRejected     FoundationEventName = "mdm.layer.unit-rejected"
)

type mdmLayerCompositionEntry struct {
	name       FoundationEventName
	subject    uuid.UUID
	data       []byte
	occurredAt time.Time
}

func (mdmLayerCompositionEntry) auditEntry() {}
func (entry mdmLayerCompositionEntry) record() (postgresAuditRecord, error) {
	if entry.subject == uuid.Nil || !validAuditOccurredAt(entry.occurredAt) || !json.Valid(entry.data) || (entry.name != MDMProfileLayerComposed && entry.name != MDMLayerTargetingCarried && entry.name != MDMLayerUnitRejected) {
		return postgresAuditRecord{}, errors.New("invalid MDM layer composition audit")
	}
	return postgresAuditRecord{eventType: string(entry.name), subject: pgtype.UUID{Bytes: entry.subject, Valid: true}, data: entry.data, occurredAt: entry.occurredAt}, nil
}

// The outbox receives a bounded cause summary and a digest of the full list.
// The server, not the last author, owns the composition transaction.
func NewMDMProfileLayerComposed(enrolment, evaluation uuid.UUID, generation int64, route string, causes []map[string]any, at time.Time) (Entry, error) {
	if enrolment == uuid.Nil || evaluation == uuid.Nil || generation <= 0 || (route != "imperative" && route != "declarative") {
		return nil, errors.New("invalid layer composition event")
	}
	if causes == nil {
		causes = []map[string]any{}
	}
	all, err := json.Marshal(causes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(all)
	truncated := len(causes) > 64
	if truncated {
		causes = causes[:64]
	}
	data, err := json.Marshal(map[string]any{"schemaVersion": 1, "generation": generation, "route": route, "evaluationId": evaluation.String(), "causes": causes, "causesTruncated": truncated, "causesDigest": hex.EncodeToString(sum[:])})
	if err != nil {
		return nil, err
	}
	entry := mdmLayerCompositionEntry{name: MDMProfileLayerComposed, subject: enrolment, data: data, occurredAt: at}
	_, err = entry.record()
	return entry, err
}
func NewMDMLayerSystemEvent(name FoundationEventName, enrolment uuid.UUID, detail map[string]any, at time.Time) (Entry, error) {
	if name != MDMLayerTargetingCarried && name != MDMLayerUnitRejected {
		return nil, errors.New("invalid layer system event")
	}
	data := map[string]any{"schemaVersion": 1}
	for key, value := range detail {
		if key == "schemaVersion" {
			return nil, errors.New("reserved layer audit field")
		}
		data[key] = value
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	entry := mdmLayerCompositionEntry{name: name, subject: enrolment, data: raw, occurredAt: at}
	_, err = entry.record()
	return entry, err
}
