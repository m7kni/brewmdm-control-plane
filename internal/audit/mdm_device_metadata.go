package audit

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMDirectoryAssignmentSet   FoundationEventName = "mdm.directory-assignment.set"
	MDMDirectoryAssignmentEnded FoundationEventName = "mdm.directory-assignment.ended"
	MDMOperatorDetailsChanged   FoundationEventName = "mdm.operator-details.changed"
)

// MDMDeviceMetadata records the precise enrolment and interval or changed field
// names. It never records directory subjects or operator-entered values.
type MDMDeviceMetadata struct {
	Event             FoundationEventName
	Actor, Enrolment  uuid.UUID
	Assignment        uuid.UUID
	Source, EndReason string
	Fields            []string
	At                time.Time
}

type mdmDeviceMetadataEntry struct{ recordValue postgresAuditRecord }

func (mdmDeviceMetadataEntry) auditEntry() {}

// NewMDMDeviceMetadata validates and encodes the closed metadata facts.
func NewMDMDeviceMetadata(f MDMDeviceMetadata) (Entry, error) {
	invalid := errors.New("invalid MDM device metadata audit")
	if f.Actor == uuid.Nil || f.Enrolment == uuid.Nil || !validAuditOccurredAt(f.At) {
		return nil, invalid
	}
	data := map[string]any{"schemaVersion": 1}
	switch f.Event {
	case MDMDirectoryAssignmentSet:
		if f.Assignment == uuid.Nil || len(f.Fields) != 0 || f.EndReason != "" || (f.Source != "manual" && f.Source != "enrolment") {
			return nil, invalid
		}
		data["assignmentId"], data["source"] = f.Assignment, f.Source
	case MDMDirectoryAssignmentEnded:
		if f.Assignment == uuid.Nil || len(f.Fields) != 0 || f.Source != "" || !slices.Contains([]string{"reassigned", "cleared", "retired"}, f.EndReason) {
			return nil, invalid
		}
		data["assignmentId"], data["reason"] = f.Assignment, f.EndReason
	case MDMOperatorDetailsChanged:
		if f.Assignment != uuid.Nil || f.Source != "" || f.EndReason != "" || len(f.Fields) == 0 {
			return nil, invalid
		}
		fields := slices.Clone(f.Fields)
		slices.Sort(fields)
		for i, field := range fields {
			if !slices.Contains([]string{"assetTag", "department", "location", "logicalName"}, field) || (i > 0 && fields[i-1] == field) {
				return nil, invalid
			}
		}
		data["fields"] = fields
	default:
		return nil, invalid
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return mdmDeviceMetadataEntry{postgresAuditRecord{eventType: string(f.Event), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, subject: pgtype.UUID{Bytes: f.Enrolment, Valid: true}, occurredAt: f.At, data: encoded}}, nil
}
