package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Device directory assignment facts (#1587). The device is the subject and
// the console user (or the agent credential's owner) is the actor. The fact
// names the assignment, never the directory user, the label or a request body.
const (
	DeviceDirectoryAssignmentSet     FoundationEventName = "device.directory-assignment.set"
	DeviceDirectoryAssignmentCleared FoundationEventName = "device.directory-assignment.cleared"
)

// DeviceDirectoryAssignment is one such fact. Holder applies to Set only and is
// "user" or "shared".
type DeviceDirectoryAssignment struct {
	Event      FoundationEventName
	Actor      uuid.UUID
	Device     uuid.UUID
	Assignment uuid.UUID
	Holder     string
	At         time.Time
}

type deviceDirectoryAssignmentEntry struct{ fact DeviceDirectoryAssignment }

func (deviceDirectoryAssignmentEntry) auditEntry() {}

// NewDeviceDirectoryAssignment validates the closed fact set.
func NewDeviceDirectoryAssignment(fact DeviceDirectoryAssignment) (Entry, error) {
	if !validDeviceDirectoryAssignment(fact) {
		return nil, errors.New("invalid device directory assignment audit")
	}
	return deviceDirectoryAssignmentEntry{fact}, nil
}

func validDeviceDirectoryAssignment(f DeviceDirectoryAssignment) bool {
	if f.Actor == uuid.Nil || f.Device == uuid.Nil || f.Assignment == uuid.Nil || !validAuditOccurredAt(f.At) {
		return false
	}
	switch f.Event {
	case DeviceDirectoryAssignmentSet:
		return f.Holder == "user" || f.Holder == "shared"
	case DeviceDirectoryAssignmentCleared:
		return f.Holder == ""
	default:
		return false
	}
}

func (e deviceDirectoryAssignmentEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validDeviceDirectoryAssignment(f) {
		return postgresAuditRecord{}, errors.New("invalid device directory assignment audit")
	}
	data := map[string]any{"schemaVersion": 1, "assignmentId": f.Assignment.String()}
	if f.Event == DeviceDirectoryAssignmentSet {
		data["holder"] = f.Holder
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(f.Event), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, subject: pgtype.UUID{Bytes: f.Device, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
