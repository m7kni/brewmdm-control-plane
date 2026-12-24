package audit

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// The parts of a device group that an update can change. Its rule and its
// deletion have events of their own.
const (
	DeviceGroupName        = "name"
	DeviceGroupDescription = "description"
	DeviceGroupMembers     = "members"
	DeviceGroupPriority    = "priority"
)

// DeviceGroupChange is a new group, or an update to one. The person who made
// the change, or whose agent credential made it, is the actor, and the group the
// subject. AgentCredential is nil for a browser session or a fleet
// configuration apply. The fact carries no name, description or member.
type DeviceGroupChange struct {
	Actor           uuid.UUID
	Group           uuid.UUID
	AgentCredential uuid.UUID
	At              time.Time
}

type deviceGroupChangeEntry struct {
	event   FoundationEventName
	fact    DeviceGroupChange
	changes []string
	// scheduled is a change that the schedule made, for no one.
	scheduled bool
}

func (deviceGroupChangeEntry) auditEntry() {}

// NewDeviceGroupCreated creates the audit fact for a new group.
func NewDeviceGroupCreated(fact DeviceGroupChange) (Entry, error) {
	return newDeviceGroupChange(deviceGroupChangeEntry{event: DeviceGroupCreated, fact: fact})
}

// NewDeviceGroupUpdated creates the audit fact for the named parts of a group
// changing. There is at least one.
func NewDeviceGroupUpdated(fact DeviceGroupChange, changes ...string) (Entry, error) {
	return newDeviceGroupChange(deviceGroupChangeEntry{event: DeviceGroupUpdated, fact: fact, changes: slices.Clone(changes)})
}

// NewDeviceGroupMembersScheduled creates the audit fact for a scheduled evaluation
// of a group's rule that moved its members. Nobody asked for it, so it has no actor.
func NewDeviceGroupMembersScheduled(group uuid.UUID, at time.Time) (Entry, error) {
	return newDeviceGroupChange(deviceGroupChangeEntry{event: DeviceGroupUpdated, fact: DeviceGroupChange{Group: group, At: at}, changes: []string{DeviceGroupMembers}, scheduled: true})
}

func newDeviceGroupChange(e deviceGroupChangeEntry) (Entry, error) {
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e deviceGroupChangeEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	known := []string{DeviceGroupName, DeviceGroupDescription, DeviceGroupMembers, DeviceGroupPriority}
	valid := (f.Actor == uuid.Nil) == e.scheduled && f.Group != uuid.Nil && validAuditOccurredAt(f.At) &&
		(e.event == DeviceGroupCreated && len(e.changes) == 0 || e.event == DeviceGroupUpdated && len(e.changes) > 0)
	for index, change := range e.changes {
		valid = valid && slices.Contains(known, change) && !slices.Contains(e.changes[:index], change)
	}
	if !valid {
		return postgresAuditRecord{}, errors.New("invalid device group change audit")
	}
	data := map[string]any{"schemaVersion": 1}
	if len(e.changes) != 0 {
		data["changes"] = e.changes
	}
	if f.AgentCredential != uuid.Nil {
		data["agentCredentialId"] = f.AgentCredential.String()
	}
	if e.scheduled {
		data["trigger"] = "schedule"
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(e.event), actor: pgtype.UUID{Bytes: f.Actor, Valid: !e.scheduled}, subject: pgtype.UUID{Bytes: f.Group, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
