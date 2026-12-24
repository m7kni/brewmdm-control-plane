package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMAppsBooksRemovalQueued is a managed app removal check the control plane
// queued itself, because a device left every assignment that asked for removal.
const MDMAppsBooksRemovalQueued FoundationEventName = "mdm.apps-books.removal-queued"

// MDMAppsBooksRemoval names the install, the group assignment that asked for
// removal with the person who made it, and the management check that must
// succeed before RemoveApplication is sent.
type MDMAppsBooksRemoval struct {
	Enrolment, Install, CommandUUID uuid.UUID
	Group, Assignment, AssignedBy   uuid.UUID
	AdamID                          string
	At                              time.Time
}

type mdmAppsBooksRemovalEntry struct{ fact MDMAppsBooksRemoval }

func (mdmAppsBooksRemovalEntry) auditEntry() {}

// NewMDMAppsBooksRemovalQueued records a removal that no person requested. The
// assignment's own removal choice is the authority, so the event has no actor:
// the assignment's author is part of the fact, and a rule editor is not named.
func NewMDMAppsBooksRemovalQueued(actor ServerActor, fact MDMAppsBooksRemoval) (Entry, error) {
	entry := mdmAppsBooksRemovalEntry{fact}
	if _, ok := actor.(serverActor); !ok || !entry.valid() {
		return nil, errors.New("invalid Apps and Books removal audit")
	}
	return entry, nil
}

func (e mdmAppsBooksRemovalEntry) valid() bool {
	f := e.fact
	if f.Enrolment == uuid.Nil || f.Install == uuid.Nil || f.CommandUUID == uuid.Nil || !validAuditOccurredAt(f.At) {
		return false
	}
	if f.Group == uuid.Nil || f.Assignment == uuid.Nil || f.AssignedBy == uuid.Nil {
		return false
	}
	// The stored shape: a positive decimal of at most 19 digits.
	if f.AdamID == "" || len(f.AdamID) > 19 || f.AdamID[0] == '0' {
		return false
	}
	for _, digit := range f.AdamID {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func (e mdmAppsBooksRemovalEntry) record() (postgresAuditRecord, error) {
	if !e.valid() {
		return postgresAuditRecord{}, errors.New("invalid Apps and Books removal audit")
	}
	f := e.fact
	data, err := json.Marshal(struct {
		SchemaVersion    int    `json:"schemaVersion"`
		InstallID        string `json:"installId"`
		CommandUUID      string `json:"commandUuid"`
		AdamID           string `json:"adamId"`
		Reason           string `json:"reason"`
		GroupID          string `json:"groupId"`
		AssignmentID     string `json:"assignmentId"`
		AssignedByUserID string `json:"assignedByUserId"`
	}{2, f.Install.String(), f.CommandUUID.String(), f.AdamID, "unassigned", f.Group.String(), f.Assignment.String(), f.AssignedBy.String()})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMAppsBooksRemovalQueued), subject: pgtype.UUID{Bytes: f.Enrolment, Valid: true}, occurredAt: f.At, data: data}, nil
}
