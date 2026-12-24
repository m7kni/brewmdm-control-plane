package audit

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// DeviceGroupDeleted records the actor and the deleted group, not its members.
const DeviceGroupDeleted FoundationEventName = "device-group.deleted"

// MDMDeclarationArchived records the actor and source, never its payload.
const MDMDeclarationArchived FoundationEventName = "mdm.declaration.archived"

// MDMProfileArchived records the actor and latest authored profile revision.
const MDMProfileArchived FoundationEventName = "mdm.profile.archived"

type libraryRemovalEntry struct {
	event          FoundationEventName
	actor, subject uuid.UUID
	at             time.Time
}

func (libraryRemovalEntry) auditEntry() {}

// NewDeviceGroupDeleted creates the audit fact for deleting one unused group.
func NewDeviceGroupDeleted(actor, group uuid.UUID, at time.Time) (Entry, error) {
	return newLibraryRemoval(DeviceGroupDeleted, actor, group, at)
}

// NewMDMDeclarationArchived creates the audit fact for archiving one source.
func NewMDMDeclarationArchived(actor, declaration uuid.UUID, at time.Time) (Entry, error) {
	return newLibraryRemoval(MDMDeclarationArchived, actor, declaration, at)
}

// NewMDMProfileArchived creates the audit fact for archiving a profile.
func NewMDMProfileArchived(actor, profile uuid.UUID, at time.Time) (Entry, error) {
	return newLibraryRemoval(MDMProfileArchived, actor, profile, at)
}

func newLibraryRemoval(event FoundationEventName, actor, subject uuid.UUID, at time.Time) (Entry, error) {
	e := libraryRemovalEntry{event, actor, subject, at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e libraryRemovalEntry) record() (postgresAuditRecord, error) {
	if (e.event != DeviceGroupDeleted && e.event != MDMDeclarationArchived && e.event != MDMProfileArchived) || e.actor == uuid.Nil || e.subject == uuid.Nil || !validAuditOccurredAt(e.at) {
		return postgresAuditRecord{}, errors.New("invalid library removal audit")
	}
	return postgresAuditRecord{
		eventType: string(e.event), actor: pgtype.UUID{Bytes: e.actor, Valid: true},
		subject: pgtype.UUID{Bytes: e.subject, Valid: true}, occurredAt: e.at, data: []byte(`{}`),
	}, nil
}
