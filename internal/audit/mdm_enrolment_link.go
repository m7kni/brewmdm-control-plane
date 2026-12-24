package audit

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMEnrolmentLinkCreated FoundationEventName = "mdm.enrolment-link.created"
	MDMEnrolmentLinkUsed    FoundationEventName = "mdm.enrolment-link.used"
	MDMEnrolmentLinkRevoked FoundationEventName = "mdm.enrolment-link.revoked"
)

type mdmEnrolmentLinkEntry struct {
	name       FoundationEventName
	user, link uuid.UUID
	at         time.Time
}

func (mdmEnrolmentLinkEntry) auditEntry() {}

// NewMDMEnrolmentLinkEvent records the management ID only. A use without
// portal sign-in has no actor; neither case records a token or profile.
func NewMDMEnrolmentLinkEvent(name FoundationEventName, user, link uuid.UUID, at time.Time) (Entry, error) {
	entry := mdmEnrolmentLinkEntry{name: name, user: user, link: link, at: at}
	_, err := entry.record()
	return entry, err
}

func (entry mdmEnrolmentLinkEntry) record() (postgresAuditRecord, error) {
	switch entry.name {
	case MDMEnrolmentLinkUsed:
	case MDMEnrolmentLinkCreated, MDMEnrolmentLinkRevoked:
		if entry.user == uuid.Nil {
			return postgresAuditRecord{}, errors.New("enrolment link change requires an actor")
		}
	default:
		return postgresAuditRecord{}, errors.New("invalid enrolment link event")
	}
	if entry.link == uuid.Nil || !validAuditOccurredAt(entry.at) {
		return postgresAuditRecord{}, errors.New("invalid enrolment link audit entry")
	}
	return postgresAuditRecord{
		eventType:  string(entry.name),
		actor:      pgtype.UUID{Bytes: entry.user, Valid: entry.user != uuid.Nil},
		subject:    pgtype.UUID{Bytes: entry.link, Valid: true},
		occurredAt: entry.at,
		data:       []byte(`{"schemaVersion":1}`),
	}, nil
}
