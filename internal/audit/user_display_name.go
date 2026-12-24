package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const UserDisplayNameChanged FoundationEventName = "user.display-name.changed"

// UserDisplayNameMutation describes the effect without retaining personal data.
type UserDisplayNameMutation string

const (
	UserDisplayNameSet     UserDisplayNameMutation = "set"
	UserDisplayNameCleared UserDisplayNameMutation = "cleared"
)

type userDisplayNameEntry struct {
	actor    uuid.UUID
	subject  uuid.UUID
	mutation UserDisplayNameMutation
}

func (userDisplayNameEntry) auditEntry() {}

// NewUserDisplayNameChanged accepts only identities and closed mutation metadata.
func NewUserDisplayNameChanged(actorUserID, subjectUserID string, mutation UserDisplayNameMutation) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	subject, subjectErr := parseCanonicalAuditUUID(subjectUserID)
	if actorErr != nil || subjectErr != nil || (mutation != UserDisplayNameSet && mutation != UserDisplayNameCleared) {
		return nil, errors.New("user display-name audit entry is invalid")
	}
	return userDisplayNameEntry{actor: actor, subject: subject, mutation: mutation}, nil
}

func postgresUserDisplayNameEvent(entry userDisplayNameEntry) (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.subject == uuid.Nil || (entry.mutation != UserDisplayNameSet && entry.mutation != UserDisplayNameCleared) {
		return postgresAuditRecord{}, errors.New("user display-name audit entry is invalid")
	}
	data, err := json.Marshal(struct {
		Mutation UserDisplayNameMutation `json:"mutation"`
	}{entry.mutation})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(UserDisplayNameChanged), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.subject, Valid: true}, data: data}, nil
}
