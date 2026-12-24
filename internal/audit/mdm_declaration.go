package audit

import (
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

type mdmDeclarationSavedEntry struct {
	actor       uuid.UUID
	enrolment   uuid.UUID
	declaration uuid.UUID
	revision    uuid.UUID
	serverToken string
	occurredAt  time.Time
}

type mdmDeclarationAssignmentEntry struct {
	name        FoundationEventName
	actor       uuid.UUID
	enrolment   uuid.UUID
	declaration uuid.UUID
	occurredAt  time.Time
}

type mdmDeclarativeEnablementEntry struct {
	actor             uuid.UUID
	enrolment         uuid.UUID
	command           uuid.UUID
	declarationsToken string
	newlyEnabled      bool
	occurredAt        time.Time
}

type mdmDeclarativeSyncRequestedEntry struct {
	actor             uuid.UUID
	enrolment         uuid.UUID
	command           uuid.UUID
	declarationsToken string
	occurredAt        time.Time
}

func (mdmDeclarationSavedEntry) auditEntry()         {}
func (mdmDeclarationAssignmentEntry) auditEntry()    {}
func (mdmDeclarativeEnablementEntry) auditEntry()    {}
func (mdmDeclarativeSyncRequestedEntry) auditEntry() {}

func NewMDMDeclarationSaved(actorUserID, enrolmentID, declarationID, revisionID, serverToken string, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	enrolment, enrolmentErr := parseCanonicalAuditUUID(enrolmentID)
	declaration, declarationErr := parseCanonicalAuditUUID(declarationID)
	revision, revisionErr := parseCanonicalAuditUUID(revisionID)
	if actorErr != nil || enrolmentErr != nil || declarationErr != nil || revisionErr != nil || !validDeclarationToken(serverToken) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("MDM declaration saved audit entry is invalid")
	}
	return mdmDeclarationSavedEntry{
		actor: actor, enrolment: enrolment, declaration: declaration, revision: revision,
		serverToken: serverToken, occurredAt: occurredAt,
	}, nil
}

func NewMDMDeclarationAssigned(actorUserID, enrolmentID, declarationID string, occurredAt time.Time) (Entry, error) {
	return newMDMDeclarationAssignment(MDMDeclarationAssigned, actorUserID, enrolmentID, declarationID, occurredAt)
}

func NewMDMDeclarationUnassigned(actorUserID, enrolmentID, declarationID string, occurredAt time.Time) (Entry, error) {
	return newMDMDeclarationAssignment(MDMDeclarationUnassigned, actorUserID, enrolmentID, declarationID, occurredAt)
}

func newMDMDeclarationAssignment(name FoundationEventName, actorUserID, enrolmentID, declarationID string, occurredAt time.Time) (Entry, error) {
	if name != MDMDeclarationAssigned && name != MDMDeclarationUnassigned {
		return nil, errors.New("MDM declaration assignment audit event is invalid")
	}
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	enrolment, enrolmentErr := parseCanonicalAuditUUID(enrolmentID)
	declaration, declarationErr := parseCanonicalAuditUUID(declarationID)
	if actorErr != nil || enrolmentErr != nil || declarationErr != nil || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("MDM declaration assignment audit entry is invalid")
	}
	return mdmDeclarationAssignmentEntry{name: name, actor: actor, enrolment: enrolment, declaration: declaration, occurredAt: occurredAt}, nil
}

func NewMDMDeclarativeEnablementRequested(actorUserID, enrolmentID, commandUUID, declarationsToken string, newlyEnabled bool, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	enrolment, enrolmentErr := parseCanonicalAuditUUID(enrolmentID)
	command, commandErr := parseCanonicalAuditUUID(commandUUID)
	if actorErr != nil || enrolmentErr != nil || commandErr != nil || !validDeclarationToken(declarationsToken) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("MDM declarative enablement audit entry is invalid")
	}
	return mdmDeclarativeEnablementEntry{
		actor: actor, enrolment: enrolment, command: command, declarationsToken: declarationsToken,
		newlyEnabled: newlyEnabled, occurredAt: occurredAt,
	}, nil
}

func NewMDMDeclarativeSyncRequested(actorUserID, enrolmentID, commandUUID, declarationsToken string, occurredAt time.Time) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	enrolment, enrolmentErr := parseCanonicalAuditUUID(enrolmentID)
	command, commandErr := parseCanonicalAuditUUID(commandUUID)
	if actorErr != nil || enrolmentErr != nil || commandErr != nil || !validDeclarationToken(declarationsToken) || !validAuditOccurredAt(occurredAt) {
		return nil, errors.New("MDM declarative sync audit entry is invalid")
	}
	return mdmDeclarativeSyncRequestedEntry{
		actor: actor, enrolment: enrolment, command: command, declarationsToken: declarationsToken,
		occurredAt: occurredAt,
	}, nil
}

func validDeclarationToken(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}
