package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const MDMRemoteOperationRequested FoundationEventName = "mdm.remote-operation.requested"

type mdmRemoteOperationEntry struct {
	actor, enrolment, command uuid.UUID
	requestType               string
	at                        time.Time
}

func (mdmRemoteOperationEntry) auditEntry() {}

// NewMDMRemoteOperationRequested records identifiers and command kind only;
// in particular, the unlock or deletion account name never enters audit or
// its outbox.
func NewMDMRemoteOperationRequested(actor, enrolment, command uuid.UUID, requestType string, at time.Time) (Entry, error) {
	e := mdmRemoteOperationEntry{actor, enrolment, command, requestType, at}
	if !validMDMRemoteOperation(e) {
		return nil, errors.New("invalid MDM remote operation audit")
	}
	return e, nil
}
func validMDMRemoteOperation(e mdmRemoteOperationEntry) bool {
	if e.actor == uuid.Nil || e.enrolment == uuid.Nil || e.command == uuid.Nil || !validAuditOccurredAt(e.at) {
		return false
	}
	switch e.requestType {
	case "RestartDevice", "ShutDownDevice", "EnableRemoteDesktop", "DisableRemoteDesktop", "UnlockUserAccount", "DeleteUser", "DeviceConfigured", "RemoveApplication":
		return true
	default:
		return false
	}
}
func postgresMDMRemoteOperation(e mdmRemoteOperationEntry) (postgresAuditRecord, error) {
	if !validMDMRemoteOperation(e) {
		return postgresAuditRecord{}, errors.New("invalid MDM remote operation audit")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		CommandUUID   string `json:"commandUuid"`
		Command       string `json:"command"`
	}{1, e.command.String(), e.requestType})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMRemoteOperationRequested), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: data}, nil
}
