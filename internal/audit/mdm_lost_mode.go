package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMLostModeRequested FoundationEventName = "mdm.lost-mode.requested"
	MDMLocationRead      FoundationEventName = "mdm.location.read"
)

type mdmLostModeEntry struct {
	actor, enrolment, command uuid.UUID
	requestType               string
	at                        time.Time
}

func (mdmLostModeEntry) auditEntry() {}

type mdmLocationReadEntry struct {
	actor, enrolment uuid.UUID
	present          bool
	at               time.Time
}

func (mdmLocationReadEntry) auditEntry() {}

// NewMDMLostModeRequested records identifiers and command kind only. The Lost
// Mode message, phone number and footnote never enter audit or its outbox.
func NewMDMLostModeRequested(actor, enrolment, command uuid.UUID, requestType string, at time.Time) (Entry, error) {
	e := mdmLostModeEntry{actor, enrolment, command, requestType, at}
	if !validMDMLostMode(e) {
		return nil, errors.New("invalid MDM Lost Mode audit")
	}
	return e, nil
}

// NewMDMLocationRead records that an actor read an enrolment's retained fix and
// whether one was present. Coordinates never enter audit or its outbox.
func NewMDMLocationRead(actor, enrolment uuid.UUID, present bool, at time.Time) (Entry, error) {
	e := mdmLocationReadEntry{actor, enrolment, present, at}
	if e.actor == uuid.Nil || e.enrolment == uuid.Nil || !validAuditOccurredAt(e.at) {
		return nil, errors.New("invalid MDM location read audit")
	}
	return e, nil
}

func validMDMLostMode(e mdmLostModeEntry) bool {
	if e.actor == uuid.Nil || e.enrolment == uuid.Nil || e.command == uuid.Nil || !validAuditOccurredAt(e.at) {
		return false
	}
	switch e.requestType {
	case "EnableLostMode", "DisableLostMode", "PlayLostModeSound", "DeviceLocation":
		return true
	default:
		return false
	}
}

func postgresMDMLostMode(e mdmLostModeEntry) (postgresAuditRecord, error) {
	if !validMDMLostMode(e) {
		return postgresAuditRecord{}, errors.New("invalid MDM Lost Mode audit")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		CommandUUID   string `json:"commandUuid"`
		Command       string `json:"command"`
	}{1, e.command.String(), e.requestType})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMLostModeRequested), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: data}, nil
}

func postgresMDMLocationRead(e mdmLocationReadEntry) (postgresAuditRecord, error) {
	if e.actor == uuid.Nil || e.enrolment == uuid.Nil || !validAuditOccurredAt(e.at) {
		return postgresAuditRecord{}, errors.New("invalid MDM location read audit")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int  `json:"schemaVersion"`
		Present       bool `json:"present"`
	}{1, e.present})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMLocationRead), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: data}, nil
}
