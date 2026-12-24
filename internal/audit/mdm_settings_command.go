package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const MDMSettingsCommandRequested FoundationEventName = "mdm.settings-command.requested"

type mdmSettingsCommandEntry struct {
	actor, enrolment, commandUUID uuid.UUID
	command, item                 string
	at                            time.Time
}

func (mdmSettingsCommandEntry) auditEntry() {}

// NewMDMSettingsCommandRequested accepts no selected value, payload or key:
// only the command and, for Settings, the item. A RefreshCellularPlans,
// ClearRestrictionsPassword, LogOutUser or DeleteUser entry has no item, and
// a DeleteUser entry never names the user.
func NewMDMSettingsCommandRequested(actor, enrolment, commandUUID uuid.UUID, command, item string, at time.Time) (Entry, error) {
	e := mdmSettingsCommandEntry{actor, enrolment, commandUUID, command, item, at}
	if !validMDMSettingsCommand(e) {
		return nil, errors.New("invalid MDM Settings command audit")
	}
	return e, nil
}

var mdmSettingsCommandItems = map[string]bool{"DataRoaming": true, "PersonalHotspot": true, "DeviceName": true, "TimeZone": true, "Wallpaper": true, "Bluetooth": true, "SharedDeviceConfiguration": true, "AppAnalytics": true, "DiagnosticSubmission": true}

func validMDMSettingsCommand(e mdmSettingsCommandEntry) bool {
	if e.actor == uuid.Nil || e.enrolment == uuid.Nil || e.commandUUID == uuid.Nil || !validAuditOccurredAt(e.at) {
		return false
	}
	switch e.command {
	case "Settings":
		return mdmSettingsCommandItems[e.item]
	case "RefreshCellularPlans", "ClearRestrictionsPassword", "LogOutUser", "DeleteUser":
		return e.item == ""
	default:
		return false
	}
}

func postgresMDMSettingsCommand(e mdmSettingsCommandEntry) (postgresAuditRecord, error) {
	if !validMDMSettingsCommand(e) {
		return postgresAuditRecord{}, errors.New("invalid MDM Settings command audit")
	}
	var item *string
	if e.command == "Settings" {
		item = &e.item
	}
	data, err := json.Marshal(struct {
		SchemaVersion int     `json:"schemaVersion"`
		CommandUUID   string  `json:"commandUuid"`
		Command       string  `json:"command"`
		Item          *string `json:"item"`
	}{1, e.commandUUID.String(), e.command, item})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMSettingsCommandRequested), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: data}, nil
}
