package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness/businesslimits"
)

// Apple Business operator activities (#367). The events name the activity
// record, its type, the device count, the deadline and the closed outcome
// vocabulary only: never a credential, token, serial or device identifier.
const (
	MDMAppleBusinessActivityRequested FoundationEventName = "mdm.apple-business.activity-requested"
	MDMAppleBusinessActivityResolved  FoundationEventName = "mdm.apple-business.activity-resolved"
)

type mdmAppleBusinessActivityEntry struct {
	name         FoundationEventName
	actor        uuid.UUID
	activity     uuid.UUID
	activityType string
	deviceCount  int
	deadline     time.Time
	wave         uuid.UUID
	outcome      string
	cause        string
	at           time.Time
}

func (mdmAppleBusinessActivityEntry) auditEntry() {}

// NewMDMAppleBusinessActivityRequested records an operator's activity before
// the single call to Apple. A deadline is present exactly for the two
// deadline activities, and wave is the migration wave it was made for, or
// uuid.Nil for none.
func NewMDMAppleBusinessActivityRequested(actor, activity uuid.UUID, activityType string, deviceCount int, deadline time.Time, wave uuid.UUID, at time.Time) (Entry, error) {
	e := mdmAppleBusinessActivityEntry{name: MDMAppleBusinessActivityRequested, actor: actor, activity: activity, activityType: activityType, deviceCount: deviceCount, deadline: deadline, wave: wave, at: at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

// NewMDMAppleBusinessActivityResolved records the activity's one resolution:
// submitted (no cause), refused or unknown (with a closed cause).
func NewMDMAppleBusinessActivityResolved(actor, activity uuid.UUID, activityType, outcome, cause string, at time.Time) (Entry, error) {
	e := mdmAppleBusinessActivityEntry{name: MDMAppleBusinessActivityResolved, actor: actor, activity: activity, activityType: activityType, outcome: outcome, cause: cause, at: at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func appleBusinessDeadlineActivity(activityType string) bool {
	return activityType == "ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE" || activityType == "UPDATE_MDM_MIGRATION_DEADLINE"
}

func validAppleBusinessCause(cause string) bool {
	switch cause {
	case "rejected", "conflict", "unauthorized", "forbidden", "not-found", "rate-limited", "credential", "not-sent", "upstream", "invalid-response", "cancelled":
		return true
	}
	return false
}

func (e mdmAppleBusinessActivityEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("invalid MDM Apple Business activity audit")
	if e.actor == uuid.Nil || e.activity == uuid.Nil || !validAuditOccurredAt(e.at) {
		return postgresAuditRecord{}, invalid
	}
	switch e.activityType {
	case "ASSIGN_DEVICES", "UNASSIGN_DEVICES", "ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE", "UPDATE_MDM_MIGRATION_DEADLINE", "CANCEL_MDM_MIGRATION":
	default:
		return postgresAuditRecord{}, invalid
	}
	var data []byte
	var err error
	switch e.name {
	case MDMAppleBusinessActivityRequested:
		if e.deviceCount < 1 || e.deviceCount > businesslimits.Current().ActivityMaxDevices || appleBusinessDeadlineActivity(e.activityType) == e.deadline.IsZero() || e.outcome != "" || e.cause != "" {
			return postgresAuditRecord{}, invalid
		}
		var deadline *string
		if !e.deadline.IsZero() {
			if !validAuditOccurredAt(e.deadline) {
				return postgresAuditRecord{}, invalid
			}
			formatted := e.deadline.UTC().Format(time.RFC3339)
			deadline = &formatted
		}
		var wave *string
		if e.wave != uuid.Nil {
			id := e.wave.String()
			wave = &id
		}
		data, err = json.Marshal(struct {
			SchemaVersion     int     `json:"schemaVersion"`
			ActivityType      string  `json:"activityType"`
			DeviceCount       int     `json:"deviceCount"`
			MigrationDeadline *string `json:"migrationDeadline"`
			WaveID            *string `json:"waveId,omitempty"`
		}{1, e.activityType, e.deviceCount, deadline, wave})
	case MDMAppleBusinessActivityResolved:
		if e.deviceCount != 0 || !e.deadline.IsZero() || e.wave != uuid.Nil {
			return postgresAuditRecord{}, invalid
		}
		var cause *string
		switch e.outcome {
		case "submitted":
			if e.cause != "" {
				return postgresAuditRecord{}, invalid
			}
		case "refused", "unknown":
			if !validAppleBusinessCause(e.cause) {
				return postgresAuditRecord{}, invalid
			}
			cause = &e.cause
		default:
			return postgresAuditRecord{}, invalid
		}
		data, err = json.Marshal(struct {
			SchemaVersion int     `json:"schemaVersion"`
			ActivityType  string  `json:"activityType"`
			Outcome       string  `json:"outcome"`
			Cause         *string `json:"cause"`
		}{1, e.activityType, e.outcome, cause})
	default:
		return postgresAuditRecord{}, invalid
	}
	if err != nil {
		return postgresAuditRecord{}, invalid
	}
	return postgresAuditRecord{
		eventType: string(e.name), actor: pgtype.UUID{Bytes: e.actor, Valid: true},
		subject: pgtype.UUID{Bytes: e.activity, Valid: true}, occurredAt: e.at, data: data,
	}, nil
}
