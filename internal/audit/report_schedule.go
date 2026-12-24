package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// ReportScheduleChanged records the recipient grant of a saved schedule edit.
const ReportScheduleChanged FoundationEventName = "report.schedule.changed"

type reportScheduleEntry struct {
	actor, schedule uuid.UUID
	at              time.Time
	data            []byte
}

func (reportScheduleEntry) auditEntry() {}

// NewReportScheduleChanged records sorted opaque contact IDs, never an address
// or report content. Deleted schedules have no resulting report types.
func NewReportScheduleChanged(actorID, scheduleID, action string, at time.Time, types, added, removed []string) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorID)
	schedule, scheduleErr := parseCanonicalAuditUUID(scheduleID)
	if actorErr != nil || scheduleErr != nil || !validAuditOccurredAt(at) || !validReportScheduleChange(action, types, added, removed) {
		return nil, errors.New("report schedule audit entry is invalid")
	}
	for _, selection := range [][]string{added, removed} {
		for i, id := range selection {
			if _, err := parseCanonicalAuditUUID(id); err != nil || i > 0 && selection[i-1] >= id {
				return nil, errors.New("report schedule audit recipient IDs are invalid")
			}
		}
	}
	data, err := json.Marshal(struct {
		Action  string   `json:"action"`
		Types   []string `json:"types"`
		Added   []string `json:"addedRecipientIds"`
		Removed []string `json:"removedRecipientIds"`
	}{action, append([]string{}, types...), append([]string{}, added...), append([]string{}, removed...)})
	if err != nil {
		return nil, err
	}
	return reportScheduleEntry{actor: actor, schedule: schedule, at: at.UTC(), data: data}, nil
}

func validReportScheduleChange(action string, types, added, removed []string) bool {
	switch action {
	case "create":
		if len(added) == 0 || len(removed) != 0 {
			return false
		}
	case "update":
	case "delete":
		return len(types) == 0 && len(added) == 0
	default:
		return false
	}
	for i, kind := range types {
		if i > 0 && types[i-1] >= kind {
			return false
		}
		switch kind {
		case "compliance-posture", "endpoint-update-variants", "operation-outcomes", "patch-compliance", "policy-violations", "software-inventory":
		default:
			return false
		}
	}
	return len(types) != 0
}

func (entry reportScheduleEntry) record() postgresAuditRecord {
	return postgresAuditRecord{
		eventType: string(ReportScheduleChanged), data: entry.data, occurredAt: entry.at,
		actor:   pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject: pgtype.UUID{Bytes: entry.schedule, Valid: true},
	}
}
