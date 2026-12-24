package audit

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// UserDeviceScopeChanged records a change to the device groups a person's role
// assignment is scoped to (#2927). The actor is the administrator, the subject
// the person. The data names group ids, never group names; null is fleet-wide.
const UserDeviceScopeChanged FoundationEventName = "access.user.device-scope.changed"

type userDeviceScopeEntry struct {
	actor, subject uuid.UUID
	groups         []uuid.UUID
	at             time.Time
}

func (userDeviceScopeEntry) auditEntry() {}

// NewUserDeviceScopeChanged records the scope a person now has: the given
// device groups, or fleet-wide when groups is nil.
// Use the same instant for any commands withdrawn by this change.
func NewUserDeviceScopeChanged(actor, subject uuid.UUID, groups []uuid.UUID, at time.Time) (Entry, error) {
	entry := userDeviceScopeEntry{actor: actor, subject: subject, at: at}
	if groups != nil {
		entry.groups = slices.Clone(groups)
		slices.SortFunc(entry.groups, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry userDeviceScopeEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("device scope audit entry is invalid")
	if !validAuditOccurredAt(entry.at) || entry.actor == uuid.Nil || entry.subject == uuid.Nil || entry.actor == entry.subject || (entry.groups != nil && len(entry.groups) == 0) {
		return postgresAuditRecord{}, invalid
	}
	var groups []string
	for index, group := range entry.groups {
		if group == uuid.Nil || (index > 0 && entry.groups[index-1] == group) {
			return postgresAuditRecord{}, invalid
		}
		groups = append(groups, group.String())
	}
	data, err := json.Marshal(struct {
		SchemaVersion  int      `json:"schemaVersion"`
		DeviceGroupIDs []string `json:"deviceGroupIds"`
	}{1, groups})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType: string(UserDeviceScopeChanged), data: data, occurredAt: entry.at,
		actor:   pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject: pgtype.UUID{Bytes: entry.subject, Valid: true},
	}, nil
}
