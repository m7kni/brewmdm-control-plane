package audit

import (
	"encoding/json"
	"errors"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Enforce-latest facts. Each is closed and free of operator text: a cohort
// role, the three intent settings and their revision, or the exact version and
// device-local deadline pair an acknowledgement accepted. The acknowledgement
// reason is stored with the resolution, never in the audit feed.
const (
	MDMUpdateLatestIntentSet        FoundationEventName = "mdm.update-latest.intent-set"
	MDMUpdateLatestHoldAcknowledged FoundationEventName = "mdm.update-latest.hold-acknowledged"
	// MDMUpdateLatestMajorWithdrawn records an exclude-mode withdrawal: the
	// devices removed from a stored group record whose major version is above
	// each device's current major (owner decision, BMC-0404 AC3).
	MDMUpdateLatestMajorWithdrawn FoundationEventName = "mdm.update-latest.major-withdrawn"
)

// mdmUpdateLatestMaximumDelayDays bounds the recorded delay by its decimal
// width, the same shape the CHECK constraint admits. The configured maximum is
// enforced by the owner API limits, not here.
const mdmUpdateLatestMaximumDelayDays = 999_999_999

var (
	mdmUpdateLatestDeadlineTime  = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$`)
	mdmUpdateLatestLocalDeadline = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$`)
	mdmUpdateLatestVersion       = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){0,2}$`)
	// mdmUpdateLatestGroupKey is a stored group key: the group record's own
	// grammar (a normalized version, dot-separated digit runs).
	mdmUpdateLatestGroupKey = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
)

type mdmUpdateLatestEntry struct {
	name           FoundationEventName
	actor          uuid.UUID
	role           string
	delayDays      int
	deadlineTime   string
	majorUpgrades  string
	intentRevision int64
	groupPriority  *int32
	version        string
	before, after  string
	groupKey       string
	deviceIDs      []string
	revision       int64
}

func (mdmUpdateLatestEntry) auditEntry() {}

func mdmUpdateLatestGroup(role string) bool {
	id, err := parseCanonicalAuditUUID(role)
	return err == nil && id.String() == role
}

func mdmUpdateLatestRole(role string) bool {
	return role == "laptop" || role == "server" || role == "ios" || mdmUpdateLatestGroup(role)
}

// NewMDMUpdateLatestIntentSetEvent records one change to a cohort's
// enforce-latest intent.
func NewMDMUpdateLatestIntentSetEvent(actorUserID, role string, delayDays int, deadlineTime, majorUpgrades string, intentRevision int64, groupPriority ...*int32) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	entry := mdmUpdateLatestEntry{name: MDMUpdateLatestIntentSet, actor: actor, role: role, delayDays: delayDays, deadlineTime: deadlineTime, majorUpgrades: majorUpgrades, intentRevision: intentRevision}
	if len(groupPriority) == 1 && groupPriority[0] != nil {
		priority := *groupPriority[0]
		entry.groupPriority = &priority
	}
	if err != nil || entry.validate() != nil {
		return nil, errors.New("enforce-latest intent audit entry is invalid")
	}
	return entry, nil
}

// NewMDMUpdateLatestHoldAcknowledgedEvent records that a held deadline
// extension was accepted for exactly one version and deadline pair.
func NewMDMUpdateLatestHoldAcknowledgedEvent(actorUserID, role, version, beforeDeadline, afterDeadline string) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	entry := mdmUpdateLatestEntry{name: MDMUpdateLatestHoldAcknowledged, actor: actor, role: role, version: version, before: beforeDeadline, after: afterDeadline}
	if err != nil || entry.validate() != nil {
		return nil, errors.New("enforce-latest acknowledgement audit entry is invalid")
	}
	return entry, nil
}

// NewMDMUpdateLatestMajorWithdrawnEvent records the devices an exclude-mode
// withdrawal removed from one stored group record, and the resolution revision
// the withdrawal wrote. Device ids are canonical enrolment UUIDs.
func NewMDMUpdateLatestMajorWithdrawnEvent(actorUserID, role, groupKey string, deviceIDs []string, resolutionRevision int64) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	entry := mdmUpdateLatestEntry{name: MDMUpdateLatestMajorWithdrawn, actor: actor, role: role, groupKey: groupKey, deviceIDs: append([]string(nil), deviceIDs...), revision: resolutionRevision}
	if err != nil || entry.validate() != nil {
		return nil, errors.New("enforce-latest withdrawal audit entry is invalid")
	}
	return entry, nil
}

func (entry mdmUpdateLatestEntry) validate() error {
	if entry.actor == uuid.Nil || !mdmUpdateLatestRole(entry.role) {
		return errors.New("enforce-latest audit entry is invalid")
	}
	switch entry.name {
	case MDMUpdateLatestIntentSet:
		if entry.delayDays < 0 || entry.delayDays > mdmUpdateLatestMaximumDelayDays || !mdmUpdateLatestDeadlineTime.MatchString(entry.deadlineTime) ||
			(entry.majorUpgrades != "exclude" && entry.majorUpgrades != "include") || entry.intentRevision < 1 ||
			mdmUpdateLatestGroup(entry.role) != (entry.groupPriority != nil) || (entry.groupPriority != nil && *entry.groupPriority < 0) {
			return errors.New("enforce-latest intent audit entry is invalid")
		}
	case MDMUpdateLatestHoldAcknowledged:
		if !mdmUpdateLatestVersion.MatchString(entry.version) || !mdmUpdateLatestLocalDeadline.MatchString(entry.before) || !mdmUpdateLatestLocalDeadline.MatchString(entry.after) {
			return errors.New("enforce-latest acknowledgement audit entry is invalid")
		}
	case MDMUpdateLatestMajorWithdrawn:
		if !mdmUpdateLatestGroupKey.MatchString(entry.groupKey) || len(entry.deviceIDs) == 0 || entry.revision < 1 {
			return errors.New("enforce-latest withdrawal audit entry is invalid")
		}
		for _, id := range entry.deviceIDs {
			if parsed, err := parseCanonicalAuditUUID(id); err != nil || parsed.String() != id {
				return errors.New("enforce-latest withdrawal audit entry is invalid")
			}
		}
	default:
		return errors.New("enforce-latest audit entry is invalid")
	}
	return nil
}

func (entry mdmUpdateLatestEntry) record() (postgresAuditRecord, error) {
	if err := entry.validate(); err != nil {
		return postgresAuditRecord{}, err
	}
	var data []byte
	var err error
	switch entry.name {
	case MDMUpdateLatestIntentSet:
		data, err = json.Marshal(struct {
			SchemaVersion  int    `json:"schemaVersion"`
			Role           string `json:"role"`
			DelayDays      int    `json:"delayDays"`
			DeadlineTime   string `json:"deadlineTime"`
			MajorUpgrades  string `json:"majorUpgrades"`
			IntentRevision int64  `json:"intentRevision"`
			GroupPriority  *int32 `json:"groupPriority,omitempty"`
		}{1, entry.role, entry.delayDays, entry.deadlineTime, entry.majorUpgrades, entry.intentRevision, entry.groupPriority})
	case MDMUpdateLatestHoldAcknowledged:
		data, err = json.Marshal(struct {
			SchemaVersion  int    `json:"schemaVersion"`
			Role           string `json:"role"`
			Version        string `json:"version"`
			BeforeDeadline string `json:"beforeDeadline"`
			AfterDeadline  string `json:"afterDeadline"`
		}{1, entry.role, entry.version, entry.before, entry.after})
	case MDMUpdateLatestMajorWithdrawn:
		data, err = json.Marshal(struct {
			SchemaVersion      int      `json:"schemaVersion"`
			Role               string   `json:"role"`
			GroupKey           string   `json:"groupKey"`
			DeviceIDs          []string `json:"deviceIds"`
			ResolutionRevision int64    `json:"resolutionRevision"`
		}{1, entry.role, entry.groupKey, entry.deviceIDs, entry.revision})
	}
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(entry.name), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, data: data}, nil
}
