package audit

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Device posture exception facts. Each is closed and free of operator text and
// of any device fact value: the exception, the policy and rule it names and,
// for a grant, its expiry. The device enrolment is the subject.
const (
	PostureExceptionGranted FoundationEventName = "posture.exception.granted"
	PostureExceptionRevoked FoundationEventName = "posture.exception.revoked"
)

var postureIdentifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type postureExceptionEntry struct {
	name      FoundationEventName
	actor     uuid.UUID
	enrolment uuid.UUID
	exception uuid.UUID
	policyID  string
	ruleID    string
	expiresAt time.Time
	// cohort marks a cohort exception: the subject is then the device group
	// (held in enrolment) and the fact carries scope "cohort". A device
	// exception's fact is unchanged and carries no scope.
	cohort bool
}

func (postureExceptionEntry) auditEntry() {}

// NewPostureExceptionGrantedEvent records an Owner setting one rule aside for
// one device enrolment until expiresAt.
func NewPostureExceptionGrantedEvent(actorUserID, enrolmentID, exceptionID, policyID, ruleID string, expiresAt time.Time) (Entry, error) {
	entry, err := newPostureExceptionEntry(PostureExceptionGranted, actorUserID, enrolmentID, exceptionID, policyID, ruleID)
	if err != nil || expiresAt.IsZero() {
		return nil, errors.New("posture exception grant audit entry is invalid")
	}
	entry.expiresAt = expiresAt.UTC().Truncate(time.Second)
	return entry, nil
}

// NewPostureExceptionRevokedEvent records an Owner ending an exception early.
func NewPostureExceptionRevokedEvent(actorUserID, enrolmentID, exceptionID, policyID, ruleID string) (Entry, error) {
	entry, err := newPostureExceptionEntry(PostureExceptionRevoked, actorUserID, enrolmentID, exceptionID, policyID, ruleID)
	if err != nil {
		return nil, errors.New("posture exception revoke audit entry is invalid")
	}
	return entry, nil
}

// NewPostureCohortExceptionGrantedEvent records an Owner setting one rule aside
// for every member of one device group until expiresAt. The group is the
// subject; the fact is the device grant's with scope "cohort" added.
func NewPostureCohortExceptionGrantedEvent(actorUserID, groupID, exceptionID, policyID, ruleID string, expiresAt time.Time) (Entry, error) {
	entry, err := newPostureExceptionEntry(PostureExceptionGranted, actorUserID, groupID, exceptionID, policyID, ruleID)
	if err != nil || expiresAt.IsZero() {
		return nil, errors.New("posture exception grant audit entry is invalid")
	}
	entry.expiresAt, entry.cohort = expiresAt.UTC().Truncate(time.Second), true
	return entry, nil
}

// NewPostureCohortExceptionRevokedEvent records an Owner ending a cohort
// exception early. The group is the subject.
func NewPostureCohortExceptionRevokedEvent(actorUserID, groupID, exceptionID, policyID, ruleID string) (Entry, error) {
	entry, err := newPostureExceptionEntry(PostureExceptionRevoked, actorUserID, groupID, exceptionID, policyID, ruleID)
	if err != nil {
		return nil, errors.New("posture exception revoke audit entry is invalid")
	}
	entry.cohort = true
	return entry, nil
}

func newPostureExceptionEntry(name FoundationEventName, actorUserID, enrolmentID, exceptionID, policyID, ruleID string) (postureExceptionEntry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	enrolment, enrolmentErr := parseCanonicalAuditUUID(enrolmentID)
	exception, exceptionErr := parseCanonicalAuditUUID(exceptionID)
	entry := postureExceptionEntry{name: name, actor: actor, enrolment: enrolment, exception: exception, policyID: policyID, ruleID: ruleID}
	if actorErr != nil || enrolmentErr != nil || exceptionErr != nil || entry.validateIdentity() != nil {
		return postureExceptionEntry{}, errors.New("posture exception audit entry is invalid")
	}
	return entry, nil
}

func (entry postureExceptionEntry) validateIdentity() error {
	if entry.actor == uuid.Nil || entry.enrolment == uuid.Nil || entry.exception == uuid.Nil || !postureIdentifier.MatchString(entry.policyID) || !postureIdentifier.MatchString(entry.ruleID) {
		return errors.New("posture exception audit entry is invalid")
	}
	return nil
}

func (entry postureExceptionEntry) record() (postgresAuditRecord, error) {
	if err := entry.validateIdentity(); err != nil {
		return postgresAuditRecord{}, err
	}
	var data []byte
	var err error
	switch {
	case entry.cohort && entry.name == PostureExceptionGranted:
		if entry.expiresAt.IsZero() {
			return postgresAuditRecord{}, errors.New("posture exception grant audit entry is invalid")
		}
		data, err = json.Marshal(struct {
			SchemaVersion int    `json:"schemaVersion"`
			Scope         string `json:"scope"`
			ExceptionID   string `json:"exceptionId"`
			PolicyID      string `json:"policyId"`
			RuleID        string `json:"ruleId"`
			ExpiresAt     string `json:"expiresAt"`
		}{1, "cohort", entry.exception.String(), entry.policyID, entry.ruleID, entry.expiresAt.UTC().Format("2006-01-02T15:04:05Z")})
	case entry.cohort && entry.name == PostureExceptionRevoked:
		data, err = json.Marshal(struct {
			SchemaVersion int    `json:"schemaVersion"`
			Scope         string `json:"scope"`
			ExceptionID   string `json:"exceptionId"`
			PolicyID      string `json:"policyId"`
			RuleID        string `json:"ruleId"`
		}{1, "cohort", entry.exception.String(), entry.policyID, entry.ruleID})
	case entry.name == PostureExceptionGranted:
		if entry.expiresAt.IsZero() {
			return postgresAuditRecord{}, errors.New("posture exception grant audit entry is invalid")
		}
		data, err = json.Marshal(struct {
			SchemaVersion int    `json:"schemaVersion"`
			ExceptionID   string `json:"exceptionId"`
			PolicyID      string `json:"policyId"`
			RuleID        string `json:"ruleId"`
			ExpiresAt     string `json:"expiresAt"`
		}{1, entry.exception.String(), entry.policyID, entry.ruleID, entry.expiresAt.UTC().Format("2006-01-02T15:04:05Z")})
	case entry.name == PostureExceptionRevoked:
		data, err = json.Marshal(struct {
			SchemaVersion int    `json:"schemaVersion"`
			ExceptionID   string `json:"exceptionId"`
			PolicyID      string `json:"policyId"`
			RuleID        string `json:"ruleId"`
		}{1, entry.exception.String(), entry.policyID, entry.ruleID})
	default:
		return postgresAuditRecord{}, errors.New("posture exception audit entry is invalid")
	}
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(entry.name), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.enrolment, Valid: true}, data: data}, nil
}

// Posture rule switch facts. An Owner switches one rule off (or back on)
// across a whole policy. Each fact names only the policy and the rule: no
// device, no fact value and no free text.
const (
	PostureRuleSwitchedOff FoundationEventName = "posture.rule.switched-off"
	PostureRuleSwitchedOn  FoundationEventName = "posture.rule.switched-on"
)

type postureRuleSwitchEntry struct {
	name     FoundationEventName
	actor    uuid.UUID
	policyID string
	ruleID   string
}

func (postureRuleSwitchEntry) auditEntry() {}

// NewPostureRuleSwitchEvent records an Owner switching a policy's rule off
// (switchedOff true) or back on.
func NewPostureRuleSwitchEvent(actorUserID, policyID, ruleID string, switchedOff bool) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	name := PostureRuleSwitchedOn
	if switchedOff {
		name = PostureRuleSwitchedOff
	}
	entry := postureRuleSwitchEntry{name: name, actor: actor, policyID: policyID, ruleID: ruleID}
	if err != nil || entry.validate() != nil {
		return nil, errors.New("posture rule switch audit entry is invalid")
	}
	return entry, nil
}

func (entry postureRuleSwitchEntry) validate() error {
	if (entry.name != PostureRuleSwitchedOff && entry.name != PostureRuleSwitchedOn) || entry.actor == uuid.Nil || !postureIdentifier.MatchString(entry.policyID) || !postureIdentifier.MatchString(entry.ruleID) {
		return errors.New("posture rule switch audit entry is invalid")
	}
	return nil
}

func (entry postureRuleSwitchEntry) record() (postgresAuditRecord, error) {
	if err := entry.validate(); err != nil {
		return postgresAuditRecord{}, err
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		PolicyID      string `json:"policyId"`
		RuleID        string `json:"ruleId"`
	}{1, entry.policyID, entry.ruleID})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(entry.name), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, data: data}, nil
}

// PostureDeviceNonCompliant is the server's record that one device enrolment's
// posture verdict changed to non-compliant. It is the source of the posture
// notification and names only the device (subject) and its policy: no rule,
// reason, fact value or free text. Nothing acts on it.
const PostureDeviceNonCompliant FoundationEventName = "posture.device.non-compliant"

type postureDeviceNonCompliantEntry struct {
	enrolment uuid.UUID
	policyID  string
}

func (postureDeviceNonCompliantEntry) auditEntry() {}

// NewPostureDeviceNonCompliantEvent records one verdict transition to
// non-compliant, observed by the server's posture sweep.
func NewPostureDeviceNonCompliantEvent(actor ServerActor, enrolmentID, policyID string) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("posture verdict audit entry is invalid")
	}
	enrolment, err := parseCanonicalAuditUUID(enrolmentID)
	entry := postureDeviceNonCompliantEntry{enrolment: enrolment, policyID: policyID}
	if err != nil || entry.validate() != nil {
		return nil, errors.New("posture verdict audit entry is invalid")
	}
	return entry, nil
}

func (entry postureDeviceNonCompliantEntry) validate() error {
	if entry.enrolment == uuid.Nil || !postureIdentifier.MatchString(entry.policyID) {
		return errors.New("posture verdict audit entry is invalid")
	}
	return nil
}

func (entry postureDeviceNonCompliantEntry) record() (postgresAuditRecord, error) {
	if err := entry.validate(); err != nil {
		return postgresAuditRecord{}, err
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		PolicyID      string `json:"policyId"`
	}{1, entry.policyID})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(PostureDeviceNonCompliant), subject: pgtype.UUID{Bytes: entry.enrolment, Valid: true}, data: data}, nil
}

// PostureIOSUpdateDelaySet is an Owner setting the iOS and iPadOS update delay
// the iOS OS currency rule is judged against. It carries no delay value, no
// previous value and no free text: the actor and the fact that the setting
// moved are the whole record, and the setting itself holds the value.
const PostureIOSUpdateDelaySet FoundationEventName = "posture.ios-update-delay.set"

type postureIOSUpdateDelayEntry struct{ actor uuid.UUID }

func (postureIOSUpdateDelayEntry) auditEntry() {}

// NewPostureIOSUpdateDelaySetEvent records an Owner changing the iOS update
// delay.
func NewPostureIOSUpdateDelaySetEvent(actorUserID string) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || actor == uuid.Nil {
		return nil, errors.New("posture iOS update delay audit entry is invalid")
	}
	return postureIOSUpdateDelayEntry{actor: actor}, nil
}

// PostureMacOSUpdateDelaySet is an Owner setting the macOS update delay the
// macOS OS currency rule is judged against, with the same value-free shape as
// PostureIOSUpdateDelaySet.
const PostureMacOSUpdateDelaySet FoundationEventName = "posture.macos-update-delay.set"

type postureMacOSUpdateDelayEntry struct{ actor uuid.UUID }

func (postureMacOSUpdateDelayEntry) auditEntry() {}

// NewPostureMacOSUpdateDelaySetEvent records an Owner changing the macOS
// update delay.
func NewPostureMacOSUpdateDelaySetEvent(actorUserID string) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || actor == uuid.Nil {
		return nil, errors.New("posture macOS update delay audit entry is invalid")
	}
	return postureMacOSUpdateDelayEntry{actor: actor}, nil
}

func (entry postureMacOSUpdateDelayEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil {
		return postgresAuditRecord{}, errors.New("posture macOS update delay audit entry is invalid")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int `json:"schemaVersion"`
	}{1})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(PostureMacOSUpdateDelaySet), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, data: data}, nil
}

func (entry postureIOSUpdateDelayEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil {
		return postgresAuditRecord{}, errors.New("posture iOS update delay audit entry is invalid")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int `json:"schemaVersion"`
	}{1})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(PostureIOSUpdateDelaySet), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, data: data}, nil
}
