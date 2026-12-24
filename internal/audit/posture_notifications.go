package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	PostureDeviceRecovered  FoundationEventName = "posture.device.recovered"
	PostureExceptionExpired FoundationEventName = "posture.exception.expired"
)

// Recovery names only the enrolment and policy, never the evidence that passed.
type postureRecoveryEntry struct {
	enrolment uuid.UUID
	policy    string
}

func (postureRecoveryEntry) auditEntry() {}
func NewPostureDeviceRecoveredEvent(actor ServerActor, enrolmentID, policyID string) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("posture recovery audit entry is invalid")
	}
	id, err := parseCanonicalAuditUUID(enrolmentID)
	if err != nil || id == uuid.Nil || !postureIdentifier.MatchString(policyID) {
		return nil, errors.New("posture recovery audit entry is invalid")
	}
	return postureRecoveryEntry{id, policyID}, nil
}
func (e postureRecoveryEntry) record() (postgresAuditRecord, error) {
	if e.enrolment == uuid.Nil || !postureIdentifier.MatchString(e.policy) {
		return postgresAuditRecord{}, errors.New("posture recovery audit entry is invalid")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		PolicyID      string `json:"policyId"`
	}{1, e.policy})
	return postgresAuditRecord{eventType: string(PostureDeviceRecovered), subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, data: data}, err
}

// Expiry reports a stored Owner grant ending, not a device observation or a
// claim about its present compliance. Cohort revision is the grant's revision.
type postureExpiryEntry struct {
	subject       uuid.UUID
	SchemaVersion int    `json:"schemaVersion"`
	Scope         string `json:"scope"`
	ExceptionID   string `json:"exceptionId"`
	PolicyID      string `json:"policyId"`
	RuleID        string `json:"ruleId"`
	ExpiresAt     string `json:"expiresAt"`
	GroupRevision int64  `json:"groupRevision,omitempty"`
}

func (postureExpiryEntry) auditEntry() {}
func NewPostureExceptionExpiredEvent(actor ServerActor, subjectID, exceptionID, policyID, ruleID, scope string, expires time.Time, revision int64) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("posture expiry audit entry is invalid")
	}
	subject, err := parseCanonicalAuditUUID(subjectID)
	if err != nil {
		return nil, err
	}
	e := postureExpiryEntry{subject, 1, scope, exceptionID, policyID, ruleID, expires.UTC().Format(time.RFC3339Nano), revision}
	if expires.IsZero() || e.validate() != nil {
		return nil, errors.New("posture expiry audit entry is invalid")
	}
	return e, nil
}
func (e postureExpiryEntry) validate() error {
	id, err := parseCanonicalAuditUUID(e.ExceptionID)
	at, timeErr := time.Parse(time.RFC3339Nano, e.ExpiresAt)
	if err != nil || id == uuid.Nil || e.subject == uuid.Nil || e.SchemaVersion != 1 || !postureIdentifier.MatchString(e.PolicyID) || !postureIdentifier.MatchString(e.RuleID) || timeErr != nil || at.IsZero() || (e.Scope != "device" && e.Scope != "cohort") || (e.Scope == "cohort" && e.GroupRevision < 1) || (e.Scope == "device" && e.GroupRevision != 0) {
		return errors.New("posture expiry audit entry is invalid")
	}
	return nil
}
func (e postureExpiryEntry) record() (postgresAuditRecord, error) {
	if err := e.validate(); err != nil {
		return postgresAuditRecord{}, err
	}
	data, err := json.Marshal(e)
	return postgresAuditRecord{eventType: string(PostureExceptionExpired), subject: pgtype.UUID{Bytes: e.subject, Valid: true}, data: data}, err
}
