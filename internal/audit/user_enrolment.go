package audit

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// User sign-in enrolment facts (#1574). A sign-in and the profile it issued
// name the person as actor and their sign-in as subject. A refusal names the
// person as both when their identity is known, and nobody when it is not, with
// the stage and the reason. No fact carries a provider subject, a claim, a
// challenge or a capability. The agent authorisation a sign-in mints keeps the
// pre-authorisation fact (PreauthorizedEnrollmentMinted).
const (
	UserEnrolmentSignedIn      FoundationEventName = "user-enrolment.signed-in"
	UserEnrolmentRefused       FoundationEventName = "user-enrolment.refused"
	UserEnrolmentProfileIssued FoundationEventName = "user-enrolment.profile-issued"
)

// UserEnrolmentStage is where an attempt was refused.
type UserEnrolmentStage string

const (
	UserEnrolmentStageSignIn        UserEnrolmentStage = "sign-in"
	UserEnrolmentStageProfile       UserEnrolmentStage = "profile"
	UserEnrolmentStageAgent         UserEnrolmentStage = "agent"
	UserEnrolmentStageAgentApproval UserEnrolmentStage = "agent-approval"
)

// UserEnrolmentRefusal is why an attempt was refused.
type UserEnrolmentRefusal string

const (
	UserEnrolmentPageOff            UserEnrolmentRefusal = "page-off"
	UserEnrolmentUserUnknown        UserEnrolmentRefusal = "user-unknown"
	UserEnrolmentUserInactive       UserEnrolmentRefusal = "user-inactive"
	UserEnrolmentGroupNotAllowed    UserEnrolmentRefusal = "group-not-allowed"
	UserEnrolmentAlreadyIssued      UserEnrolmentRefusal = "already-issued"
	UserEnrolmentUnavailable        UserEnrolmentRefusal = "unavailable"
	UserEnrolmentProviderCancelled  UserEnrolmentRefusal = "provider-cancelled"
	UserEnrolmentVerificationFailed UserEnrolmentRefusal = "verification-failed"
)

type userEnrolmentEntry struct {
	name    FoundationEventName
	user    uuid.UUID
	subject uuid.UUID
	stage   UserEnrolmentStage
	reason  UserEnrolmentRefusal
	at      time.Time
}

func (userEnrolmentEntry) auditEntry() {}

func newUserEnrolmentEntry(entry userEnrolmentEntry) (Entry, error) {
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

// NewUserEnrolmentSignedIn records that user opened the page session signIn.
func NewUserEnrolmentSignedIn(user, signIn uuid.UUID, at time.Time) (Entry, error) {
	return newUserEnrolmentEntry(userEnrolmentEntry{name: UserEnrolmentSignedIn, user: user, subject: signIn, at: at})
}

// NewUserEnrolmentProfileIssued records that signIn issued user's enrolment
// profile.
func NewUserEnrolmentProfileIssued(user, signIn uuid.UUID, at time.Time) (Entry, error) {
	return newUserEnrolmentEntry(userEnrolmentEntry{name: UserEnrolmentProfileIssued, user: user, subject: signIn, at: at})
}

// NewUserEnrolmentRefused records a refused attempt. user is uuid.Nil when the
// verified identity is not known to this instance.
func NewUserEnrolmentRefused(user uuid.UUID, stage UserEnrolmentStage, reason UserEnrolmentRefusal, at time.Time) (Entry, error) {
	return newUserEnrolmentEntry(userEnrolmentEntry{name: UserEnrolmentRefused, user: user, subject: user, stage: stage, reason: reason, at: at})
}

func (entry userEnrolmentEntry) valid() bool {
	if !validAuditOccurredAt(entry.at) {
		return false
	}
	switch entry.name {
	case UserEnrolmentSignedIn, UserEnrolmentProfileIssued:
		return entry.user != uuid.Nil && entry.subject != uuid.Nil && entry.stage == "" && entry.reason == ""
	case UserEnrolmentRefused:
		if entry.reason == UserEnrolmentProviderCancelled || entry.reason == UserEnrolmentVerificationFailed {
			return entry.user == uuid.Nil && entry.subject == uuid.Nil && entry.stage == UserEnrolmentStageSignIn
		}
		return entry.user == entry.subject &&
			slices.Contains([]UserEnrolmentStage{UserEnrolmentStageSignIn, UserEnrolmentStageProfile, UserEnrolmentStageAgent, UserEnrolmentStageAgentApproval}, entry.stage) &&
			slices.Contains([]UserEnrolmentRefusal{UserEnrolmentPageOff, UserEnrolmentUserUnknown, UserEnrolmentUserInactive, UserEnrolmentGroupNotAllowed, UserEnrolmentAlreadyIssued, UserEnrolmentUnavailable}, entry.reason)
	}
	return false
}

func (entry userEnrolmentEntry) record() (postgresAuditRecord, error) {
	if !entry.valid() {
		return postgresAuditRecord{}, errors.New("user enrolment audit entry is invalid")
	}
	data := map[string]any{"schemaVersion": 1}
	if entry.name == UserEnrolmentRefused {
		data["stage"], data["reason"] = entry.stage, entry.reason
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	known := entry.user != uuid.Nil
	return postgresAuditRecord{
		eventType:  string(entry.name),
		actor:      pgtype.UUID{Bytes: entry.user, Valid: known},
		subject:    pgtype.UUID{Bytes: entry.subject, Valid: known},
		occurredAt: entry.at,
		data:       encoded,
	}, nil
}
