package audit

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// ADE managed local administrator custody (BMC-0206.06). No event carries a
// password, a password hash, a digest or fragment of either, or an account
// name: only the policy's ADE profile and closed choices, the custody version
// id, the operation, the command UUID and closed outcome vocabulary.
const (
	MDMLocalAdminPolicySaved         FoundationEventName = "mdm.local-admin.policy-saved"
	MDMLocalAdminCredentialRequested FoundationEventName = "mdm.local-admin.credential-requested" //nolint:gosec // Stable event name.
	MDMLocalAdminCredentialResolved  FoundationEventName = "mdm.local-admin.credential-resolved"  //nolint:gosec // Stable event name.
	MDMLocalAdminPasswordRevealed    FoundationEventName = "mdm.local-admin.password-revealed"    //nolint:gosec // Stable event name.
)

// Closed reasons for a server-queued managed administrator rotation.
const (
	LocalAdminAfterReveal = "after-reveal"
	LocalAdminMaximumAge  = "maximum-age"
)

var localAdminProfileUUID = regexp.MustCompile(`^[!-~]{1,255}$`)

type mdmLocalAdminEntry struct {
	name              FoundationEventName
	actor             uuid.UUID
	enrolment         uuid.UUID
	credential        uuid.UUID
	command           uuid.UUID
	serverID          string
	profileUUID       string
	primaryAccount    string
	adminHidden       bool
	rotationDays      int
	operation         string
	automaticReason   string
	outcome           string
	credentialState   string
	generationCurrent bool
	reasonCode        string
	at                time.Time
}

func (mdmLocalAdminEntry) auditEntry() {}

// NewMDMLocalAdminPolicySaved records an Owner saving one ADE profile's
// managed administrator policy, by profile and closed choices only.
func NewMDMLocalAdminPolicySaved(actor uuid.UUID, serverID, profileUUID, primaryAccount string, adminHidden bool, rotationDays int, at time.Time) (Entry, error) {
	return newMDMLocalAdminEntry(mdmLocalAdminEntry{name: MDMLocalAdminPolicySaved, actor: actor, serverID: serverID, profileUUID: profileUUID, primaryAccount: primaryAccount, adminHidden: adminHidden, rotationDays: rotationDays, at: at})
}

// NewMDMLocalAdminCreationQueued records the server queueing the
// AccountConfiguration that creates the managed administrator.
func NewMDMLocalAdminCreationQueued(actor ServerActor, enrolment, credential, command uuid.UUID, at time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	return newMDMLocalAdminEntry(mdmLocalAdminEntry{name: MDMLocalAdminCredentialRequested, enrolment: enrolment, credential: credential, command: command, operation: "create", at: at})
}

// NewMDMLocalAdminRotationRequested records the authenticated actor and the
// command the request queued.
func NewMDMLocalAdminRotationRequested(actor, enrolment, credential, command uuid.UUID, at time.Time) (Entry, error) {
	return newMDMLocalAdminEntry(mdmLocalAdminEntry{name: MDMLocalAdminCredentialRequested, actor: actor, enrolment: enrolment, credential: credential, command: command, operation: "rotate", at: at})
}

// NewMDMLocalAdminAutomaticRotation records why the server queued a rotation.
func NewMDMLocalAdminAutomaticRotation(actor ServerActor, enrolment, credential, command uuid.UUID, reason string, at time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok || !recoveryLockOneOf(reason, LocalAdminAfterReveal, LocalAdminMaximumAge) {
		return nil, errors.New("invalid managed administrator automatic rotation audit")
	}
	return newMDMLocalAdminEntry(mdmLocalAdminEntry{name: MDMLocalAdminCredentialRequested, enrolment: enrolment, credential: credential, command: command, operation: "rotate", automaticReason: reason, at: at})
}

// NewMDMLocalAdminCredentialResolved records the device's answer, or its
// absence, settling one custody version.
func NewMDMLocalAdminCredentialResolved(actor ServerActor, enrolment, credential uuid.UUID, operation, outcome string, at time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	return newMDMLocalAdminEntry(mdmLocalAdminEntry{name: MDMLocalAdminCredentialResolved, enrolment: enrolment, credential: credential, operation: operation, outcome: outcome, at: at})
}

// NewMDMLocalAdminPasswordRevealed records the authenticated actor, custody
// version, state, generation currentness and closed reason code.
func NewMDMLocalAdminPasswordRevealed(actor, enrolment, credential uuid.UUID, credentialState string, generationCurrent bool, reasonCode string, at time.Time) (Entry, error) {
	return newMDMLocalAdminEntry(mdmLocalAdminEntry{name: MDMLocalAdminPasswordRevealed, actor: actor, enrolment: enrolment, credential: credential, credentialState: credentialState, generationCurrent: generationCurrent, reasonCode: reasonCode, at: at})
}

func newMDMLocalAdminEntry(e mdmLocalAdminEntry) (Entry, error) {
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e mdmLocalAdminEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("invalid MDM local administrator audit")
	if !validAuditOccurredAt(e.at) {
		return postgresAuditRecord{}, invalid
	}
	var data any
	var actor, subject pgtype.UUID
	if e.actor != uuid.Nil {
		actor = pgtype.UUID{Bytes: e.actor, Valid: true}
	}
	if e.enrolment != uuid.Nil {
		subject = pgtype.UUID{Bytes: e.enrolment, Valid: true}
	}
	switch e.name {
	case MDMLocalAdminPolicySaved:
		if e.actor == uuid.Nil || e.enrolment != uuid.Nil || !localAdminProfileUUID.MatchString(e.serverID) || !localAdminProfileUUID.MatchString(e.profileUUID) || !recoveryLockOneOf(e.primaryAccount, "standard", "administrator") || e.rotationDays < 1 || e.rotationDays > 365 {
			return postgresAuditRecord{}, invalid
		}
		data = struct {
			SchemaVersion        int    `json:"schemaVersion"`
			ServerID             string `json:"serverId"`
			ProfileUUID          string `json:"profileUuid"`
			PrimaryAccount       string `json:"primaryAccount"`
			AdminHidden          bool   `json:"adminHidden"`
			RotationIntervalDays int    `json:"rotationIntervalDays"`
		}{1, e.serverID, e.profileUUID, e.primaryAccount, e.adminHidden, e.rotationDays}
	case MDMLocalAdminCredentialRequested:
		if e.enrolment == uuid.Nil || e.credential == uuid.Nil || e.command == uuid.Nil {
			return postgresAuditRecord{}, invalid
		}
		creation := e.operation == "create" && e.actor == uuid.Nil && e.automaticReason == ""
		manual := e.operation == "rotate" && e.actor != uuid.Nil && e.automaticReason == ""
		automatic := e.operation == "rotate" && e.actor == uuid.Nil && recoveryLockOneOf(e.automaticReason, LocalAdminAfterReveal, LocalAdminMaximumAge)
		if !creation && !manual && !automatic {
			return postgresAuditRecord{}, invalid
		}
		data = struct {
			SchemaVersion   int    `json:"schemaVersion"`
			CredentialID    string `json:"credentialId"`
			Operation       string `json:"operation"`
			CommandUUID     string `json:"commandUuid"`
			AutomaticReason string `json:"automaticReason,omitempty"`
		}{1, e.credential.String(), e.operation, e.command.String(), e.automaticReason}
	case MDMLocalAdminCredentialResolved:
		if e.actor != uuid.Nil || e.enrolment == uuid.Nil || e.credential == uuid.Nil || !recoveryLockOneOf(e.operation, "create", "rotate") || !recoveryLockOneOf(e.outcome, "current", "failed", "uncertain") {
			return postgresAuditRecord{}, invalid
		}
		data = struct {
			SchemaVersion int    `json:"schemaVersion"`
			CredentialID  string `json:"credentialId"`
			Operation     string `json:"operation"`
			Outcome       string `json:"outcome"`
		}{1, e.credential.String(), e.operation, e.outcome}
	case MDMLocalAdminPasswordRevealed:
		if e.actor == uuid.Nil || e.enrolment == uuid.Nil || e.credential == uuid.Nil || !recoveryLockOneOf(e.credentialState, "pending", "current", "uncertain", "superseded") || !ValidMDMSecretRevealReason(e.reasonCode) {
			return postgresAuditRecord{}, invalid
		}
		// The existing SQL constraint fixes the v1 stepUp label. It is not
		// a claim about the current actor's role or authentication method.
		data = struct {
			SchemaVersion     int    `json:"schemaVersion"`
			CredentialID      string `json:"credentialId"`
			CredentialState   string `json:"credentialState"`
			GenerationCurrent bool   `json:"generationCurrent"`
			ReasonCode        string `json:"reasonCode"`
			StepUp            string `json:"stepUp"`
		}{1, e.credential.String(), e.credentialState, e.generationCurrent, e.reasonCode, MDMRecoveryLockRevealStepUp}
	default:
		return postgresAuditRecord{}, invalid
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(e.name), actor: actor, subject: subject, occurredAt: e.at, data: encoded}, nil
}
