package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Recovery Lock credential custody (BMC-0206.05). No event carries a
// password, a digest of one or any fragment of one: only the custody version
// id, the operation, the command UUID and closed outcome vocabulary.
const (
	MDMRecoveryLockChangeRequested  FoundationEventName = "mdm.recovery-lock.change-requested"
	MDMRecoveryLockChangeResolved   FoundationEventName = "mdm.recovery-lock.change-resolved"
	MDMRecoveryLockPasswordRevealed FoundationEventName = "mdm.recovery-lock.password-revealed" //nolint:gosec // Stable event name.
)

// MDMRecoveryLockRevealStepUp names the authority that allowed a Recovery
// Lock reveal: a fresh session minted by the native Owner credential.
const MDMRecoveryLockRevealStepUp = "fresh-native-owner"

type mdmRecoveryLockEntry struct {
	name              FoundationEventName
	actor             uuid.UUID
	enrolment         uuid.UUID
	credential        uuid.UUID
	command           uuid.UUID
	operation         string
	outcome           string
	credentialState   string
	generationCurrent bool
	reasonCode        string
	at                time.Time
}

func (mdmRecoveryLockEntry) auditEntry() {}

// NewMDMRecoveryLockChangeRequested records an Owner request to set, rotate,
// clear, re-verify or adopt one custody version, by the command it queued.
func NewMDMRecoveryLockChangeRequested(actor, enrolment, credential, command uuid.UUID, operation string, at time.Time) (Entry, error) {
	return newMDMRecoveryLockEntry(mdmRecoveryLockEntry{name: MDMRecoveryLockChangeRequested, actor: actor, enrolment: enrolment, credential: credential, command: command, operation: operation, at: at})
}

// NewMDMRecoveryLockChangeResolved records the device's answer settling one
// custody version: current, cleared, failed or uncertain, or superseded for a
// cleared password once the device reports the lock off.
func NewMDMRecoveryLockChangeResolved(actor ServerActor, enrolment, credential uuid.UUID, operation, outcome string, at time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	return newMDMRecoveryLockEntry(mdmRecoveryLockEntry{name: MDMRecoveryLockChangeResolved, enrolment: enrolment, credential: credential, operation: operation, outcome: outcome, at: at})
}

// NewMDMRecoveryLockPasswordRevealed records one Owner reveal by custody
// version, its state, whether it belongs to the device's current Authenticate
// generation and the closed reason code.
func NewMDMRecoveryLockPasswordRevealed(actor, enrolment, credential uuid.UUID, credentialState string, generationCurrent bool, reasonCode string, at time.Time) (Entry, error) {
	return newMDMRecoveryLockEntry(mdmRecoveryLockEntry{name: MDMRecoveryLockPasswordRevealed, actor: actor, enrolment: enrolment, credential: credential, credentialState: credentialState, generationCurrent: generationCurrent, reasonCode: reasonCode, at: at})
}

func newMDMRecoveryLockEntry(e mdmRecoveryLockEntry) (Entry, error) {
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func recoveryLockOneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func (e mdmRecoveryLockEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("invalid MDM Recovery Lock audit")
	if e.enrolment == uuid.Nil || e.credential == uuid.Nil || !validAuditOccurredAt(e.at) {
		return postgresAuditRecord{}, invalid
	}
	var data any
	var actor pgtype.UUID
	switch e.name {
	case MDMRecoveryLockChangeRequested:
		if e.actor == uuid.Nil || e.command == uuid.Nil || !recoveryLockOneOf(e.operation, "set", "rotate", "clear", "verify", "adopt") {
			return postgresAuditRecord{}, invalid
		}
		actor = pgtype.UUID{Bytes: e.actor, Valid: true}
		data = struct {
			SchemaVersion int    `json:"schemaVersion"`
			CredentialID  string `json:"credentialId"`
			Operation     string `json:"operation"`
			CommandUUID   string `json:"commandUuid"`
		}{1, e.credential.String(), e.operation, e.command.String()}
	case MDMRecoveryLockChangeResolved:
		if e.actor != uuid.Nil || !recoveryLockOneOf(e.operation, "set", "rotate", "clear", "adopt") || !recoveryLockOneOf(e.outcome, "current", "cleared", "failed", "uncertain", "superseded") {
			return postgresAuditRecord{}, invalid
		}
		data = struct {
			SchemaVersion int    `json:"schemaVersion"`
			CredentialID  string `json:"credentialId"`
			Operation     string `json:"operation"`
			Outcome       string `json:"outcome"`
		}{1, e.credential.String(), e.operation, e.outcome}
	case MDMRecoveryLockPasswordRevealed:
		if e.actor == uuid.Nil || !recoveryLockOneOf(e.credentialState, "pending", "verifying", "current", "uncertain", "retiring") || !ValidMDMSecretRevealReason(e.reasonCode) {
			return postgresAuditRecord{}, invalid
		}
		actor = pgtype.UUID{Bytes: e.actor, Valid: true}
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
	return postgresAuditRecord{eventType: string(e.name), actor: actor, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: encoded}, nil
}
