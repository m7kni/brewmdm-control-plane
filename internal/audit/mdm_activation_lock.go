package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Activation Lock bypass-code custody (BMC-0135.07). No event carries the
// bypass code, a digest of it or any fragment of it.
const (
	MDMActivationLockBypassEscrowed FoundationEventName = "mdm.activation-lock.bypass-code-escrowed" //nolint:gosec // Stable event name.
	MDMActivationLockBypassMissed   FoundationEventName = "mdm.activation-lock.bypass-code-missed"   //nolint:gosec // Stable event name.
	MDMActivationLockBypassRevealed FoundationEventName = "mdm.activation-lock.bypass-code-revealed" //nolint:gosec // Stable event name.
	MDMActivationLockPolicyRequest  FoundationEventName = "mdm.activation-lock.policy-requested"
	// MDMActivationLockBypassBaseline summarises, by count only, devices first
	// seen already past their retrieval window. It names no device: an existing
	// fleet is baselined without a per-device alarm flood.
	MDMActivationLockBypassBaseline FoundationEventName = "mdm.activation-lock.bypass-code-baseline" //nolint:gosec // Stable event name.
)

type mdmActivationLockEntry struct {
	serverSource     bool
	attempt          MDMActivationLockAttempt
	name             FoundationEventName
	actor            uuid.UUID
	enrolment        uuid.UUID
	command          uuid.UUID
	escrow           uuid.UUID
	escrowGeneration uuid.NullUUID
	escrowCurrent    bool
	platform         string
	windowEndsAt     time.Time
	allowedSupervise bool
	reasonCode       string
	stepUp           string
	count            int
	at               time.Time
}

// MDMSecretRevealReasonCodes is the closed reveal reason vocabulary shared
// with FileVault reveal bindings; free text is never accepted.
var MDMSecretRevealReasonCodes = []string{"user_locked_out", "device_recovery", "security_investigation", "other"}

// The step-up that authorised a reveal. PerRevealAssertion is a passkey
// assertion over a challenge bound to that one reveal. Window is the session's
// shared step-up window (elevated access, #1550): one earlier step-up covers
// every reveal made inside it.
const (
	MDMSecretRevealStepUpPerRevealAssertion = "per-reveal-assertion" //nolint:gosec // Stable audit vocabulary.
	MDMSecretRevealStepUpWindow             = "step-up-window"       //nolint:gosec // Stable audit vocabulary.
	MDMSecretRevealAgentCredential          = "agent-credential"     //nolint:gosec // Stable audit vocabulary.
)

func validMDMSecretRevealStepUp(stepUp string) bool {
	return stepUp == MDMSecretRevealStepUpPerRevealAssertion || stepUp == MDMSecretRevealStepUpWindow || stepUp == MDMSecretRevealAgentCredential
}

// ValidMDMSecretRevealReason admits only the closed reveal reason vocabulary.
func ValidMDMSecretRevealReason(reason string) bool {
	for _, code := range MDMSecretRevealReasonCodes {
		if reason == code {
			return true
		}
	}
	return false
}

func (mdmActivationLockEntry) auditEntry() {}

// NewMDMActivationLockBypassEscrowed records that the server sealed a bypass
// code returned by the named command. The code itself never enters audit.
func NewMDMActivationLockBypassEscrowed(actor ServerActor, enrolment, command uuid.UUID, at time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	return newMDMActivationLockEntry(mdmActivationLockEntry{name: MDMActivationLockBypassEscrowed, enrolment: enrolment, command: command, at: at})
}

// NewMDMActivationLockBypassMissed is the once-per-window alarm: no bypass
// code was escrowed before the retrieval window ended.
func NewMDMActivationLockBypassMissed(actor ServerActor, enrolment uuid.UUID, platform string, windowEndsAt, at time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	return newMDMActivationLockEntry(mdmActivationLockEntry{name: MDMActivationLockBypassMissed, enrolment: enrolment, platform: platform, windowEndsAt: windowEndsAt, at: at})
}

// NewMDMActivationLockBypassBaseline records how many devices one sweep pass
// first saw already past their retrieval window. It carries no subject.
func NewMDMActivationLockBypassBaseline(actor ServerActor, count int, at time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	e := mdmActivationLockEntry{name: MDMActivationLockBypassBaseline, count: count, at: at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

// NewMDMActivationLockBypassRevealed records one Owner or Admin reveal by escrow record,
// the Authenticate generation that code came from and whether that is still
// the device's current generation, its closed reason code and the step-up
// that authorised it. A later fetch replaces the escrow row, so the
// generation is what ties a reveal of an earlier code to that code.
func NewMDMActivationLockBypassRevealed(actor, enrolment, escrow uuid.UUID, escrowGeneration uuid.NullUUID, escrowCurrent bool, reasonCode, stepUp string, at time.Time) (Entry, error) {
	return newMDMActivationLockEntry(mdmActivationLockEntry{name: MDMActivationLockBypassRevealed, actor: actor, enrolment: enrolment, escrow: escrow, escrowGeneration: escrowGeneration, escrowCurrent: escrowCurrent, reasonCode: reasonCode, stepUp: stepUp, at: at})
}

// NewMDMActivationLockPolicyRequested records a queued MDMOptions change.
func NewMDMActivationLockPolicyRequested(actor, enrolment, command uuid.UUID, allowedWhileSupervised bool, at time.Time) (Entry, error) {
	return newMDMActivationLockEntry(mdmActivationLockEntry{name: MDMActivationLockPolicyRequest, actor: actor, enrolment: enrolment, command: command, allowedSupervise: allowedWhileSupervised, at: at})
}

func newMDMActivationLockEntry(e mdmActivationLockEntry) (Entry, error) {
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e mdmActivationLockEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("invalid MDM Activation Lock audit")
	if e.name == MDMActivationLockBypassBaseline {
		if e.actor != uuid.Nil || e.enrolment != uuid.Nil || e.count < 1 || e.count > 999_999_999 || !validAuditOccurredAt(e.at) {
			return postgresAuditRecord{}, invalid
		}
		encoded, err := json.Marshal(struct {
			SchemaVersion int `json:"schemaVersion"`
			Count         int `json:"count"`
		}{1, e.count})
		if err != nil {
			return postgresAuditRecord{}, err
		}
		return postgresAuditRecord{eventType: string(e.name), occurredAt: e.at, data: encoded}, nil
	}
	if e.enrolment == uuid.Nil || !validAuditOccurredAt(e.at) {
		return postgresAuditRecord{}, invalid
	}
	var data any
	var actor pgtype.UUID
	switch e.name {
	case MDMActivationLockServerCodeAdmitted, MDMActivationLockServerCodeSettled:
		var ok bool
		data, ok = e.attempt.payload(e.name, e.actor)
		if !ok {
			return postgresAuditRecord{}, invalid
		}
		actor = pgtype.UUID{Bytes: e.actor, Valid: e.actor != uuid.Nil}
	case MDMActivationLockBypassEscrowed:
		if e.actor != uuid.Nil || e.command == uuid.Nil {
			return postgresAuditRecord{}, invalid
		}
		data = struct {
			SchemaVersion int    `json:"schemaVersion"`
			CommandUUID   string `json:"commandUuid"`
		}{1, e.command.String()}
	case MDMActivationLockBypassMissed:
		if e.actor != uuid.Nil || (e.platform != "ios" && e.platform != "macos") || !validAuditOccurredAt(e.windowEndsAt) {
			return postgresAuditRecord{}, invalid
		}
		data = struct {
			SchemaVersion int    `json:"schemaVersion"`
			Platform      string `json:"platform"`
			WindowEndsAt  string `json:"windowEndsAt"`
		}{1, e.platform, e.windowEndsAt.UTC().Format(time.RFC3339Nano)}
	case MDMActivationLockBypassRevealed:
		if e.actor == uuid.Nil || e.escrow == uuid.Nil || !ValidMDMSecretRevealReason(e.reasonCode) || !validMDMSecretRevealStepUp(e.stepUp) ||
			(e.escrowGeneration.Valid && e.escrowGeneration.UUID == uuid.Nil) {
			return postgresAuditRecord{}, invalid
		}
		actor = pgtype.UUID{Bytes: e.actor, Valid: true}
		var source string
		if e.serverSource {
			source = "server"
		}
		var generation *string
		if e.escrowGeneration.Valid {
			value := e.escrowGeneration.UUID.String()
			generation = &value
		}
		data = struct {
			SchemaVersion    int     `json:"schemaVersion"`
			EscrowID         string  `json:"escrowId"`
			EscrowGeneration *string `json:"escrowGeneration"`
			EscrowCurrent    bool    `json:"escrowCurrent"`
			ReasonCode       string  `json:"reasonCode"`
			StepUp           string  `json:"stepUp"`
			EscrowSource     string  `json:"escrowSource,omitempty"`
		}{1, e.escrow.String(), generation, e.escrowCurrent, e.reasonCode, e.stepUp, source}
	case MDMActivationLockPolicyRequest:
		if e.actor == uuid.Nil || e.command == uuid.Nil {
			return postgresAuditRecord{}, invalid
		}
		actor = pgtype.UUID{Bytes: e.actor, Valid: true}
		data = struct {
			SchemaVersion          int    `json:"schemaVersion"`
			CommandUUID            string `json:"commandUuid"`
			AllowedWhileSupervised bool   `json:"allowedWhileSupervised"`
		}{1, e.command.String(), e.allowedSupervise}
	default:
		return postgresAuditRecord{}, invalid
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(e.name), actor: actor, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: encoded}, nil
}

// NewMDMActivationLockServerReveal records the separate immutable server escrow.
func NewMDMActivationLockServerReveal(actor, enrolment, id, generation uuid.UUID, current bool, reason, stepUp string, at time.Time) (Entry, error) {
	return newMDMActivationLockEntry(mdmActivationLockEntry{name: MDMActivationLockBypassRevealed, actor: actor, enrolment: enrolment, escrow: id, escrowGeneration: uuid.NullUUID{UUID: generation, Valid: true}, escrowCurrent: current, reasonCode: reason, stepUp: stepUp, at: at, serverSource: true})
}

const (
	MDMActivationLockServerCodeAdmitted FoundationEventName = "mdm.activation-lock.server-code-admitted"
	MDMActivationLockServerCodeSettled  FoundationEventName = "mdm.activation-lock.server-code-settled"
)

// MDMActivationLockAttempt identifies an admission or a settlement. Neither
// event accepts provider text, a serial, a bypass code or an escrow key.
//
// SettingRevision is set for a request the enrolment setting authorised. Such a
// request has no actor: it names the setting's revision, and the setting's own
// history names the person who saved it.
type MDMActivationLockAttempt struct {
	Code, Confirmation, Previous, Credential, Session, Agent, Use uuid.UUID
	Outcome, Response, Cause                                      string
	SettingRevision                                               int64
}

// Entry validates the event before it can reach the appender.
func (a MDMActivationLockAttempt) Entry(name FoundationEventName, actor, enrolment uuid.UUID, at time.Time) (Entry, error) {
	if name != MDMActivationLockServerCodeAdmitted && name != MDMActivationLockServerCodeSettled {
		return nil, errors.New("invalid Activation Lock attempt event")
	}
	return newMDMActivationLockEntry(mdmActivationLockEntry{name: name, actor: actor, enrolment: enrolment, attempt: a, at: at})
}

func (a MDMActivationLockAttempt) payload(name FoundationEventName, actor uuid.UUID) (map[string]any, bool) {
	if a.Code == uuid.Nil || a.Confirmation == uuid.Nil {
		return nil, false
	}
	data := map[string]any{"schemaVersion": 1, "serverCodeId": a.Code, "confirmationId": a.Confirmation}
	setting := a.SettingRevision > 0
	if a.SettingRevision < 0 || setting && a.Cause == "interrupted" {
		return nil, false
	}
	if setting {
		data["settingRevision"] = a.SettingRevision
	}
	// Exactly one authority: a person or agent credential, or the setting.
	attributed := setting == (actor == uuid.Nil)
	if name == MDMActivationLockServerCodeAdmitted {
		if !attributed || a.Credential == uuid.Nil || a.Previous == a.Confirmation {
			return nil, false
		}
		data["adeCredentialVersion"] = a.Credential
		data["lostMessageIncluded"] = false
		data["previousConfirmationId"] = uuid.NullUUID{UUID: a.Previous, Valid: a.Previous != uuid.Nil}
		switch {
		case setting:
			return data, a.Previous == uuid.Nil && a.Session == uuid.Nil && a.Agent == uuid.Nil && a.Use == uuid.Nil
		case a.Session != uuid.Nil && a.Agent == uuid.Nil && a.Use == uuid.Nil:
			data["sessionId"] = a.Session
		case a.Session == uuid.Nil && a.Agent != uuid.Nil && a.Use != uuid.Nil:
			data["agentCredentialId"] = a.Agent
			data["agentUseId"] = a.Use
		default:
			return nil, false
		}
		return data, true
	}
	data["outcome"] = a.Outcome
	data["responseStatus"], data["cause"] = nil, nil
	if a.Outcome == "unknown" {
		switch a.Cause {
		case "upstream", "credential", "guard-denied", "not-sent", "invalid-response", "cancelled", "interrupted":
			data["cause"] = a.Cause
			if a.Cause == "interrupted" {
				return data, a.Response == "" && actor == uuid.Nil
			}
			return data, a.Response == "" && attributed
		}
		return nil, false
	}
	if !attributed || a.Cause != "" {
		return nil, false
	}
	data["responseStatus"] = a.Response
	switch a.Response {
	case "SUCCESS":
		return data, a.Outcome == "enabled"
	case "NOT_ACCESSIBLE", "ORG_NOT_SUPPORTED", "DEVICE_NOT_SUPPORTED", "DEVICE_ALREADY_LOCKED", "FAILED":
		return data, a.Outcome == "refused"
	}
	return nil, false
}
