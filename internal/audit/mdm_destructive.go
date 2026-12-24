package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMDestructiveCommandRequested records one queued Lock, Erase or
// ClearPasscode (device.destructive, which Owners, Admins and custom roles
// can hold).
const MDMDestructiveCommandRequested FoundationEventName = "mdm.destructive-command.requested"

// Closed option values for MDMDestructiveOptions.
const (
	DestructiveNotApplicable          = "not-applicable"
	DestructiveDoNotObliterate        = "DoNotObliterate"
	DestructiveReturnToServiceAbsent  = "not-requested"
	DestructiveReturnToServiceADE     = "ade"
	DestructiveReturnToServiceProfile = "profile"
	DestructiveUnlockTokenFromEscrow  = "escrow"
	DestructivePlatformMacOS          = "macOS"
	DestructivePlatformIOS            = "iOS"
	DestructiveCommandDeviceLock      = "DeviceLock"
	DestructiveCommandEraseDevice     = "EraseDevice"
	DestructiveCommandClearPasscode   = "ClearPasscode"
	errInvalidMDMDestructiveAuditText = "invalid MDM destructive command audit"
)

// DestructiveSessionKind describes the persisted session authority, not a
// claim about a particular credential kind (such as a passkey).
type DestructiveSessionKind string

const (
	DestructiveSessionCredential DestructiveSessionKind = "credential"
	DestructiveSessionOIDC       DestructiveSessionKind = "oidc"
	DestructiveAgentCredential   DestructiveSessionKind = "agent-credential" //nolint:gosec // Stable audit vocabulary, not bearer material.
)

// MDMDestructiveOptions is the complete, closed audit record of a destructive
// command's server-selected options: booleans and enums only. It never holds
// Lock text, a PIN, an UnlockToken or any Return to Service material.
type MDMDestructiveOptions struct {
	SessionKind            DestructiveSessionKind
	Platform               string
	Command                string
	MessageIncluded        bool
	PhoneNumberIncluded    bool
	PINIncluded            bool
	PreserveDataPlan       bool
	DisallowProximitySetup bool
	ObliterationBehavior   string
	ReturnToService        string
	UnlockTokenSource      string
}

type mdmDestructiveEntry struct {
	actor, enrolment, command uuid.UUID
	options                   MDMDestructiveOptions
	at                        time.Time
}

func (mdmDestructiveEntry) auditEntry() {}

// NewMDMDestructiveCommandRequested records identifiers and the closed option
// record only. Every combination the server cannot produce is refused.
func NewMDMDestructiveCommandRequested(actor, enrolment, command uuid.UUID, options MDMDestructiveOptions, at time.Time) (Entry, error) {
	e := mdmDestructiveEntry{actor, enrolment, command, options, at}
	if !validMDMDestructive(e) {
		return nil, errors.New(errInvalidMDMDestructiveAuditText)
	}
	return e, nil
}

func validMDMDestructive(e mdmDestructiveEntry) bool {
	if e.actor == uuid.Nil || e.enrolment == uuid.Nil || e.command == uuid.Nil || !validAuditOccurredAt(e.at) {
		return false
	}
	o := e.options
	if o.SessionKind != DestructiveSessionCredential && o.SessionKind != DestructiveSessionOIDC && o.SessionKind != DestructiveAgentCredential {
		return false
	}
	lock, erase, clearPasscode := o.Command == DestructiveCommandDeviceLock, o.Command == DestructiveCommandEraseDevice, o.Command == DestructiveCommandClearPasscode
	if !lock && !erase && !clearPasscode {
		return false
	}
	if !lock && (o.MessageIncluded || o.PhoneNumberIncluded || o.PINIncluded) {
		return false
	}
	switch o.Platform {
	case DestructivePlatformMacOS:
		// macOS: Lock always carries a PIN; Erase always DoNotObliterate; no
		// iOS-only option and no ClearPasscode.
		return !clearPasscode && lock == o.PINIncluded && !o.PreserveDataPlan && !o.DisallowProximitySetup &&
			o.ObliterationBehavior == map[bool]string{true: DestructiveDoNotObliterate, false: DestructiveNotApplicable}[erase] &&
			o.ReturnToService == DestructiveNotApplicable && o.UnlockTokenSource == DestructiveNotApplicable
	case DestructivePlatformIOS:
		rtsOK := !erase && o.ReturnToService == DestructiveNotApplicable ||
			erase && (o.ReturnToService == DestructiveReturnToServiceAbsent || o.ReturnToService == DestructiveReturnToServiceADE || o.ReturnToService == DestructiveReturnToServiceProfile)
		return !o.PINIncluded && o.ObliterationBehavior == DestructiveNotApplicable &&
			(erase || !o.PreserveDataPlan && !o.DisallowProximitySetup) && rtsOK &&
			o.UnlockTokenSource == map[bool]string{true: DestructiveUnlockTokenFromEscrow, false: DestructiveNotApplicable}[clearPasscode]
	default:
		return false
	}
}

func postgresMDMDestructive(e mdmDestructiveEntry) (postgresAuditRecord, error) {
	if !validMDMDestructive(e) {
		return postgresAuditRecord{}, errors.New(errInvalidMDMDestructiveAuditText)
	}
	o := e.options
	data, err := json.Marshal(struct {
		SchemaVersion          int                    `json:"schemaVersion"`
		SessionKind            DestructiveSessionKind `json:"sessionKind"`
		CommandUUID            string                 `json:"commandUuid"`
		Command                string                 `json:"command"`
		Platform               string                 `json:"platform"`
		MessageIncluded        bool                   `json:"messageIncluded"`
		PhoneNumberIncluded    bool                   `json:"phoneNumberIncluded"`
		PINIncluded            bool                   `json:"pinIncluded"`
		PreserveDataPlan       bool                   `json:"preserveDataPlan"`
		DisallowProximitySetup bool                   `json:"disallowProximitySetup"`
		ObliterationBehavior   string                 `json:"obliterationBehavior"`
		ReturnToService        string                 `json:"returnToService"`
		UnlockTokenSource      string                 `json:"unlockTokenSource"`
	}{2, o.SessionKind, e.command.String(), o.Command, o.Platform, o.MessageIncluded, o.PhoneNumberIncluded, o.PINIncluded, o.PreserveDataPlan, o.DisallowProximitySetup, o.ObliterationBehavior, o.ReturnToService, o.UnlockTokenSource})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMDestructiveCommandRequested), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: data}, nil
}
