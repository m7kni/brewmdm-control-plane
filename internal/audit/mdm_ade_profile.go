package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Automated Device Enrolment profile changes from the console (#1700). The
// events name the change, its kind, the device counts and the closed outcome
// vocabulary only: never a credential, token, serial, profile content or
// provider text.
const (
	MDMADEProfileChangeRequested FoundationEventName = "mdm.ade-profile.change-requested"
	MDMADEProfileChangeResolved  FoundationEventName = "mdm.ade-profile.change-resolved"
)

type mdmADEProfileChangeEntry struct {
	name          FoundationEventName
	actor         uuid.UUID
	change        uuid.UUID
	kind          string
	deviceCount   int
	assignedCount int
	outcome       string
	cause         string
	at            time.Time
}

func (mdmADEProfileChangeEntry) auditEntry() {}

// NewMDMADEProfileChangeRequested records a change before any call to Apple.
func NewMDMADEProfileChangeRequested(actor, change uuid.UUID, kind string, deviceCount int, at time.Time) (Entry, error) {
	e := mdmADEProfileChangeEntry{name: MDMADEProfileChangeRequested, actor: actor, change: change, kind: kind, deviceCount: deviceCount, at: at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

// NewMDMADEProfileChangeResolved records the change's one resolution. A
// completed change has no cause, a partial one may, and the others always do.
func NewMDMADEProfileChangeResolved(actor, change uuid.UUID, kind string, deviceCount, assignedCount int, outcome, cause string, at time.Time) (Entry, error) {
	e := mdmADEProfileChangeEntry{name: MDMADEProfileChangeResolved, actor: actor, change: change, kind: kind, deviceCount: deviceCount, assignedCount: assignedCount, outcome: outcome, cause: cause, at: at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

// NewMDMADEProfileDefaultChanged records the administrator's platform setting.
func NewMDMADEProfileDefaultChanged(actor, change uuid.UUID, platform string, set bool, at time.Time) (Entry, error) {
	e := mdmADEProfileDefaultEntry{actor: actor, change: change, platform: platform, set: set, at: at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

type mdmADEProfileDefaultEntry struct {
	actor, change uuid.UUID
	platform      string
	set           bool
	at            time.Time
}

func (mdmADEProfileDefaultEntry) auditEntry() {}

func (e mdmADEProfileDefaultEntry) record() (postgresAuditRecord, error) {
	if e.actor == uuid.Nil || e.change == uuid.Nil || !validAuditOccurredAt(e.at) ||
		e.platform != "macos" && e.platform != "ios" && e.platform != "ipados" {
		return postgresAuditRecord{}, errors.New("invalid MDM ADE profile default audit")
	}
	kind := "default-clear"
	if e.set {
		kind = "default-set"
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		Kind          string `json:"kind"`
		Platform      string `json:"platform"`
	}{1, kind, e.platform})
	return postgresAuditRecord{
		eventType: string(MDMADEProfileChangeResolved), actor: pgtype.UUID{Bytes: e.actor, Valid: true},
		subject: pgtype.UUID{Bytes: e.change, Valid: true}, occurredAt: e.at, data: data,
	}, err
}

func validADEProfileChangeCause(cause string) bool {
	switch cause {
	case "authority-lost", "account-changed", "credential", "terms-not-signed", "sync-failed", "invalid", "device-unavailable", "rejected", "no-device-accepted", "upstream", "invalid-response", "cancelled", "storage", "interrupted":
		return true
	}
	return false
}

func (e mdmADEProfileChangeEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("invalid MDM ADE profile change audit")
	if (e.actor == uuid.Nil) != (e.kind == "default-assign") || e.change == uuid.Nil || !validAuditOccurredAt(e.at) || e.kind != "define" && e.kind != "assign" && e.kind != "default-assign" ||
		e.deviceCount < 0 || e.assignedCount < 0 || e.assignedCount > e.deviceCount || (e.kind == "define") != (e.deviceCount == 0) {
		return postgresAuditRecord{}, invalid
	}
	var data []byte
	var err error
	switch e.name {
	case MDMADEProfileChangeRequested:
		if e.assignedCount != 0 || e.outcome != "" || e.cause != "" {
			return postgresAuditRecord{}, invalid
		}
		data, err = json.Marshal(struct {
			SchemaVersion int    `json:"schemaVersion"`
			Kind          string `json:"kind"`
			DeviceCount   int    `json:"deviceCount"`
		}{1, e.kind, e.deviceCount})
	case MDMADEProfileChangeResolved:
		valid := false
		switch e.outcome {
		case "completed":
			valid = e.cause == "" && e.assignedCount == e.deviceCount
		case "partial":
			valid = (e.cause == "" || validADEProfileChangeCause(e.cause)) && e.assignedCount > 0 && e.assignedCount < e.deviceCount
		case "refused", "unknown":
			valid = validADEProfileChangeCause(e.cause) && e.assignedCount == 0
		}
		if !valid {
			return postgresAuditRecord{}, invalid
		}
		var cause *string
		if e.cause != "" {
			cause = &e.cause
		}
		data, err = json.Marshal(struct {
			SchemaVersion int     `json:"schemaVersion"`
			Kind          string  `json:"kind"`
			DeviceCount   int     `json:"deviceCount"`
			AssignedCount int     `json:"assignedCount"`
			Outcome       string  `json:"outcome"`
			Cause         *string `json:"cause"`
		}{1, e.kind, e.deviceCount, e.assignedCount, e.outcome, cause})
	default:
		return postgresAuditRecord{}, invalid
	}
	if err != nil {
		return postgresAuditRecord{}, invalid
	}
	return postgresAuditRecord{
		eventType: string(e.name), actor: pgtype.UUID{Bytes: e.actor, Valid: e.actor != uuid.Nil},
		subject: pgtype.UUID{Bytes: e.change, Valid: true}, occurredAt: e.at, data: data,
	}, nil
}
