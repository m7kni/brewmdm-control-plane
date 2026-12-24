package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMAccountDrivenAuthenticated FoundationEventName = "mdm.account-driven.authenticated"
	MDMAccountDrivenProfileIssued FoundationEventName = "mdm.account-driven.profile-issued"
	MDMAccountDrivenRefused       FoundationEventName = "mdm.account-driven.refused"
)

type accountDrivenEntry struct {
	event           FoundationEventName
	actor, ceremony uuid.UUID
	mode            string
	stage, reason   string
}

func (accountDrivenEntry) auditEntry() {}

// AccountDrivenAuthenticated records the confirmation of the linked employee
// identity for a single account-driven enrolment ceremony.
func AccountDrivenAuthenticated(actor, ceremony uuid.UUID, mode string) Entry {
	return accountDrivenEntry{event: MDMAccountDrivenAuthenticated, actor: actor, ceremony: ceremony, mode: mode}
}

// AccountDrivenProfileIssued records the issued profile with the ceremony
// and confirmed employee identity.
func AccountDrivenProfileIssued(actor, ceremony uuid.UUID, mode string) Entry {
	return accountDrivenEntry{event: MDMAccountDrivenProfileIssued, actor: actor, ceremony: ceremony, mode: mode}
}

// AccountDrivenRefused records a closed reason for the stage that refused
// the request. The actor may be zero when identity has yet to be verified.
func AccountDrivenRefused(actor uuid.UUID, stage, reason string) Entry {
	return accountDrivenEntry{event: MDMAccountDrivenRefused, actor: actor, stage: stage, reason: reason}
}

func (e accountDrivenEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("invalid account-driven enrolment event")
	result := postgresAuditRecord{
		eventType: string(e.event),
		actor:     pgtype.UUID{Bytes: e.actor, Valid: e.actor != uuid.Nil},
	}
	var data any
	switch e.event {
	case MDMAccountDrivenRefused:
		switch e.stage {
		case "challenge", "start", "callback", "issuance":
		default:
			return postgresAuditRecord{}, invalid
		}
		switch e.reason {
		case "mode-off", "user-unknown", "user-inactive", "scim-unavailable", "account-mismatch",
			"group-not-allowed", "rate-limited", "provider-cancelled", "verification-failed", "expired", "unavailable":
		default:
			return postgresAuditRecord{}, invalid
		}
		result.subject = result.actor
		data = struct {
			SchemaVersion int    `json:"schemaVersion"`
			Stage         string `json:"stage"`
			Reason        string `json:"reason"`
		}{SchemaVersion: 1, Stage: e.stage, Reason: e.reason}
	case MDMAccountDrivenAuthenticated, MDMAccountDrivenProfileIssued:
		if e.actor == uuid.Nil || e.ceremony == uuid.Nil || (e.mode != "ADDE" && e.mode != "BYOD") {
			return postgresAuditRecord{}, invalid
		}
		result.subject = pgtype.UUID{Bytes: e.ceremony, Valid: true}
		data = struct {
			SchemaVersion int    `json:"schemaVersion"`
			CeremonyID    string `json:"ceremonyId"`
			Mode          string `json:"mode"`
		}{SchemaVersion: 1, CeremonyID: e.ceremony.String(), Mode: e.mode}
	default:
		return postgresAuditRecord{}, invalid
	}
	raw, err := json.Marshal(data)
	result.data = raw
	return result, err
}
