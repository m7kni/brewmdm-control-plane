package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

type adeSignInEntry struct {
	actor, attempt          uuid.UUID
	server, profile, reason string
	prefill, lock           bool
	at                      time.Time
}

func (adeSignInEntry) auditEntry() {}

// ADEWebPolicy records the options saved with a provider definition.
func ADEWebPolicy(actor uuid.UUID, server, profile string, prefill, lock bool, at time.Time) Entry {
	return adeSignInEntry{actor: actor, server: server, profile: profile, prefill: prefill, lock: lock, at: at}
}

// ADEWebResult records the attempt ID and a closed failure code, or completion.
func ADEWebResult(actor, attempt uuid.UUID, reason string, at time.Time) Entry {
	return adeSignInEntry{actor: actor, attempt: attempt, reason: reason, at: at}
}

func (e adeSignInEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("invalid ADE sign-in event")
	if e.at.IsZero() {
		return postgresAuditRecord{}, invalid
	}
	record := postgresAuditRecord{actor: pgtype.UUID{Bytes: e.actor, Valid: e.actor != uuid.Nil}, subject: pgtype.UUID{Bytes: e.attempt, Valid: e.attempt != uuid.Nil}, occurredAt: e.at.UTC()}
	data := map[string]any{"schemaVersion": 1}
	switch {
	case e.attempt == uuid.Nil:
		if e.actor == uuid.Nil || e.server == "" || e.profile == "" || e.lock && !e.prefill {
			return postgresAuditRecord{}, invalid
		}
		record.eventType = "mdm.ade.sign-in.policy-saved"
		data["serverId"], data["profileUuid"], data["prefillPrimaryAccount"], data["lockPrimaryAccount"] = e.server, e.profile, e.prefill, e.lock
	case e.reason == "":
		if e.actor == uuid.Nil {
			return postgresAuditRecord{}, invalid
		}
		record.eventType = "mdm.ade.sign-in.completed"
	default:
		switch e.reason {
		case "provider-cancelled", "verification-failed", "binding-mismatch", "user-unknown", "minimum-os-unmet", "expired":
			if e.actor != uuid.Nil {
				return postgresAuditRecord{}, invalid
			}
		case "user-inactive", "group-not-allowed", "issuance-failed", "scep-user-inactive":
			if e.actor == uuid.Nil {
				return postgresAuditRecord{}, invalid
			}
		case "profile-changed":
		default:
			return postgresAuditRecord{}, invalid
		}
		record.eventType = "mdm.ade.sign-in.refused"
		data["reason"] = e.reason
	}
	raw, err := json.Marshal(data)
	record.data = raw
	return record, err
}
