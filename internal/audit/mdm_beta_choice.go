package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMBetaChoiceSet records policy changes without device or programme material.
const MDMBetaChoiceSet FoundationEventName = "mdm.beta-programme.choice-set"

type betaChoiceEntry struct {
	actor, choice uuid.UUID
	data          []byte
}

func (betaChoiceEntry) auditEntry() {}

// NewBetaChoiceSet identifies the replacement choice, or the retired choice on withdrawal.
func NewBetaChoiceSet(actor, session, credential, use, choice uuid.UUID, mode string) (Entry, error) {
	if actor == uuid.Nil || choice == uuid.Nil || (session == uuid.Nil) == (credential == uuid.Nil) || (credential == uuid.Nil) != (use == uuid.Nil) || (mode != "offer" && mode != "require" && mode != "disallow" && mode != "none") {
		return nil, errors.New("invalid beta choice audit")
	}
	data := map[string]any{"schemaVersion": 1, "choiceId": choice, "policyMode": mode}
	if session != uuid.Nil {
		data["sessionId"] = session
	} else {
		data["agentCredentialId"], data["agentUseId"] = credential, use
	}
	raw, err := json.Marshal(data)
	return betaChoiceEntry{actor, choice, raw}, err
}
func (e betaChoiceEntry) record() (postgresAuditRecord, error) {
	return postgresAuditRecord{eventType: string(MDMBetaChoiceSet), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.choice, Valid: true}, data: e.data}, nil
}
