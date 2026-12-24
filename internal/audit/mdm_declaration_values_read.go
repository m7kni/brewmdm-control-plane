package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMDeclarationRevisionValuesRead records that a fresh native Owner read the
// configured values that differ between two revisions of one declaration. The
// event names the declaration (subject) and the two immutable revision ids
// only: the values read, their key paths and any server token stay out.
const MDMDeclarationRevisionValuesRead FoundationEventName = "mdm.declaration.revision-values-read"

type mdmDeclarationRevisionValuesReadEntry struct {
	actor, declaration, from, to uuid.UUID
}

func (mdmDeclarationRevisionValuesReadEntry) auditEntry() {}

// NewMDMDeclarationRevisionValuesRead accepts identifiers only, so a value
// cannot be carried into the record.
func NewMDMDeclarationRevisionValuesRead(actor, declaration, from, to uuid.UUID) (Entry, error) {
	entry := mdmDeclarationRevisionValuesReadEntry{actor, declaration, from, to}
	if entry.actor == uuid.Nil || entry.declaration == uuid.Nil || entry.from == uuid.Nil || entry.to == uuid.Nil {
		return nil, errors.New("MDM declaration revision value read audit is invalid")
	}
	return entry, nil
}

func (entry mdmDeclarationRevisionValuesReadEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.declaration == uuid.Nil || entry.from == uuid.Nil || entry.to == uuid.Nil {
		return postgresAuditRecord{}, errors.New("MDM declaration revision value read audit is invalid")
	}
	data, err := json.Marshal(struct {
		SchemaVersion  int    `json:"schemaVersion"`
		FromRevisionID string `json:"fromRevisionId"`
		ToRevisionID   string `json:"toRevisionId"`
	}{1, entry.from.String(), entry.to.String()})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMDeclarationRevisionValuesRead), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.declaration, Valid: true}, data: data}, nil
}
