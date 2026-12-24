package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMDeclarationRenamed records that an operator changed or cleared the display
// name of one declaration without saving a revision. The event is value-free
// on purpose: it names the actor, the declaration (subject) and whether a name
// was set or cleared, never the name, the previous name or any other text.
const MDMDeclarationRenamed FoundationEventName = "mdm.declaration.renamed"

// MDMDeclarationRenameMutation is the closed effect of a rename.
type MDMDeclarationRenameMutation string

const (
	MDMDeclarationRenameSet     MDMDeclarationRenameMutation = "set"
	MDMDeclarationRenameCleared MDMDeclarationRenameMutation = "cleared"
)

type mdmDeclarationRenamedEntry struct {
	actor       uuid.UUID
	declaration uuid.UUID
	mutation    MDMDeclarationRenameMutation
	at          time.Time
}

func (mdmDeclarationRenamedEntry) auditEntry() {}

// NewMDMDeclarationRenamed accepts identifiers and one closed flag, so a name
// cannot be carried into the record. cleared is true when the rename removed
// the name.
func NewMDMDeclarationRenamed(actor, declaration uuid.UUID, cleared bool, at time.Time) (Entry, error) {
	mutation := MDMDeclarationRenameSet
	if cleared {
		mutation = MDMDeclarationRenameCleared
	}
	entry := mdmDeclarationRenamedEntry{actor: actor, declaration: declaration, mutation: mutation, at: at}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry mdmDeclarationRenamedEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.declaration == uuid.Nil || !validAuditOccurredAt(entry.at) ||
		(entry.mutation != MDMDeclarationRenameSet && entry.mutation != MDMDeclarationRenameCleared) {
		return postgresAuditRecord{}, errors.New("invalid MDM declaration rename audit")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int                          `json:"schemaVersion"`
		Mutation      MDMDeclarationRenameMutation `json:"mutation"`
	}{1, entry.mutation})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType: string(MDMDeclarationRenamed), actor: pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject: pgtype.UUID{Bytes: entry.declaration, Valid: true}, occurredAt: entry.at, data: data,
	}, nil
}
