package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// endpointSecretMetadataReadEntry admits only metadata access. It cannot carry
// a value, a name, a caller-provided class, a reason or reveal authority.
type endpointSecretMetadataReadEntry struct {
	actor     uuid.UUID
	subject   uuid.UUID
	itemCount *int
}

func (endpointSecretMetadataReadEntry) auditEntry() {}

func NewEndpointSecretMetadataList(actorUserID string, itemCount int) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || itemCount < 0 {
		return nil, errors.New("endpoint secret metadata audit is invalid")
	}
	return endpointSecretMetadataReadEntry{actor: actor, itemCount: &itemCount}, nil
}

func NewEndpointSecretMetadataDetail(actorUserID, secretID string) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	subject, subjectErr := parseCanonicalAuditUUID(secretID)
	if actorErr != nil || subjectErr != nil {
		return nil, errors.New("endpoint secret metadata audit is invalid")
	}
	return endpointSecretMetadataReadEntry{actor: actor, subject: subject}, nil
}

func (entry endpointSecretMetadataReadEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || (entry.itemCount == nil) == (entry.subject == uuid.Nil) || entry.itemCount != nil && *entry.itemCount < 0 {
		return postgresAuditRecord{}, errors.New("endpoint secret metadata audit is invalid")
	}
	access := "detail"
	if entry.itemCount != nil {
		access = "list"
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		ValueClass    string `json:"valueClass"`
		Access        string `json:"access"`
		StepUp        string `json:"stepUp"`
		ItemCount     *int   `json:"itemCount,omitempty"`
	}{1, "endpoint-secret", access, "session", entry.itemCount})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(SensitiveValueRead), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.subject, Valid: entry.subject != uuid.Nil}, data: data}, nil
}
