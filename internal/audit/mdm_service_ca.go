package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Built-in service CA facts (#2948). Each is a closed, value-free record: the
// acting Owner and the issuing CA id, which is also the subject. No constructor accepts a key, a
// certificate, a subject or free text.
const (
	// MDMServiceCAIssuingRequested is an Owner starting the built-in CA setup:
	// the instance generated and sealed a new issuing key and its CSR.
	MDMServiceCAIssuingRequested FoundationEventName = "mdm.service-ca.issuing-requested"
	// MDMServiceCAIssuingActivated is an Owner activating the issuing CA with
	// the certificate their offline root signed.
	MDMServiceCAIssuingActivated FoundationEventName = "mdm.service-ca.issuing-activated"
)

type mdmServiceCAEntry struct {
	name   FoundationEventName
	actor  uuid.UUID
	issuer uuid.UUID
}

func (mdmServiceCAEntry) auditEntry() {}

// NewMDMServiceCAIssuingRequestedEvent records a new pending issuing CA.
func NewMDMServiceCAIssuingRequestedEvent(actorUserID, issuerID string) (Entry, error) {
	return newMDMServiceCAEntry(MDMServiceCAIssuingRequested, actorUserID, issuerID)
}

// NewMDMServiceCAIssuingActivatedEvent records an activated issuing CA.
func NewMDMServiceCAIssuingActivatedEvent(actorUserID, issuerID string) (Entry, error) {
	return newMDMServiceCAEntry(MDMServiceCAIssuingActivated, actorUserID, issuerID)
}

func newMDMServiceCAEntry(name FoundationEventName, actorUserID, issuerID string) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	issuer, issuerErr := parseCanonicalAuditUUID(issuerID)
	if actorErr != nil || issuerErr != nil {
		return nil, errors.New("service CA audit entry is invalid")
	}
	return mdmServiceCAEntry{name: name, actor: actor, issuer: issuer}, nil
}

func (entry mdmServiceCAEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.issuer == uuid.Nil || (entry.name != MDMServiceCAIssuingRequested && entry.name != MDMServiceCAIssuingActivated) {
		return postgresAuditRecord{}, errors.New("service CA audit entry is invalid")
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		IssuerID      string `json:"issuerId"`
	}{1, entry.issuer.String()})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(entry.name), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.issuer, Valid: true}, data: data}, nil
}
