package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// External enrolment issuer facts (#4355, #4356). An Owner's change names the
// issuer, the host of its CA and the fingerprint of the uploaded root. No
// constructor accepts the URL path, the CA identifier or the challenge.
const (
	// MDMEnrolmentIssuerSaved is an Owner saving a draft issuer.
	MDMEnrolmentIssuerSaved FoundationEventName = "mdm.enrolment-issuer.saved"
	// MDMEnrolmentIssuerActivated is an Owner making the draft the issuer of
	// new SCEP enrolment identities.
	MDMEnrolmentIssuerActivated FoundationEventName = "mdm.enrolment-issuer.activated"
	// MDMEnrolmentIssuerRetired is an Owner returning new identities to the
	// built-in CA.
	MDMEnrolmentIssuerRetired FoundationEventName = "mdm.enrolment-issuer.retired"
	// MDMEnrolmentIssuerDiscarded is an Owner discarding an unactivated draft
	// issuer.
	MDMEnrolmentIssuerDiscarded FoundationEventName = "mdm.enrolment-issuer.discarded"
)

// mdmEnrolmentIssuerHostBytes bounds the host an issuer fact may name. It is
// the URL bound of api/enrolment-issuer-limits.v1.json, which the database
// check repeats.
const mdmEnrolmentIssuerHostBytes = 2048

type mdmEnrolmentIssuerEntry struct {
	name     FoundationEventName
	actor    uuid.UUID
	issuer   uuid.UUID
	previous uuid.UUID
	host     string
	anchor   [32]byte
}

func (mdmEnrolmentIssuerEntry) auditEntry() {}

// NewMDMEnrolmentIssuerSaved records a saved draft issuer.
func NewMDMEnrolmentIssuerSaved(actor, issuer uuid.UUID, urlHost string, trustAnchorSHA256 [32]byte) Entry {
	return mdmEnrolmentIssuerEntry{name: MDMEnrolmentIssuerSaved, actor: actor, issuer: issuer, host: urlHost, anchor: trustAnchorSHA256}
}

// NewMDMEnrolmentIssuerActivated records an activated issuer. previous is the
// issuer it replaced, or uuid.Nil when the built-in CA issued before.
func NewMDMEnrolmentIssuerActivated(actor, issuer, previous uuid.UUID, urlHost string, trustAnchorSHA256 [32]byte) Entry {
	return mdmEnrolmentIssuerEntry{name: MDMEnrolmentIssuerActivated, actor: actor, issuer: issuer, previous: previous, host: urlHost, anchor: trustAnchorSHA256}
}

// NewMDMEnrolmentIssuerRetired records a retired issuer.
func NewMDMEnrolmentIssuerRetired(actor, issuer uuid.UUID, urlHost string, trustAnchorSHA256 [32]byte) Entry {
	return mdmEnrolmentIssuerEntry{name: MDMEnrolmentIssuerRetired, actor: actor, issuer: issuer, host: urlHost, anchor: trustAnchorSHA256}
}

// NewMDMEnrolmentIssuerDiscarded records a discarded draft issuer.
func NewMDMEnrolmentIssuerDiscarded(actor, issuer uuid.UUID, urlHost string, trustAnchorSHA256 [32]byte) Entry {
	return mdmEnrolmentIssuerEntry{name: MDMEnrolmentIssuerDiscarded, actor: actor, issuer: issuer, host: urlHost, anchor: trustAnchorSHA256}
}

func (entry mdmEnrolmentIssuerEntry) record() (postgresAuditRecord, error) {
	known := entry.name == MDMEnrolmentIssuerSaved || entry.name == MDMEnrolmentIssuerActivated || entry.name == MDMEnrolmentIssuerRetired || entry.name == MDMEnrolmentIssuerDiscarded
	if !known || entry.actor == uuid.Nil || entry.issuer == uuid.Nil || entry.host == "" || len(entry.host) > mdmEnrolmentIssuerHostBytes ||
		(entry.previous != uuid.Nil && (entry.name != MDMEnrolmentIssuerActivated || entry.previous == entry.issuer)) {
		return postgresAuditRecord{}, errors.New("enrolment issuer audit entry is invalid")
	}
	data, err := json.Marshal(struct {
		SchemaVersion     int    `json:"schemaVersion"`
		IssuerID          string `json:"issuerId"`
		URLHost           string `json:"urlHost"`
		TrustAnchorSHA256 string `json:"trustAnchorSha256"`
		PreviousIssuerID  string `json:"previousIssuerId,omitempty"`
	}{1, entry.issuer.String(), entry.host, hex.EncodeToString(entry.anchor[:]), nonNilUUIDString(entry.previous)})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(entry.name), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.issuer, Valid: true}, data: data}, nil
}

func nonNilUUIDString(id uuid.UUID) string {
	if id == uuid.Nil {
		return ""
	}
	return id.String()
}

// externalIdentityIssued is the server recording an enrolment identity that an
// operator's CA issued. It has no actor: it is the counterpart of the built-in
// ACME issuance fact.
type externalIdentityIssued struct {
	issuer      uuid.UUID
	certificate [32]byte
}

func (externalIdentityIssued) auditEntry() {}

// NewMDMEnrolmentExternalIdentityIssuedEvent records one identity issued
// through the external issuer, by the SHA-256 of its certificate.
func NewMDMEnrolmentExternalIdentityIssuedEvent(issuer uuid.UUID, certificate [32]byte) Entry {
	return externalIdentityIssued{issuer, certificate}
}

func (e externalIdentityIssued) record() (postgresAuditRecord, error) {
	if e.issuer == uuid.Nil {
		return postgresAuditRecord{}, errors.New("invalid external issuance event")
	}
	data, err := json.Marshal(struct {
		SchemaVersion     int    `json:"schemaVersion"`
		IssuerID          string `json:"issuerId"`
		CertificateSHA256 string `json:"certificateSha256"`
	}{1, e.issuer.String(), hex.EncodeToString(e.certificate[:])})
	return postgresAuditRecord{eventType: "mdm.enrolment.external-identity-issued", subject: pgtype.UUID{Bytes: e.issuer, Valid: true}, data: data}, err
}
