package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// External SCEP service certificate facts. Each is a closed, value-free
// record: the configuration id, a revision number, whether the CA challenge was
// replaced, and the target enrolment id. No constructor accepts the challenge,
// a CA URL, a template, a name or free text.
const (
	MDMServiceCertificateConfigurationSaved FoundationEventName = "mdm.service-certificate.configuration-saved"
	MDMServiceCertificateDeliveryRequested  FoundationEventName = "mdm.service-certificate.delivery-requested"
	// MDMServiceCertificateRevocationRecorded is an Owner's record that the
	// external CA revoked one installed generation on one enrolment.
	MDMServiceCertificateRevocationRecorded FoundationEventName = "mdm.service-certificate.revocation-recorded"
)

type mdmServiceCertificateEntry struct {
	name              FoundationEventName
	actor             uuid.UUID
	configuration     uuid.UUID
	revision          int64
	challengeReplaced bool
	enrolment         uuid.UUID
	generation        int64
}

func (mdmServiceCertificateEntry) auditEntry() {}

// NewMDMServiceCertificateConfigurationSavedEvent records one saved
// configuration revision.
func NewMDMServiceCertificateConfigurationSavedEvent(actorUserID, configurationID string, revision int64, challengeReplaced bool) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	configuration, configurationErr := parseCanonicalAuditUUID(configurationID)
	if actorErr != nil || configurationErr != nil || revision < 1 {
		return nil, errors.New("service certificate audit entry is invalid")
	}
	return mdmServiceCertificateEntry{name: MDMServiceCertificateConfigurationSaved, actor: actor, configuration: configuration, revision: revision, challengeReplaced: challengeReplaced}, nil
}

// NewMDMServiceCertificateDeliveryRequestedEvent records an Owner request to
// deliver one configuration revision to one enrolment.
func NewMDMServiceCertificateDeliveryRequestedEvent(actorUserID, configurationID string, revision int64, enrolmentID string) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	configuration, configurationErr := parseCanonicalAuditUUID(configurationID)
	enrolment, enrolmentErr := parseCanonicalAuditUUID(enrolmentID)
	if actorErr != nil || configurationErr != nil || enrolmentErr != nil || revision < 1 {
		return nil, errors.New("service certificate audit entry is invalid")
	}
	return mdmServiceCertificateEntry{name: MDMServiceCertificateDeliveryRequested, actor: actor, configuration: configuration, revision: revision, enrolment: enrolment}, nil
}

// NewMDMServiceCertificateRevocationRecordedEvent records an Owner's record
// that the CA revoked the certificate one installed generation carries.
func NewMDMServiceCertificateRevocationRecordedEvent(actorUserID, configurationID string, revision int64, enrolmentID string, generation int64) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	configuration, configurationErr := parseCanonicalAuditUUID(configurationID)
	enrolment, enrolmentErr := parseCanonicalAuditUUID(enrolmentID)
	if actorErr != nil || configurationErr != nil || enrolmentErr != nil || revision < 1 || generation < 1 {
		return nil, errors.New("service certificate audit entry is invalid")
	}
	return mdmServiceCertificateEntry{name: MDMServiceCertificateRevocationRecorded, actor: actor, configuration: configuration, revision: revision, enrolment: enrolment, generation: generation}, nil
}

func (entry mdmServiceCertificateEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.configuration == uuid.Nil || entry.revision < 1 {
		return postgresAuditRecord{}, errors.New("service certificate audit entry is invalid")
	}
	var data []byte
	var err error
	switch entry.name {
	case MDMServiceCertificateConfigurationSaved:
		data, err = json.Marshal(struct {
			SchemaVersion     int    `json:"schemaVersion"`
			ConfigurationID   string `json:"configurationId"`
			Revision          int64  `json:"revision"`
			ChallengeReplaced bool   `json:"challengeReplaced"`
		}{1, entry.configuration.String(), entry.revision, entry.challengeReplaced})
	case MDMServiceCertificateDeliveryRequested:
		if entry.enrolment == uuid.Nil {
			return postgresAuditRecord{}, errors.New("service certificate audit entry is invalid")
		}
		data, err = json.Marshal(struct {
			SchemaVersion   int    `json:"schemaVersion"`
			ConfigurationID string `json:"configurationId"`
			Revision        int64  `json:"revision"`
			EnrolmentID     string `json:"enrolmentId"`
		}{1, entry.configuration.String(), entry.revision, entry.enrolment.String()})
	case MDMServiceCertificateRevocationRecorded:
		if entry.enrolment == uuid.Nil || entry.generation < 1 {
			return postgresAuditRecord{}, errors.New("service certificate audit entry is invalid")
		}
		data, err = json.Marshal(struct {
			SchemaVersion   int    `json:"schemaVersion"`
			ConfigurationID string `json:"configurationId"`
			Revision        int64  `json:"revision"`
			EnrolmentID     string `json:"enrolmentId"`
			Generation      int64  `json:"generation"`
		}{1, entry.configuration.String(), entry.revision, entry.enrolment.String(), entry.generation})
	default:
		return postgresAuditRecord{}, errors.New("service certificate audit entry is invalid")
	}
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(entry.name), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, data: data}, nil
}
