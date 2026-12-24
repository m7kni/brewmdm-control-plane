package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMServiceCACertificateIssued  FoundationEventName = "mdm.service-ca.certificate-issued"
	MDMServiceCACertificateRevoked FoundationEventName = "mdm.service-ca.certificate-revoked"
)

type serviceLeaf struct {
	actor, device uuid.UUID
	SchemaVersion int        `json:"schemaVersion"`
	Issuer        uuid.UUID  `json:"issuerId"`
	Serial        string     `json:"serial"`
	Configuration *uuid.UUID `json:"configurationId,omitempty"`
	Revision      int64      `json:"revision,omitempty"`
	Generation    int64      `json:"generation,omitempty"`
	Protocol      string     `json:"protocol,omitempty"`
	Reason        string     `json:"reason,omitempty"`
}

func (serviceLeaf) auditEntry() {}

// NewServiceLeafIssued records an issuance without the CSR, names or challenge.
func NewServiceLeafIssued(device, issuer, configuration uuid.UUID, serial []byte, revision, generation int64, protocol string) (Entry, error) {
	if device == uuid.Nil || issuer == uuid.Nil || configuration == uuid.Nil || len(serial) == 0 || len(serial) > 20 || revision < 1 || generation < 1 || protocol != "scep" && protocol != "acme" {
		return nil, errors.New("invalid service issuance")
	}
	return serviceLeaf{device: device, SchemaVersion: 1, Issuer: issuer, Serial: hex.EncodeToString(serial), Configuration: &configuration, Revision: revision, Generation: generation, Protocol: protocol}, nil
}

// NewServiceLeafRevoked records withdrawal by an Owner or after device removal.
func NewServiceLeafRevoked(device, issuer, actor uuid.UUID, serial []byte) (Entry, error) {
	if device == uuid.Nil || issuer == uuid.Nil || len(serial) == 0 || len(serial) > 20 {
		return nil, errors.New("invalid service revocation")
	}
	return serviceLeaf{device: device, actor: actor, SchemaVersion: 1, Issuer: issuer, Serial: hex.EncodeToString(serial), Reason: "cessation-of-operation"}, nil
}

func (e serviceLeaf) record() (postgresAuditRecord, error) {
	name := MDMServiceCACertificateIssued
	if e.Reason != "" {
		name = MDMServiceCACertificateRevoked
	}
	data, err := json.Marshal(e)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(name), actor: pgtype.UUID{Bytes: e.actor, Valid: e.actor != uuid.Nil}, subject: pgtype.UUID{Bytes: e.device, Valid: true}, data: data}, nil
}
