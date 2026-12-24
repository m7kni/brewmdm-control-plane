package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

type identityReplacementRequested struct{ actor, session, credential, use, enrolment, command uuid.UUID }

func (identityReplacementRequested) auditEntry() {}

// NewMDMIdentityReplacementRequested records the Owner and exactly one source of authority.
func NewMDMIdentityReplacementRequested(actor, session, credential, use, enrolment, command uuid.UUID) Entry {
	return identityReplacementRequested{actor, session, credential, use, enrolment, command}
}
func (e identityReplacementRequested) record() (postgresAuditRecord, error) {
	if e.actor == uuid.Nil || e.command == uuid.Nil || e.enrolment == uuid.Nil {
		return postgresAuditRecord{}, errors.New("invalid identity replacement target")
	}
	data := map[string]any{"schemaVersion": 1, "enrolmentId": e.enrolment, "commandId": e.command, "reason": "protocol-migration", "targetProtocol": "acme"}
	switch {
	case e.session != uuid.Nil && e.credential == uuid.Nil && e.use == uuid.Nil:
		data["sessionId"] = e.session
	case e.session == uuid.Nil && e.credential != uuid.Nil && e.use != uuid.Nil:
		data["agentCredentialId"], data["agentUseId"] = e.credential, e.use
	default:
		return postgresAuditRecord{}, errors.New("invalid identity replacement attribution")
	}
	raw, err := json.Marshal(data)
	return postgresAuditRecord{eventType: "mdm.enrolment.identity-replacement-requested", actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, data: raw}, err
}

type acmeIdentityIssued struct {
	order       uuid.UUID
	certificate [32]byte
	mode        string
}

func (acmeIdentityIssued) auditEntry() {}

func NewMDMEnrolmentACMEIdentityIssuedEvent(order uuid.UUID, certificate [32]byte, mode string) Entry {
	return acmeIdentityIssued{order, certificate, mode}
}

func (e acmeIdentityIssued) record() (postgresAuditRecord, error) {
	if e.order == uuid.Nil || (e.mode != "ade" && e.mode != "initial" && e.mode != "replacement") {
		return postgresAuditRecord{}, errors.New("invalid ACME issuance event")
	}
	data, err := json.Marshal(map[string]any{"schemaVersion": 1, "orderId": e.order.String(), "certificateSha256": hex.EncodeToString(e.certificate[:]), "attestationFormat": "apple", "mode": e.mode})
	return postgresAuditRecord{eventType: "mdm.enrolment.acme-identity-issued", subject: pgtype.UUID{Bytes: e.order, Valid: true}, data: data}, err
}
