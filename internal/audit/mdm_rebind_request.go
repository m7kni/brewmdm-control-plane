package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMEnrolmentRebindApproved FoundationEventName = "mdm.enrolment.rebind-approved"
	MDMEnrolmentRebindConsumed FoundationEventName = "mdm.enrolment.rebind-consumed"
	MDMRebindApprovalRequired                      = "approval-required"
)

type mdmRebindRequestEntry struct {
	name                      FoundationEventName
	actor, enrolment, request uuid.UUID
	certificate               [32]byte
	at                        time.Time
}

func (mdmRebindRequestEntry) auditEntry() {}

// NewMDMRebindRequest records a transition for one return to an existing enrolment.
func NewMDMRebindRequest(name FoundationEventName, actor, enrolment, request uuid.UUID, certificate [32]byte, at time.Time) (Entry, error) {
	e := mdmRebindRequestEntry{name, actor, enrolment, request, certificate, at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}
func (e mdmRebindRequestEntry) record() (postgresAuditRecord, error) {
	if e.enrolment == uuid.Nil || e.request == uuid.Nil || !validAuditOccurredAt(e.at) ||
		(e.name != MDMEnrolmentRebindApproved && e.name != MDMEnrolmentRebindConsumed && e.name != MDMEnrolmentRebindRefused) ||
		(e.name == MDMEnrolmentRebindApproved) != (e.actor != uuid.Nil) || (e.name == MDMEnrolmentRebindRefused) != (e.certificate != [32]byte{}) {
		return postgresAuditRecord{}, errors.New("invalid enrolment return event")
	}
	data := map[string]any{"schemaVersion": 1, "requestId": e.request}
	if e.name == MDMEnrolmentRebindRefused {
		data["reason"] = MDMRebindApprovalRequired
		data["subjectKind"] = MDMRebindSubjectEnrolment
		data["certificateSha256"] = hex.EncodeToString(e.certificate[:])
	}
	encoded, err := json.Marshal(data)
	return postgresAuditRecord{eventType: string(e.name), actor: pgtype.UUID{Bytes: e.actor, Valid: e.actor != uuid.Nil}, subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: encoded}, err
}
