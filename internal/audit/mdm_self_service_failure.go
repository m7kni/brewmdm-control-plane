package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const mdmSelfServiceFailureEvent = "mdm.self-service.failed"

// MDMSelfServiceFailure is a failure observed by MDM maintenance.
// ObservedAt is when the server observed the failure, not an estimate of when
// it occurred. No inventory answer or local user is included.
type MDMSelfServiceFailure struct {
	Request    uuid.UUID
	Item       uuid.UUID
	Revision   uuid.UUID
	Device     uuid.UUID
	Delivery   uuid.UUID
	Reason     string
	ObservedAt time.Time
}

type mdmSelfServiceFailureEntry struct{ fact MDMSelfServiceFailure }

func (mdmSelfServiceFailureEntry) auditEntry() {}

// NewMDMSelfServiceFailure constructs a closed fact for the transactional
// appender.
func NewMDMSelfServiceFailure(fact MDMSelfServiceFailure) (Entry, error) {
	if !validMDMSelfServiceFailure(fact) {
		return nil, errors.New("invalid self-service failure audit")
	}
	return mdmSelfServiceFailureEntry{fact: fact}, nil
}

func validMDMSelfServiceFailure(f MDMSelfServiceFailure) bool {
	if f.Request == uuid.Nil || f.Item == uuid.Nil || f.Revision == uuid.Nil || f.Device == uuid.Nil || f.Delivery == uuid.Nil || !validAuditOccurredAt(f.ObservedAt) {
		return false
	}
	switch f.Reason {
	case "install-refused", "delivery-lost", "not-verified", "re-enrolled":
		return true
	default:
		return false
	}
}

func (e mdmSelfServiceFailureEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validMDMSelfServiceFailure(f) {
		return postgresAuditRecord{}, errors.New("invalid self-service failure audit")
	}
	data, err := json.Marshal(map[string]any{
		"schemaVersion": 1, "source": "signed-package", "itemId": f.Item.String(), "revisionId": f.Revision.String(),
		"deviceId": f.Device.String(), "deliveryId": f.Delivery.String(), "reason": f.Reason, "observedAt": f.ObservedAt.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: mdmSelfServiceFailureEvent, subject: pgtype.UUID{Bytes: f.Request, Valid: true}, occurredAt: f.ObservedAt, data: data}, nil
}
