package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const mdmLicensedSelfServiceRequestedEvent = "mdm.licensed-self-service.requested"

// MDMLicensedSelfServiceRequest is a local user's request for an App Store app
// that a group assignment offers their Mac (#4321). The device is the actor and
// the request is the subject.
type MDMLicensedSelfServiceRequest struct {
	Device, Request, Unit, Assignment uuid.UUID
	AdamID, PricingParam              string
	LocalUID                          uint64
	At                                time.Time
}

type mdmLicensedSelfServiceEntry struct {
	fact MDMLicensedSelfServiceRequest
}

func (mdmLicensedSelfServiceEntry) auditEntry() {}

// NewMDMLicensedSelfServiceRequest validates the fact.
func NewMDMLicensedSelfServiceRequest(f MDMLicensedSelfServiceRequest) (Entry, error) {
	if f.Device == uuid.Nil || f.Request == uuid.Nil || f.Unit == uuid.Nil || f.Assignment == uuid.Nil || f.AdamID == "" || f.PricingParam == "" ||
		f.LocalUID == 0 || f.LocalUID >= 1e10 || !validAuditOccurredAt(f.At) {
		return nil, errors.New("invalid licensed self-service audit")
	}
	return mdmLicensedSelfServiceEntry{f}, nil
}

func (e mdmLicensedSelfServiceEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	data, err := json.Marshal(map[string]any{"schemaVersion": 1, "unitId": f.Unit.String(), "adamId": f.AdamID, "pricingParam": f.PricingParam,
		"assignmentId": f.Assignment.String(), "localUid": f.LocalUID})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: mdmLicensedSelfServiceRequestedEvent, subject: pgtype.UUID{Bytes: f.Request, Valid: true},
		actorDevice: pgtype.UUID{Bytes: f.Device, Valid: true}, occurredAt: f.At, data: data}, nil
}
