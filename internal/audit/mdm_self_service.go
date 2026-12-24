package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Self-service facts for managed signed packages (#1573). An Owner's offer,
// withdrawal, approval and rejection name the acting user and the browser
// session or agent credential that acted. A Mac's request names the device as
// actor and the request as subject. No fact carries a rejection reason or any
// other free text.
const (
	MDMSelfServiceOfferSet       FoundationEventName = "mdm.self-service.offer-set"
	MDMSelfServiceOfferWithdrawn FoundationEventName = "mdm.self-service.offer-withdrawn"
	MDMSelfServiceRequested      FoundationEventName = "mdm.self-service.requested"
	MDMSelfServiceApproved       FoundationEventName = "mdm.self-service.approved"
	MDMSelfServiceRejected       FoundationEventName = "mdm.self-service.rejected"
)

// MDMSelfService is one self-service fact. Subject is the item for an offer
// fact and the request otherwise. Exactly one of Session and AgentCredential
// is set on an Owner fact; Device is set only on a request.
type MDMSelfService struct {
	Event           FoundationEventName
	Actor           uuid.UUID
	Session         uuid.UUID
	AgentCredential uuid.UUID
	Device          uuid.UUID
	Subject         uuid.UUID

	Offer         uuid.UUID
	Group         uuid.UUID
	Item          uuid.UUID
	Revision      uuid.UUID
	Delivery      uuid.UUID
	VersionPolicy string
	Approval      string
	LocalUID      uint64
	At            time.Time
}

type mdmSelfServiceEntry struct{ fact MDMSelfService }

func (mdmSelfServiceEntry) auditEntry() {}

// NewMDMSelfService validates the closed fact set.
func NewMDMSelfService(fact MDMSelfService) (Entry, error) {
	if !validMDMSelfService(fact) {
		return nil, errors.New("invalid self-service audit")
	}
	return mdmSelfServiceEntry{fact}, nil
}

func validSelfServiceApproval(value string) bool {
	return value == "required" || value == "not-required"
}

func validMDMSelfService(f MDMSelfService) bool {
	if f.Subject == uuid.Nil || !validAuditOccurredAt(f.At) {
		return false
	}
	if f.Event == MDMSelfServiceRequested {
		return f.Actor == uuid.Nil && f.Session == uuid.Nil && f.AgentCredential == uuid.Nil && f.Device != uuid.Nil &&
			f.Item != uuid.Nil && f.Offer != uuid.Nil && f.Revision != uuid.Nil && f.LocalUID > 0 && f.LocalUID < 1e10 &&
			validSelfServiceApproval(f.Approval) && (f.Delivery != uuid.Nil) == (f.Approval == "not-required") &&
			f.Group == uuid.Nil && f.VersionPolicy == ""
	}
	if f.Actor == uuid.Nil || f.Device != uuid.Nil || (f.Session == uuid.Nil) == (f.AgentCredential == uuid.Nil) || f.LocalUID != 0 {
		return false
	}
	switch f.Event {
	case MDMSelfServiceOfferSet:
		return f.Offer != uuid.Nil && f.Group != uuid.Nil && validSelfServiceApproval(f.Approval) && f.Delivery == uuid.Nil &&
			((f.VersionPolicy == "fixed" && f.Revision != uuid.Nil) || (f.VersionPolicy == "follow-approved" && f.Revision == uuid.Nil))
	case MDMSelfServiceOfferWithdrawn:
		return f.Offer != uuid.Nil && f.Group == uuid.Nil && f.Revision == uuid.Nil && f.Delivery == uuid.Nil && f.VersionPolicy == "" && f.Approval == ""
	case MDMSelfServiceApproved:
		return f.Delivery != uuid.Nil && f.Offer == uuid.Nil && f.Group == uuid.Nil && f.Revision == uuid.Nil && f.VersionPolicy == "" && f.Approval == ""
	case MDMSelfServiceRejected:
		return f.Delivery == uuid.Nil && f.Offer == uuid.Nil && f.Group == uuid.Nil && f.Revision == uuid.Nil && f.VersionPolicy == "" && f.Approval == ""
	default:
		return false
	}
}

func (e mdmSelfServiceEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validMDMSelfService(f) {
		return postgresAuditRecord{}, errors.New("invalid self-service audit")
	}
	data := map[string]any{"schemaVersion": 1}
	record := postgresAuditRecord{eventType: string(f.Event), subject: pgtype.UUID{Bytes: f.Subject, Valid: true}, occurredAt: f.At}
	if f.Event == MDMSelfServiceRequested {
		record.actorDevice = pgtype.UUID{Bytes: f.Device, Valid: true}
		data["source"] = "signed-package"
		data["itemId"], data["offerId"], data["revisionId"] = f.Item.String(), f.Offer.String(), f.Revision.String()
		data["localUid"], data["approval"] = f.LocalUID, f.Approval
		if f.Delivery != uuid.Nil {
			data["deliveryId"] = f.Delivery.String()
		}
	} else {
		record.actor = pgtype.UUID{Bytes: f.Actor, Valid: true}
		if f.Session != uuid.Nil {
			data["sessionId"] = f.Session.String()
		} else {
			data["agentCredentialId"] = f.AgentCredential.String()
		}
		switch f.Event {
		case MDMSelfServiceOfferSet:
			data["offerId"], data["groupId"], data["versionPolicy"], data["approval"] = f.Offer.String(), f.Group.String(), f.VersionPolicy, f.Approval
			if f.Revision != uuid.Nil {
				data["revisionId"] = f.Revision.String()
			}
		case MDMSelfServiceOfferWithdrawn:
			data["offerId"] = f.Offer.String()
		case MDMSelfServiceApproved:
			data["deliveryId"] = f.Delivery.String()
		}
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	record.data = encoded
	return record, nil
}
