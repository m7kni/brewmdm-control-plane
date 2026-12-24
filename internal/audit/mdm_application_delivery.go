package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMApplicationDeliveryRequested is one accepted enterprise or agent package
// delivery. It records the request, never installation.
const MDMApplicationDeliveryRequested FoundationEventName = "mdm.application.delivery-requested"

// MDMApplicationDelivery is the closed fact set of one accepted delivery.
// Interactive requests set either Session or AgentCredential. Automatic requests
// set neither. Only commands set CommandUUID. We omit the package URL because an operator
// URL can carry access material in its path.
type MDMApplicationDelivery struct {
	Actor            uuid.UUID
	Session          uuid.UUID
	AgentCredential  uuid.UUID
	Enrolment        uuid.UUID
	Delivery         uuid.UUID
	CommandUUID      uuid.UUID
	Agent            bool
	Declaration      bool
	BundleIdentifier string
	ExpectedVersion  string
	PackageSHA256    [32]byte
	At               time.Time
}

type mdmApplicationDeliveryEntry struct {
	fact      MDMApplicationDelivery
	actorKind string
}

func (mdmApplicationDeliveryEntry) auditEntry() {}

// NewMDMApplicationDeliveryRequested validates the closed fact set for a person or agent grant.
func NewMDMApplicationDeliveryRequested(fact MDMApplicationDelivery) (Entry, error) {
	return newMDMApplicationDeliveryEntry(mdmApplicationDeliveryEntry{fact: fact})
}

// MDMCatalogueSchedulerDelivery is an accepted standing catalogue delivery.
// The scheduler is the actor. It never takes attribution from the assignment's editor.
type MDMCatalogueSchedulerDelivery struct {
	Enrolment, Delivery, CommandUUID  uuid.UUID
	BundleIdentifier, ExpectedVersion string
	PackageSHA256                     [32]byte
	At                                time.Time
}

// NewMDMCatalogueSchedulerDeliveryRequested records the scheduler's accepted command,
// not a self-service request, an agent command or proof of installation.
func NewMDMCatalogueSchedulerDeliveryRequested(f MDMCatalogueSchedulerDelivery) (Entry, error) {
	return newMDMApplicationDeliveryEntry(mdmApplicationDeliveryEntry{actorKind: "catalogue-scheduler", fact: MDMApplicationDelivery{
		Enrolment: f.Enrolment, Delivery: f.Delivery, CommandUUID: f.CommandUUID,
		BundleIdentifier: f.BundleIdentifier, ExpectedVersion: f.ExpectedVersion, PackageSHA256: f.PackageSHA256, At: f.At,
	}})
}

// NewMDMFreshMacDeliveryRequested records a declaration request by the
// enrolment sequence, including a request held for a prerequisite.
func NewMDMFreshMacDeliveryRequested(f MDMApplicationDelivery) (Entry, error) {
	return newMDMApplicationDeliveryEntry(mdmApplicationDeliveryEntry{actorKind: "fresh-mac-sequence", fact: f})
}

func newMDMApplicationDeliveryEntry(e mdmApplicationDeliveryEntry) (Entry, error) {
	if !e.valid() {
		return nil, errors.New("invalid MDM application delivery audit")
	}
	return e, nil
}

func (e mdmApplicationDeliveryEntry) valid() bool {
	f := e.fact
	if f.Enrolment == uuid.Nil || f.Delivery == uuid.Nil ||
		f.BundleIdentifier == "" || len(f.BundleIdentifier) > 255 || f.ExpectedVersion == "" || len(f.ExpectedVersion) > 255 ||
		f.PackageSHA256 == [32]byte{} || !validAuditOccurredAt(f.At) {
		return false
	}
	if e.actorKind != "" {
		if f.Actor != uuid.Nil || f.Session != uuid.Nil || f.AgentCredential != uuid.Nil {
			return false
		}
		switch e.actorKind {
		case "catalogue-scheduler":
			return f.CommandUUID != uuid.Nil && !f.Agent && !f.Declaration
		case "fresh-mac-sequence":
			return f.CommandUUID == uuid.Nil && f.Agent && f.Declaration
		default:
			return false
		}
	}
	return f.Actor != uuid.Nil && (f.Session == uuid.Nil) != (f.AgentCredential == uuid.Nil) &&
		(f.CommandUUID == uuid.Nil) == f.Declaration && (!f.Declaration || f.Agent)
}

func (e mdmApplicationDeliveryEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !e.valid() {
		return postgresAuditRecord{}, errors.New("invalid MDM application delivery audit")
	}
	purpose, route := "application", "command"
	if f.Agent {
		purpose = "agent"
	}
	if f.Declaration {
		route = "declaration"
	}
	data := struct {
		SchemaVersion    int    `json:"schemaVersion"`
		DeliveryID       string `json:"deliveryId"`
		Purpose          string `json:"purpose"`
		Route            string `json:"route"`
		CommandUUID      string `json:"commandUuid,omitempty"`
		BundleIdentifier string `json:"bundleIdentifier"`
		ExpectedVersion  string `json:"expectedVersion"`
		PackageSHA256    string `json:"packageSha256"`
		SessionID        string `json:"sessionId,omitempty"`
		AgentCredential  string `json:"agentCredentialId,omitempty"`
		ActorKind        string `json:"actorKind,omitempty"`
	}{SchemaVersion: 1, DeliveryID: f.Delivery.String(), Purpose: purpose, Route: route, BundleIdentifier: f.BundleIdentifier, ExpectedVersion: f.ExpectedVersion, PackageSHA256: hex.EncodeToString(f.PackageSHA256[:])}
	if f.CommandUUID != uuid.Nil {
		data.CommandUUID = f.CommandUUID.String()
	}
	switch {
	case e.actorKind != "":
		data.ActorKind = e.actorKind
	case f.Session != uuid.Nil:
		data.SessionID = f.Session.String()
	default:
		data.AgentCredential = f.AgentCredential.String()
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMApplicationDeliveryRequested), actor: pgtype.UUID{Bytes: f.Actor, Valid: e.actorKind == ""}, subject: pgtype.UUID{Bytes: f.Enrolment, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
