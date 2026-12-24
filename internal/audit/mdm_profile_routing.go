package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMProfileIntentSaved            FoundationEventName = "mdm.profile.intent-saved"
	MDMProfileRouteSelected          FoundationEventName = "mdm.profile.route-selected"
	MDMProfilePPPCSaved              FoundationEventName = "mdm.profile.pppc-saved"
	MDMProfileFileVaultSaved         FoundationEventName = "mdm.profile.filevault-saved"
	MDMProfileRouteReselected        FoundationEventName = "mdm.profile.route-reselected"
	MDMProfileGenerationRetired      FoundationEventName = "mdm.profile.generation-retired"
	MDMProfileDeclarativeRemoval     FoundationEventName = "mdm.profile.declarative-removal"
	MDMProfileDeliveryRetryRequested FoundationEventName = "mdm.profile.delivery-retry-requested"
)

// The assignment subject identifies the immutable intent history. Only bounded
// generation and route facts enter the feed; profile bytes and identifiers do not.
type mdmProfileRoutingEntry struct {
	name              FoundationEventName
	actor, assignment uuid.UUID
	generation        int64
	route             string
	occurredAt        time.Time
}

func (mdmProfileRoutingEntry) auditEntry() {}

// NewMDMProfileIntentEvent accepts user-authorised profile intent and retry facts.
// Later reconciliation must use NewMDMProfileReconciliationEvent instead.
func NewMDMProfileIntentEvent(name FoundationEventName, actorUserID, assignmentID string, generation int64, route string, occurredAt time.Time) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || !mdmProfileUserEvent(name) {
		return nil, errors.New("profile intent audit actor or event is invalid")
	}
	return newMDMProfileRoutingEntry(name, actor, assignmentID, generation, route, occurredAt)
}

// NewMDMProfileReconciliationEvent cannot attribute a system transition to the
// user whose earlier receipt permitted reconciliation.
func NewMDMProfileReconciliationEvent(actor ServerActor, name FoundationEventName, assignmentID string, generation int64, route string, occurredAt time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok || !mdmProfileSystemEvent(name) {
		return nil, errors.New("profile reconciliation audit actor or event is invalid")
	}
	return newMDMProfileRoutingEntry(name, uuid.Nil, assignmentID, generation, route, occurredAt)
}

func newMDMProfileRoutingEntry(name FoundationEventName, actor uuid.UUID, assignmentID string, generation int64, route string, occurredAt time.Time) (Entry, error) {
	assignment, err := parseCanonicalAuditUUID(assignmentID)
	if err != nil {
		return nil, err
	}
	entry := mdmProfileRoutingEntry{name: name, actor: actor, assignment: assignment, generation: generation, route: route, occurredAt: occurredAt}
	if _, err := postgresMDMProfileRoutingEvent(entry); err != nil {
		return nil, err
	}
	return entry, nil
}

func mdmProfileUserEvent(name FoundationEventName) bool {
	return name == MDMProfileIntentSaved || name == MDMProfileRouteSelected || name == MDMProfilePPPCSaved || name == MDMProfileFileVaultSaved || name == MDMProfileDeliveryRetryRequested
}

func mdmProfileSystemEvent(name FoundationEventName) bool {
	return name == MDMProfileRouteReselected || name == MDMProfileGenerationRetired || name == MDMProfileDeclarativeRemoval
}

func postgresMDMProfileRoutingEvent(entry mdmProfileRoutingEntry) (postgresAuditRecord, error) {
	if (!mdmProfileUserEvent(entry.name) && !mdmProfileSystemEvent(entry.name)) || mdmProfileUserEvent(entry.name) != (entry.actor != uuid.Nil) || entry.assignment == uuid.Nil || entry.generation < 1 || (entry.route != "imperative" && entry.route != "declarative") || !validAuditOccurredAt(entry.occurredAt) {
		return postgresAuditRecord{}, errors.New("profile routing audit entry is invalid")
	}
	data, err := json.Marshal(struct {
		SchemaVersion uint8  `json:"schemaVersion"`
		Generation    int64  `json:"generation"`
		Route         string `json:"route"`
	}{1, entry.generation, entry.route})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(entry.name), actor: pgtype.UUID{Bytes: entry.actor, Valid: entry.actor != uuid.Nil}, subject: pgtype.UUID{Bytes: entry.assignment, Valid: true}, occurredAt: entry.occurredAt, data: data}, nil
}
