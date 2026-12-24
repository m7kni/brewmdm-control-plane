package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Automatic agent enrolment facts (#4139). The subject is the MDM enrolment.
// The database admits no token, digest, serial number or device name in them.
const (
	// MDMAgentRolloutRetryRequested is a person asking for another delivery.
	MDMAgentRolloutRetryRequested FoundationEventName = "mdm.agent-rollout.retry-requested"
	// MDMAgentRolloutTokenDelivered is the server sending a delivery's enrolment
	// token to its device.
	MDMAgentRolloutTokenDelivered FoundationEventName = "mdm.agent-rollout.token-delivered" // #nosec G101 -- an event name, not a credential.
	// MDMAgentRolloutDeliverySettled is a delivery ending, enrolled or closed.
	MDMAgentRolloutDeliverySettled FoundationEventName = "mdm.agent-rollout.delivery-settled"
)

// MDMAgentRolloutDelivery names one delivery of an enrolment token to one Mac.
type MDMAgentRolloutDelivery struct {
	Enrolment, Delivery uuid.UUID
	Attempt             int
	At                  time.Time
}

type mdmAgentRolloutEntry struct {
	event                           FoundationEventName
	fact                            MDMAgentRolloutDelivery
	actor, session, agentCredential uuid.UUID
	outcome                         string
	endpoint                        uuid.UUID
}

func (mdmAgentRolloutEntry) auditEntry() {}

// NewMDMAgentRolloutRetryRequested records a person, or an agent credential for
// its issuing Owner, asking for another delivery. Exactly one of session and
// agentCredential is set.
func NewMDMAgentRolloutRetryRequested(fact MDMAgentRolloutDelivery, actor, session, agentCredential uuid.UUID) (Entry, error) {
	if actor == uuid.Nil || (session == uuid.Nil) == (agentCredential == uuid.Nil) {
		return nil, errors.New("invalid agent rollout retry audit")
	}
	return newMDMAgentRolloutEntry(mdmAgentRolloutEntry{event: MDMAgentRolloutRetryRequested, fact: fact, actor: actor, session: session, agentCredential: agentCredential})
}

// NewMDMAgentRolloutTokenDelivered records the server answering the Mac's own
// check-in with a profile that carries a new token. It never names the token.
func NewMDMAgentRolloutTokenDelivered(fact MDMAgentRolloutDelivery) (Entry, error) {
	return newMDMAgentRolloutEntry(mdmAgentRolloutEntry{event: MDMAgentRolloutTokenDelivered, fact: fact})
}

// NewMDMAgentRolloutDeliverySettled records how a delivery ended. An enrolled
// delivery names the new agent's device; any other outcome is a close reason.
func NewMDMAgentRolloutDeliverySettled(fact MDMAgentRolloutDelivery, outcome string, endpoint uuid.UUID) (Entry, error) {
	if outcome == "" || (outcome == "enrolled") != (endpoint != uuid.Nil) {
		return nil, errors.New("invalid agent rollout settlement audit")
	}
	return newMDMAgentRolloutEntry(mdmAgentRolloutEntry{event: MDMAgentRolloutDeliverySettled, fact: fact, outcome: outcome, endpoint: endpoint})
}

func newMDMAgentRolloutEntry(entry mdmAgentRolloutEntry) (Entry, error) {
	if entry.fact.Enrolment == uuid.Nil || entry.fact.Delivery == uuid.Nil || entry.fact.Attempt <= 0 || !validAuditOccurredAt(entry.fact.At) {
		return nil, errors.New("invalid agent rollout audit")
	}
	return entry, nil
}

func (entry mdmAgentRolloutEntry) record() (postgresAuditRecord, error) {
	text := func(id uuid.UUID) string {
		if id == uuid.Nil {
			return ""
		}
		return id.String()
	}
	data, err := json.Marshal(struct {
		SchemaVersion   int    `json:"schemaVersion"`
		DeliveryID      string `json:"deliveryId"`
		Attempt         int    `json:"attempt"`
		SessionID       string `json:"sessionId,omitempty"`
		AgentCredential string `json:"agentCredentialId,omitempty"`
		Outcome         string `json:"outcome,omitempty"`
		EndpointID      string `json:"endpointId,omitempty"`
	}{1, entry.fact.Delivery.String(), entry.fact.Attempt, text(entry.session), text(entry.agentCredential), entry.outcome, text(entry.endpoint)})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType: string(entry.event), actor: pgtype.UUID{Bytes: entry.actor, Valid: entry.actor != uuid.Nil},
		subject: pgtype.UUID{Bytes: entry.fact.Enrolment, Valid: true}, occurredAt: entry.fact.At, data: data,
	}, nil
}
