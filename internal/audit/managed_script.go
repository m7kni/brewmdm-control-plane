package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Administrator script facts (#2938). Each names the script as its subject and
// the browser session or agent credential that acted. None records a script
// body, a parameter value, a device output or a request body: only the script,
// its revision number, the closed frequency and counts.
const (
	ManagedScriptRevisionCreated  FoundationEventName = "managed-script.revision-created"
	ManagedScriptAssignmentChange FoundationEventName = "managed-script.assignment-changed"
	ManagedScriptRunRequested     FoundationEventName = "managed-script.run-requested"
)

// ManagedScript is one script fact. Event selects which optional fields apply;
// NewManagedScript validates the combination.
type ManagedScript struct {
	Event           FoundationEventName
	Actor           uuid.UUID
	Session         uuid.UUID
	AgentCredential uuid.UUID // token ID of an agent grant, instead of Session
	AgentUse        uuid.UUID // the exact admitted grant use, with AgentCredential
	Script          uuid.UUID
	Revision        int64
	GroupCount      int
	DeviceCount     int
	Item            uuid.UUID // the catalogue item of a run asked for on one Mac, with Enrolment
	Enrolment       uuid.UUID
	At              time.Time
}

type managedScriptEntry struct{ fact ManagedScript }

func (managedScriptEntry) auditEntry() {}

// NewManagedScript validates the closed fact set.
func NewManagedScript(fact ManagedScript) (Entry, error) {
	if !validManagedScript(fact) {
		return nil, errors.New("invalid managed script audit")
	}
	return managedScriptEntry{fact}, nil
}

// ManagedScriptRunDecision links one queued manual script run request to its
// approval basis (the approving managed_script_assignments.id, or null for a
// fleet-wide scripts.manage one-off approval) and the requester's effective
// assignment covering the target Mac. It carries no script body, parameter
// values or output.
type ManagedScriptRunDecision struct {
	Actor      uuid.UUID
	RequestID  uuid.UUID
	Target     uuid.UUID
	Assignment uuid.NullUUID
	Approval   uuid.NullUUID
	TokenUse   uuid.NullUUID
	At         time.Time
}

// NewManagedScriptRunDecision builds the queue-time access.delivery.decision
// audit entry paired with managed-script.run-requested.
func NewManagedScriptRunDecision(fact ManagedScriptRunDecision) (Entry, error) {
	if fact.Actor == uuid.Nil {
		return nil, errors.New("invalid managed script run decision audit")
	}
	return NewAccessDeliveryDecision(AccessDeliveryDecisionFact{
		Actor:      uuid.NullUUID{UUID: fact.Actor, Valid: true},
		RequestID:  fact.RequestID,
		Target:     fact.Target,
		Assignment: fact.Assignment,
		Approval:   fact.Approval,
		TokenUse:   fact.TokenUse,
		Reason:     AccessDeliveryAllowed,
		At:         fact.At.UTC(),
	})
}

func validManagedScript(f ManagedScript) bool {
	if f.Actor == uuid.Nil || f.Script == uuid.Nil || !validAuditOccurredAt(f.At) ||
		(f.Session == uuid.Nil) == (f.AgentCredential == uuid.Nil) || (f.AgentUse != uuid.Nil) != (f.AgentCredential != uuid.Nil) {
		return false
	}
	if (f.Item == uuid.Nil) != (f.Enrolment == uuid.Nil) || (f.Item != uuid.Nil && (f.Event != ManagedScriptRunRequested || f.DeviceCount != 1)) {
		return false
	}
	switch f.Event {
	case ManagedScriptRevisionCreated:
		return f.Revision >= 1 && f.Revision <= 1<<53-1 && f.GroupCount == 0 && f.DeviceCount == 0
	case ManagedScriptAssignmentChange:
		return f.Revision == 0 && f.GroupCount >= 0 && f.DeviceCount == 0
	case ManagedScriptRunRequested:
		return f.Revision >= 1 && f.Revision <= 1<<53-1 && f.GroupCount == 0 && f.DeviceCount >= 1
	default:
		return false
	}
}

func (e managedScriptEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validManagedScript(f) {
		return postgresAuditRecord{}, errors.New("invalid managed script audit")
	}
	data := map[string]any{"schemaVersion": 1, "scriptId": f.Script.String()}
	if f.AgentCredential != uuid.Nil {
		data["agentCredentialId"], data["agentUseId"] = f.AgentCredential.String(), f.AgentUse.String()
	} else {
		data["sessionId"] = f.Session.String()
	}
	switch f.Event {
	case ManagedScriptRevisionCreated:
		data["revision"] = f.Revision
	case ManagedScriptAssignmentChange:
		data["groupCount"] = f.GroupCount
	case ManagedScriptRunRequested:
		data["revision"], data["deviceCount"] = f.Revision, f.DeviceCount
		if f.Item != uuid.Nil {
			data["itemId"], data["enrolmentId"] = f.Item.String(), f.Enrolment.String()
		}
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(f.Event), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, subject: pgtype.UUID{Bytes: f.Script, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
