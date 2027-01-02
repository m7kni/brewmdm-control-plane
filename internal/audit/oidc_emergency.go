package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// OIDC emergency Owner and startup binding facts (#1666). Each carries only
// local actor and row identifiers, the emergency generation or connection
// revision and a closed outcome. No subject, claim content, token, code or
// URL is representable here.
const (
	OIDCEmergencyBootstrapped FoundationEventName = "oidc.emergency.bootstrapped"
	OIDCEmergencySignedIn     FoundationEventName = "oidc.emergency.signed-in"
	OIDCEmergencyElevated     FoundationEventName = "oidc.emergency.elevated"
	OIDCEmergencyAcknowledged FoundationEventName = "oidc.emergency.acknowledged"
	OIDCEmergencyDenied       FoundationEventName = "oidc.emergency.denied"
	OIDCBindingReplaced       FoundationEventName = "oidc.binding.replaced"
)

// OIDCEmergencyDenialOutcome is the closed reason a verified assertion of the
// reserved subject was refused.
type OIDCEmergencyDenialOutcome string

const (
	OIDCEmergencyEntitlementMissing   OIDCEmergencyDenialOutcome = "entitlement-missing"
	OIDCEmergencyEntitlementAmbiguous OIDCEmergencyDenialOutcome = "entitlement-ambiguous"
	OIDCEmergencyStaleGeneration      OIDCEmergencyDenialOutcome = "stale-generation"
)

// OIDCBindingChange is the closed class of a deployment binding change.
type OIDCBindingChange string

const (
	OIDCBindingInitialised OIDCBindingChange = "initialised"
	OIDCBindingAdopted     OIDCBindingChange = "adopted"
	OIDCBindingTrust       OIDCBindingChange = "trust"
	OIDCBindingSelector    OIDCBindingChange = "selector"
	OIDCBindingNamespace   OIDCBindingChange = "namespace"
)

type oidcEmergencyEntry struct {
	name       FoundationEventName
	actor      uuid.UUID
	subject    uuid.UUID
	generation int64
	revision   int64
	outcome    OIDCEmergencyDenialOutcome
	change     OIDCBindingChange
}

func (oidcEmergencyEntry) auditEntry() {}

// NewOIDCEmergencyUse records emergency bootstrap, sign-in or elevation by the
// protected Owner, who is both actor and subject.
func NewOIDCEmergencyUse(name FoundationEventName, userID string, generation int64) (Entry, error) {
	switch name {
	case OIDCEmergencyBootstrapped, OIDCEmergencySignedIn, OIDCEmergencyElevated:
	default:
		return nil, errors.New("OIDC emergency use audit event is invalid")
	}
	user, err := parseCanonicalAuditUUID(userID)
	if err != nil || generation < 1 {
		return nil, errors.New("OIDC emergency use audit entry is invalid")
	}
	return oidcEmergencyEntry{name: name, actor: user, subject: user, generation: generation}, nil
}

// NewOIDCEmergencyDenied records a verified assertion of the reserved subject
// that was refused. userID is the protected Owner when one exists, else empty.
func NewOIDCEmergencyDenied(userID string, generation int64, outcome OIDCEmergencyDenialOutcome) (Entry, error) {
	switch outcome {
	case OIDCEmergencyEntitlementMissing, OIDCEmergencyEntitlementAmbiguous, OIDCEmergencyStaleGeneration:
	default:
		return nil, errors.New("OIDC emergency denial outcome is invalid")
	}
	if generation < 1 {
		return nil, errors.New("OIDC emergency denial audit entry is invalid")
	}
	entry := oidcEmergencyEntry{name: OIDCEmergencyDenied, generation: generation, outcome: outcome}
	if userID != "" {
		user, err := parseCanonicalAuditUUID(userID)
		if err != nil {
			return nil, errors.New("OIDC emergency denial actor is invalid")
		}
		entry.actor, entry.subject = user, user
	}
	return entry, nil
}

// NewOIDCBindingReplaced records a deployment binding change. It has no user
// actor: the deployment authority acted, and the subject is the active
// connection namespace after the change.
func NewOIDCBindingReplaced(connectionID string, revision, generation int64, change OIDCBindingChange) (Entry, error) {
	switch change {
	case OIDCBindingInitialised, OIDCBindingAdopted, OIDCBindingTrust, OIDCBindingSelector, OIDCBindingNamespace:
	default:
		return nil, errors.New("OIDC binding change is invalid")
	}
	connection, err := parseCanonicalAuditUUID(connectionID)
	if err != nil || revision < 1 || generation < 1 {
		return nil, errors.New("OIDC binding audit entry is invalid")
	}
	return oidcEmergencyEntry{name: OIDCBindingReplaced, subject: connection, revision: revision, generation: generation, change: change}, nil
}

// NewOIDCEmergencyAcknowledgement identifies the Owner and the exact retained
// emergency-use event they reviewed. It carries no assertion or account details.
func NewOIDCEmergencyAcknowledgement(ownerID, eventID string) (Entry, error) {
	owner, err := parseCanonicalAuditUUID(ownerID)
	if err != nil {
		return nil, errors.New("emergency acknowledgement actor is invalid")
	}
	event, err := parseCanonicalAuditUUID(eventID)
	if err != nil {
		return nil, errors.New("emergency acknowledgement subject is invalid")
	}
	return oidcEmergencyEntry{name: OIDCEmergencyAcknowledged, actor: owner, subject: event}, nil
}

func (entry oidcEmergencyEntry) record() (postgresAuditRecord, error) {
	data := map[string]any{"generation": entry.generation}
	switch entry.name {
	case OIDCEmergencyBootstrapped, OIDCEmergencySignedIn, OIDCEmergencyElevated:
		if entry.actor == uuid.Nil || entry.subject != entry.actor {
			return postgresAuditRecord{}, errors.New("OIDC emergency use audit entry is invalid")
		}
	case OIDCEmergencyAcknowledged:
		if entry.actor == uuid.Nil || entry.subject == uuid.Nil {
			return postgresAuditRecord{}, errors.New("emergency acknowledgement audit entry is invalid")
		}
		delete(data, "generation")
	case OIDCEmergencyDenied:
		data["outcome"] = string(entry.outcome)
	case OIDCBindingReplaced:
		if entry.subject == uuid.Nil || entry.actor != uuid.Nil {
			return postgresAuditRecord{}, errors.New("OIDC binding audit entry is invalid")
		}
		data["revision"], data["change"] = entry.revision, string(entry.change)
	default:
		return postgresAuditRecord{}, errors.New("OIDC emergency audit event is invalid")
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	record := postgresAuditRecord{eventType: string(entry.name), data: encoded}
	if entry.actor != uuid.Nil {
		record.actor = pgtype.UUID{Bytes: entry.actor, Valid: true}
	}
	if entry.subject != uuid.Nil {
		record.subject = pgtype.UUID{Bytes: entry.subject, Valid: true}
	}
	return record, nil
}
