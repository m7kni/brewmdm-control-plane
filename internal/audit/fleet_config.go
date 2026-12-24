package audit

import (
	"encoding/json"
	"errors"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// FleetConfigResourceApplied records one fleet-as-code mutation committed by
// an apply. Its actor is the person: the one who applied in the console, or the
// one who minted the token.
const FleetConfigResourceApplied FoundationEventName = "fleet-config.resource.applied"

const (
	fleetConfigApplyScope = "fleet-config:apply"
	agentOperationsScope  = "agent:operations"
)

var fleetConfigKey = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$`)

type fleetConfigResourceAppliedEntry struct {
	actor, subject, receipt, token uuid.UUID
	kind, key, action              string
	// console is set for an apply through the console route. token is then an
	// agent credential, or nil beside the person's session.
	console *FleetConfigConsoleApply
}

type policyActivatedByAPITokenEntry struct {
	actor, subject, token uuid.UUID
}

func (fleetConfigResourceAppliedEntry) auditEntry() {}
func (policyActivatedByAPITokenEntry) auditEntry()  {}

// FleetConfigConsoleApply is one mutation of a plan applied through the console
// route. It names the person and their session, or their agent credential, and
// the repository commit and plan digest that were reviewed.
type FleetConfigConsoleApply struct {
	UserID, SessionID, AgentTokenID uuid.UUID
	ResourceID, ReceiptID           string
	Kind, Key, Action               string
	SourceRevision, PlanDigest      string
}

var (
	fleetConfigRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)
	fleetConfigDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// NewFleetConfigResourceAppliedInConsole records the console route's apply.
func NewFleetConfigResourceAppliedInConsole(applied FleetConfigConsoleApply) (Entry, error) {
	if applied.UserID == uuid.Nil || (applied.SessionID == uuid.Nil) == (applied.AgentTokenID == uuid.Nil) ||
		!fleetConfigRevision.MatchString(applied.SourceRevision) || !fleetConfigDigest.MatchString(applied.PlanDigest) {
		return nil, errors.New("fleet configuration console apply is invalid")
	}
	subject, err := parseCanonicalAuditUUID(applied.ResourceID)
	if err != nil {
		return nil, err
	}
	receipt, err := parseCanonicalAuditUUID(applied.ReceiptID)
	if err != nil {
		return nil, err
	}
	if err := checkFleetConfigResource(applied.Kind, applied.Key, applied.Action); err != nil {
		return nil, err
	}
	return fleetConfigResourceAppliedEntry{actor: applied.UserID, subject: subject, receipt: receipt, token: applied.AgentTokenID, kind: applied.Kind, key: applied.Key, action: applied.Action, console: &applied}, nil
}

// NewFleetConfigResourceApplied takes identities only: no bearer material,
// resource content or digest of a secret can be represented.
func NewFleetConfigResourceApplied(minterUserID, resourceID, receiptID, tokenID, kind, key, action string) (Entry, error) {
	ids := make([]uuid.UUID, 4)
	for i, value := range []string{minterUserID, resourceID, receiptID, tokenID} {
		parsed, err := parseCanonicalAuditUUID(value)
		if err != nil {
			return nil, err
		}
		ids[i] = parsed
	}
	if err := checkFleetConfigResource(kind, key, action); err != nil {
		return nil, err
	}
	return fleetConfigResourceAppliedEntry{actor: ids[0], subject: ids[1], receipt: ids[2], token: ids[3], kind: kind, key: key, action: action}, nil
}

func checkFleetConfigResource(kind, key, action string) error {
	switch kind {
	case "StaticGroup", "DynamicGroup", "Brewfile", "ProfileAssignment", "ADEDefinition", "Setting", "PlatformDefault", "PackageAssignment", "AppStoreAssignment":
	default:
		return errors.New("fleet configuration audit kind is invalid")
	}
	switch action {
	case "create", "update", "delete":
	case "adopt":
		if kind == "Brewfile" || kind == "ADEDefinition" {
			return errors.New("this kind cannot be adopted")
		}
	default:
		return errors.New("fleet configuration audit action is invalid")
	}
	if !fleetConfigKey.MatchString(key) {
		return errors.New("fleet configuration audit key is invalid")
	}
	return nil
}

// NewPolicyActivatedByAPIToken is the policy.activated entry for a signed
// revision a fleet-configuration apply published; it binds the token.
func NewPolicyActivatedByAPIToken(ownerUserID, policyID, tokenID string) (Entry, error) {
	ids := make([]uuid.UUID, 3)
	for i, value := range []string{ownerUserID, policyID, tokenID} {
		parsed, err := parseCanonicalAuditUUID(value)
		if err != nil {
			return nil, err
		}
		ids[i] = parsed
	}
	return policyActivatedByAPITokenEntry{actor: ids[0], subject: ids[1], token: ids[2]}, nil
}

func (entry fleetConfigResourceAppliedEntry) record() (postgresAuditRecord, error) {
	if entry.console != nil {
		return entry.consoleRecord()
	}
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		ActorKind     string `json:"actorKind"`
		ReceiptID     string `json:"receiptId"`
		TokenID       string `json:"tokenId"`
		TokenScope    string `json:"tokenScope"`
		Kind          string `json:"kind"`
		Key           string `json:"key"`
		Action        string `json:"action"`
	}{1, "api-token", entry.receipt.String(), entry.token.String(), fleetConfigApplyScope, entry.kind, entry.key, entry.action})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(FleetConfigResourceApplied), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.subject, Valid: true}, data: data}, nil
}

func (entry fleetConfigResourceAppliedEntry) consoleRecord() (postgresAuditRecord, error) {
	actorKind, sessionID, tokenID, tokenScope := "user", "", "", ""
	if entry.token == uuid.Nil {
		sessionID = entry.console.SessionID.String()
	} else {
		actorKind, tokenID, tokenScope = "api-token", entry.token.String(), agentOperationsScope
	}
	data, err := json.Marshal(struct {
		SchemaVersion  int    `json:"schemaVersion"`
		ActorKind      string `json:"actorKind"`
		ReceiptID      string `json:"receiptId"`
		SessionID      string `json:"sessionId,omitempty"`
		TokenID        string `json:"tokenId,omitempty"`
		TokenScope     string `json:"tokenScope,omitempty"`
		Kind           string `json:"kind"`
		Key            string `json:"key"`
		Action         string `json:"action"`
		SourceRevision string `json:"sourceRevision"`
		PlanDigest     string `json:"planDigest"`
	}{1, actorKind, entry.receipt.String(), sessionID, tokenID, tokenScope, entry.kind, entry.key, entry.action, entry.console.SourceRevision, entry.console.PlanDigest})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(FleetConfigResourceApplied), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.subject, Valid: true}, data: data}, nil
}

func (entry policyActivatedByAPITokenEntry) record() (postgresAuditRecord, error) {
	data, err := json.Marshal(struct {
		SchemaVersion int    `json:"schemaVersion"`
		ActorKind     string `json:"actorKind"`
		TokenID       string `json:"tokenId"`
		TokenScope    string `json:"tokenScope"`
	}{1, "api-token", entry.token.String(), fleetConfigApplyScope})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(PolicyActivated), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, subject: pgtype.UUID{Bytes: entry.subject, Valid: true}, data: data}, nil
}
