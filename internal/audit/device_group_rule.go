package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// DeviceGroupRuleChanged is a device group's membership rule being set or
// replaced (#1730). The group is the subject and the person who made the edit,
// or whose agent credential made it, the actor. The fact carries the digest of
// the stored rule, which an evaluation of it also records, and never the rule.
const DeviceGroupRuleChanged FoundationEventName = "device-group.rule.changed"

// The changes to a rule. Saving the rule a group already has is not one.
const (
	DeviceGroupRuleSet      = "set"
	DeviceGroupRuleReplaced = "replaced"
)

// DeviceGroupRule is one such fact. AgentCredential is the token ID of an agent
// grant and is nil for a browser session or a fleet configuration apply.
type DeviceGroupRule struct {
	Actor           uuid.UUID
	Group           uuid.UUID
	Change          string
	RuleDigest      [32]byte
	AgentCredential uuid.UUID
	At              time.Time
}

type deviceGroupRuleEntry struct{ fact DeviceGroupRule }

func (deviceGroupRuleEntry) auditEntry() {}

// NewDeviceGroupRule validates the closed fact.
func NewDeviceGroupRule(fact DeviceGroupRule) (Entry, error) {
	if !validDeviceGroupRule(fact) {
		return nil, errors.New("invalid device group rule audit")
	}
	return deviceGroupRuleEntry{fact}, nil
}

func validDeviceGroupRule(f DeviceGroupRule) bool {
	return f.Actor != uuid.Nil && f.Group != uuid.Nil && f.RuleDigest != [32]byte{} && validAuditOccurredAt(f.At) &&
		(f.Change == DeviceGroupRuleSet || f.Change == DeviceGroupRuleReplaced)
}

func (e deviceGroupRuleEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validDeviceGroupRule(f) {
		return postgresAuditRecord{}, errors.New("invalid device group rule audit")
	}
	data := map[string]any{"schemaVersion": 1, "change": f.Change, "ruleDigest": hex.EncodeToString(f.RuleDigest[:])}
	if f.AgentCredential != uuid.Nil {
		data["agentCredentialId"] = f.AgentCredential.String()
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(DeviceGroupRuleChanged), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, subject: pgtype.UUID{Bytes: f.Group, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
