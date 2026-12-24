package groups

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// ValidateCompliancePredicate permits only collected inventory and published
// attributes, not group membership, external data or posture itself.
func ValidateCompliancePredicate(ctx context.Context, tx pgx.Tx, predicate Predicate) (Predicate, error) {
	rule, err := CanonicalizeRule(Rule{Predicate: &predicate})
	if err != nil {
		return Predicate{}, err
	}
	predicate = *rule.Predicate
	switch predicate.Fact {
	case "storage_free_gb", "storage_capacity_gb":
		return predicate, nil
	}
	id, ok := customAttributeDefinitionID(predicate.Fact)
	if !strings.HasPrefix(predicate.Fact, CustomAttributeFactPrefix) || !ok {
		return Predicate{}, ErrInvalid
	}
	var raw []byte
	err = tx.QueryRow(ctx, `SELECT canonical_document FROM custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return Predicate{}, ErrInvalid
	}
	if err != nil {
		return Predicate{}, err
	}
	set, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
	if err != nil {
		return Predicate{}, err
	}
	for _, definition := range set.Definitions {
		if definition.DefinitionID != id || !slices.Contains(customAttributeOperators(definition.ValueType), predicate.Op) {
			continue
		}
		if predicate.Op != "present" && predicate.Op != "absent" {
			switch definition.ValueType {
			case "boolean":
				if predicate.Value != "true" && predicate.Value != "false" {
					return Predicate{}, ErrInvalid
				}
			case "integer":
				if !integerPattern.MatchString(predicate.Value) {
					return Predicate{}, ErrInvalid
				}
			case "date-time":
				if _, err := time.Parse(time.RFC3339, predicate.Value); err != nil {
					return Predicate{}, ErrInvalid
				}
			}
		}
		return predicate, nil
	}
	return Predicate{}, ErrInvalid
}

// ComplianceInventorySubject identifies the enrolment, its unambiguous active
// agent (if any), and only the check predicates assigned to that device.
type ComplianceInventorySubject struct {
	Enrolment  uuid.UUID
	Endpoint   uuid.UUID
	Predicates map[string]Predicate
}

// ComplianceInventoryResult exposes only the comparison, its source and its
// age. Never include reported values or Owner-entered operands in evidence.
type ComplianceInventoryResult struct {
	ObservedAt time.Time
	Verdict    Verdict
	Source     string
}

// ReadComplianceInventory applies the group predicate evaluator to the same
// stored storage and attribute readings as the group rule editor. Each source
// is loaded once per batch rather than scanning devices once per predicate.
func ReadComplianceInventory(ctx context.Context, tx pgx.Tx, subjects map[uuid.UUID]ComplianceInventorySubject, now time.Time, maximumAge time.Duration) (map[uuid.UUID]map[string]ComplianceInventoryResult, error) {
	var enrolments, endpoints []uuid.UUID
	var attributeIDs []string
	for _, subject := range subjects {
		for _, predicate := range subject.Predicates {
			switch predicate.Fact {
			case "storage_free_gb", "storage_capacity_gb":
				if subject.Endpoint != uuid.Nil {
					endpoints = append(endpoints, subject.Endpoint)
				} else if subject.Enrolment != uuid.Nil {
					enrolments = append(enrolments, subject.Enrolment)
				}
			default:
				if id, ok := customAttributeDefinitionID(predicate.Fact); ok && subject.Endpoint != uuid.Nil && !slices.Contains(attributeIDs, id) {
					attributeIDs = append(attributeIDs, id)
				}
			}
		}
	}
	mdm := map[uuid.UUID]*mdmInformation{}
	var err error
	if len(enrolments) != 0 {
		mdm, err = readAgentlessInformation(ctx, tx, enrolments, true, false)
		if err != nil {
			return nil, err
		}
	}
	storage, err := readComplianceAgentStorage(ctx, tx, endpoints)
	if err != nil {
		return nil, err
	}
	var attributes customAttributeSnapshot
	if len(attributeIDs) != 0 {
		attributes, err = readCustomAttributes(ctx, tx, attributeIDs, "endpoint")
		if err != nil {
			return nil, err
		}
	}
	usable := func(at time.Time) bool { return !at.IsZero() && !at.After(now) && now.Sub(at) <= maximumAge }
	results := make(map[uuid.UUID]map[string]ComplianceInventoryResult, len(subjects))
	for id, subject := range subjects {
		readings := attributes.readings(subject.Endpoint, usable, nil)
		facts := CurrentFacts{CustomAttributes: readings}
		information := mdm[subject.Enrolment]
		storageSource := "mdm-device-information"
		if subject.Endpoint != uuid.Nil {
			information = storage[subject.Endpoint]
			storageSource = "agent-device-facts"
		}
		if information != nil && information.storageSupported {
			if usable(information.freeAt) {
				facts.StorageFreeGB = information.free
			}
			if usable(information.capacityAt) {
				facts.StorageCapacityGB = information.capacity
			}
		}
		results[id] = make(map[string]ComplianceInventoryResult, len(subject.Predicates))
		for ruleID, predicate := range subject.Predicates {
			verdict := canonicalVerdict(Rule{Predicate: &predicate}, facts)
			if verdict == VerdictUnknown {
				continue
			}
			result := ComplianceInventoryResult{Verdict: verdict, Source: storageSource}
			switch predicate.Fact {
			case "storage_free_gb":
				result.ObservedAt = information.freeAt
			case "storage_capacity_gb":
				result.ObservedAt = information.capacityAt
			default:
				definition, _ := customAttributeDefinitionID(predicate.Fact)
				result.Source = "agent-custom-attribute"
				if attributes.definitions[definition].adminSet {
					// An authored value has no collection time: it holds until
					// changed, so the evidence is as fresh as this read.
					result.ObservedAt = now
					break
				}
				device := attributes.devices[subject.Endpoint]
				result.ObservedAt = device.latestCollected
				if readings[definition].State == "reported" {
					result.ObservedAt = device.values[definition].collectedAt
				}
			}
			results[id][ruleID] = result
		}
	}
	return results, nil
}

func readComplianceAgentStorage(ctx context.Context, tx pgx.Tx, endpoints []uuid.UUID) (map[uuid.UUID]*mdmInformation, error) {
	result := map[uuid.UUID]*mdmInformation{}
	if len(endpoints) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT head.device_id, observation.collected_at,
 observation.facts #>> '{hardware,storageFreeBytes}', observation.facts #>> '{hardware,storageCapacityBytes}'
 FROM device_fact_heads head JOIN device_fact_observations observation ON observation.id=head.observation_id
 WHERE head.device_id=ANY($1::uuid[])`, endpoints)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var at time.Time
		var free, capacity *string
		if err := rows.Scan(&id, &at, &free, &capacity); err != nil {
			return nil, err
		}
		result[id] = &mdmInformation{storageSupported: true, free: gigabytesFromBytes(free), capacity: gigabytesFromBytes(capacity), freeAt: at, capacityAt: at}
	}
	return result, rows.Err()
}
