package externaldevicemetadata

import (
	"sort"
	"time"

	"github.com/google/uuid"
)

// CorrelationContext contains the state that may prevent an automatic link.
// Bindings are read-only input to this evaluator; sync never mutates them.
type CorrelationContext struct {
	ProviderConfigurationID  uuid.UUID
	SnapshotID               uuid.UUID
	EvaluatedAt              time.Time
	Bindings                 []OwnerBinding
	PriorConflictExternalIDs map[string]bool
	PriorConflictEndpointIDs map[uuid.UUID]bool
}

// Correlate evaluates the frozen four-outcome rule.  It emits one-sided
// uncorrelated rows for every external record and endpoint that has no
// high/verified result, so either inventory remains queryable on its own.
func Correlate(records []ExternalDeviceRecord, endpoints []AgentEndpointFacts, bindings []OwnerBinding) ([]CorrelationResult, error) {
	return CorrelateWithContext(records, endpoints, CorrelationContext{Bindings: bindings})
}

func CorrelateWithContext(records []ExternalDeviceRecord, endpoints []AgentEndpointFacts, correlationContext CorrelationContext) ([]CorrelationResult, error) {
	if correlationContext.ProviderConfigurationID == uuid.Nil && len(records) > 0 {
		correlationContext.ProviderConfigurationID = records[0].ProviderConfigurationID
	}
	if correlationContext.SnapshotID == uuid.Nil && len(records) > 0 {
		correlationContext.SnapshotID = records[0].SnapshotID
	}
	if correlationContext.EvaluatedAt.IsZero() {
		correlationContext.EvaluatedAt = timeNowUTC()
	}
	endpointByID := make(map[uuid.UUID]AgentEndpointFacts, len(endpoints))
	for _, endpoint := range endpoints {
		if endpoint.EndpointID == uuid.Nil {
			return nil, ErrInvalidInput
		}
		if _, exists := endpointByID[endpoint.EndpointID]; exists {
			return nil, ErrInvalidInput
		}
		endpointByID[endpoint.EndpointID] = endpoint
	}
	recordByExternalID := make(map[string]ExternalDeviceRecord, len(records))
	for _, record := range records {
		if err := record.Validate(); err != nil {
			return nil, err
		}
		if correlationContext.ProviderConfigurationID != uuid.Nil && record.ProviderConfigurationID != correlationContext.ProviderConfigurationID {
			return nil, ErrInvalidInput
		}
		if correlationContext.SnapshotID != uuid.Nil && record.SnapshotID != correlationContext.SnapshotID {
			return nil, ErrInvalidInput
		}
		if _, exists := recordByExternalID[record.ExternalDeviceID]; exists {
			return nil, ErrDuplicateExternal
		}
		recordByExternalID[record.ExternalDeviceID] = record
	}

	bindingsByExternalID := make(map[string]OwnerBinding, len(correlationContext.Bindings))
	bindingExternalByEndpoint := make(map[uuid.UUID]string, len(correlationContext.Bindings))
	for _, binding := range correlationContext.Bindings {
		if !binding.Active || binding.ExternalDeviceID == "" || binding.EndpointID == uuid.Nil {
			continue
		}
		if correlationContext.ProviderConfigurationID != uuid.Nil && binding.ProviderConfigurationID != uuid.Nil && binding.ProviderConfigurationID != correlationContext.ProviderConfigurationID {
			return nil, ErrInvalidInput
		}
		if _, exists := bindingsByExternalID[binding.ExternalDeviceID]; exists {
			return nil, ErrInvalidInput
		}
		if externalDeviceID, exists := bindingExternalByEndpoint[binding.EndpointID]; exists && externalDeviceID != binding.ExternalDeviceID {
			return nil, ErrInvalidInput
		}
		bindingsByExternalID[binding.ExternalDeviceID] = binding
		bindingExternalByEndpoint[binding.EndpointID] = binding.ExternalDeviceID
	}

	tupleRecords := make(map[string][]ExternalDeviceRecord)
	for _, record := range records {
		if tuple, complete := tupleForExternal(record); complete {
			tupleRecords[tuple.key()] = append(tupleRecords[tuple.key()], record)
		}
	}
	tupleEndpoints := make(map[string][]AgentEndpointFacts)
	for _, endpoint := range endpoints {
		if tuple, complete := tupleForEndpoint(endpoint); complete {
			tupleEndpoints[tuple.key()] = append(tupleEndpoints[tuple.key()], endpoint)
		}
	}

	results := make([]CorrelationResult, 0, len(records)+len(endpoints))
	representedExternal := make(map[string]bool, len(records))
	representedEndpoint := make(map[uuid.UUID]bool, len(endpoints))
	for _, record := range records {
		if binding, bound := bindingsByExternalID[record.ExternalDeviceID]; bound {
			endpoint, endpointExists := endpointByID[binding.EndpointID]
			// Keep the historical Owner association visible when evidence moves
			// or becomes incompatible, but represent each side separately so a
			// conflict cannot masquerade as a successful pair in persistence.
			result := newCorrelationResult(record, uuid.Nil, CorrelationConflict, ConfidenceNone)
			if endpointExists && !correlationContext.PriorConflictExternalIDs[record.ExternalDeviceID] && !correlationContext.PriorConflictEndpointIDs[binding.EndpointID] {
				if tuple, complete := tupleForExternal(record); complete {
					if candidateEndpoints := tupleEndpoints[tuple.key()]; len(candidateEndpoints) == 1 && candidateEndpoints[0].EndpointID == binding.EndpointID {
						result = newCorrelationResult(record, binding.EndpointID, CorrelationVerified, ConfidenceVerified)
					}
				}
			}
			if endpointExists {
				result.Evidence = evidenceFor(record, endpoint)
			}
			result.Evidence.Reason = correlationReason(result.Status)
			result.Evidence.Digest = evidenceDigest(result.Evidence)
			results = append(results, result)
			representedExternal[record.ExternalDeviceID] = true
			if result.Status == CorrelationVerified {
				representedEndpoint[result.EndpointID] = true
			} else if endpointExists && !representedEndpoint[binding.EndpointID] {
				endpointResult := newEndpointCorrelationResult(correlationContext.ProviderConfigurationID, correlationContext.SnapshotID, correlationContext.EvaluatedAt, binding.EndpointID, CorrelationConflict, ConfidenceNone)
				endpointResult.Evidence = result.Evidence
				results = append(results, endpointResult)
				representedEndpoint[binding.EndpointID] = true
			}
			continue
		}

		result := newCorrelationResult(record, uuid.Nil, CorrelationUncorrelated, ConfidenceNone)
		var conflictEndpoints []AgentEndpointFacts
		if tuple, complete := tupleForExternal(record); complete {
			matchingRecords := tupleRecords[tuple.key()]
			matchingEndpoints := tupleEndpoints[tuple.key()]
			sort.Slice(matchingEndpoints, func(left, right int) bool {
				return matchingEndpoints[left].EndpointID.String() < matchingEndpoints[right].EndpointID.String()
			})
			blocked := correlationContext.PriorConflictExternalIDs[record.ExternalDeviceID]
			for _, endpoint := range matchingEndpoints {
				blocked = blocked || correlationContext.PriorConflictEndpointIDs[endpoint.EndpointID]
				if boundExternalDeviceID, bound := bindingExternalByEndpoint[endpoint.EndpointID]; bound && boundExternalDeviceID != record.ExternalDeviceID {
					blocked = true
				}
			}
			if !blocked && len(matchingRecords) == 1 && len(matchingEndpoints) == 1 {
				result = newCorrelationResult(record, matchingEndpoints[0].EndpointID, CorrelationHigh, ConfidenceHigh)
				result.Evidence = evidenceFor(record, matchingEndpoints[0])
			} else if len(matchingRecords) > 1 || len(matchingEndpoints) > 1 || blocked {
				result = newCorrelationResult(record, uuid.Nil, CorrelationConflict, ConfidenceNone)
				if len(matchingEndpoints) > 0 {
					result.Evidence = evidenceFor(record, matchingEndpoints[0])
					conflictEndpoints = matchingEndpoints
				}
			}
		}
		result.Evidence.Reason = correlationReason(result.Status)
		result.Evidence.Digest = evidenceDigest(result.Evidence)
		results = append(results, result)
		representedExternal[record.ExternalDeviceID] = true
		if result.EndpointID != uuid.Nil {
			representedEndpoint[result.EndpointID] = true
		}
		for _, endpoint := range conflictEndpoints {
			if representedEndpoint[endpoint.EndpointID] {
				continue
			}
			endpointResult := newEndpointCorrelationResult(correlationContext.ProviderConfigurationID, correlationContext.SnapshotID, correlationContext.EvaluatedAt, endpoint.EndpointID, CorrelationConflict, ConfidenceNone)
			endpointResult.Evidence = evidenceFor(record, endpoint)
			endpointResult.Evidence.Reason = correlationReason(endpointResult.Status)
			endpointResult.Evidence.Digest = evidenceDigest(endpointResult.Evidence)
			results = append(results, endpointResult)
			representedEndpoint[endpoint.EndpointID] = true
		}
	}

	// An endpoint can be part of a conflict pair, in which case it is already
	// represented by that conflict.  Otherwise emit the explicit endpoint-side
	// uncorrelated row.
	for _, endpoint := range endpoints {
		if representedEndpoint[endpoint.EndpointID] {
			continue
		}
		result := newEndpointCorrelationResult(correlationContext.ProviderConfigurationID, correlationContext.SnapshotID, correlationContext.EvaluatedAt, endpoint.EndpointID, CorrelationUncorrelated, ConfidenceNone)
		result.Evidence.Reason = correlationReason(result.Status)
		result.Evidence.Digest = evidenceDigest(result.Evidence)
		results = append(results, result)
	}
	for _, record := range records {
		if representedExternal[record.ExternalDeviceID] {
			continue
		}
		result := newCorrelationResult(record, uuid.Nil, CorrelationUncorrelated, ConfidenceNone)
		result.Evidence.Reason = correlationReason(result.Status)
		result.Evidence.Digest = evidenceDigest(result.Evidence)
		results = append(results, result)
	}
	for index := range results {
		if results[index].ID == uuid.Nil {
			results[index].ID = uuid.New()
		}
	}
	sort.Slice(results, func(left, right int) bool {
		if results[left].ExternalDeviceID != results[right].ExternalDeviceID {
			return results[left].ExternalDeviceID < results[right].ExternalDeviceID
		}
		return results[left].EndpointID.String() < results[right].EndpointID.String()
	})
	return results, nil
}

// IdentityKey is the complete serial, model, operating system and version tuple
// that correlation compares. It reports false when a part is missing or invalid.
func IdentityKey(serial, model, operatingSystem, osVersion *string) (string, bool) {
	tuple, complete := tupleForExternal(ExternalDeviceRecord{SerialNumber: serial, Model: model, OperatingSystem: operatingSystem, OSVersion: osVersion})
	if !complete {
		return "", false
	}
	return tuple.key(), true
}

func newCorrelationResult(record ExternalDeviceRecord, endpointID uuid.UUID, status CorrelationStatus, confidence CorrelationConfidence) CorrelationResult {
	return CorrelationResult{
		ID:                      uuid.New(),
		ProviderConfigurationID: record.ProviderConfigurationID,
		SnapshotID:              record.SnapshotID,
		ExternalRecordID:        record.ID,
		ExternalDeviceID:        record.ExternalDeviceID,
		EndpointID:              endpointID,
		Status:                  status,
		Confidence:              confidence,
		EvaluatedAt:             record.RetrievedAt,
	}
}

func newEndpointCorrelationResult(providerConfigurationID, snapshotID uuid.UUID, evaluatedAt time.Time, endpointID uuid.UUID, status CorrelationStatus, confidence CorrelationConfidence) CorrelationResult {
	return CorrelationResult{ID: uuid.New(), ProviderConfigurationID: providerConfigurationID, SnapshotID: snapshotID, EndpointID: endpointID, Status: status, Confidence: confidence, EvaluatedAt: evaluatedAt}
}

// timeNowUTC is a variable for focused tests that need deterministic
// endpoint-only evaluation timestamps.
var timeNowUTC = func() time.Time { return time.Now().UTC() }
