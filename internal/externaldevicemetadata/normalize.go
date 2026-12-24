package externaldevicemetadata

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/osversion"
	"golang.org/x/text/unicode/norm"
)

const (
	maxExternalDeviceIDBytes = 256
	maxDisplayNameBytes      = 256
	maxNormalizedFieldBytes  = 256
	maxOSVersionBytes        = 128
	maxGroupIDs              = 512
	maxGroupIDBytes          = 64
)

// GraphManagedDevice is the allowlisted subset of the Microsoft Graph
// managedDevice resource.  Unknown provider fields are intentionally not
// represented and are never persisted.
type GraphManagedDevice struct {
	ID                      string  `json:"id"`
	DeviceName              *string `json:"deviceName"`
	SerialNumber            *string `json:"serialNumber"`
	Model                   *string `json:"model"`
	OperatingSystem         *string `json:"operatingSystem"`
	OSVersion               *string `json:"osVersion"`
	ManagedDeviceOwnerType  *string `json:"managedDeviceOwnerType"`
	ComplianceState         *string `json:"complianceState"`
	EnrolledDateTime        *string `json:"enrolledDateTime"`
	LastSyncDateTime        *string `json:"lastSyncDateTime"`
	DeviceEnrollmentType    *string `json:"deviceEnrollmentType"`
	AzureADDeviceID         *string `json:"azureADDeviceId"`
	DeviceRegistrationState *string `json:"deviceRegistrationState"`
}

// NormalizeManagedDevice admits one complete provider record.  A malformed
// or over-bound non-empty value fails the whole record/snapshot; no value is
// truncated or guessed.
func NormalizeManagedDevice(providerConfigurationID, snapshotID, syncRunID uuid.UUID, providerKind string, retrievedAt time.Time, input GraphManagedDevice, groupState string, groupIDs []string) (ExternalDeviceRecord, error) {
	if providerConfigurationID == uuid.Nil || snapshotID == uuid.Nil || syncRunID == uuid.Nil || providerKind != ProviderKindMicrosoftIntuneGraph || retrievedAt.IsZero() {
		return ExternalDeviceRecord{}, ErrInvalidInput
	}
	if (groupState != GroupMembershipNotCollected && groupState != GroupMembershipCollected && groupState != GroupMembershipUnavailable) ||
		(groupState == GroupMembershipCollected) != (groupIDs != nil) {
		return ExternalDeviceRecord{}, ErrInvalidInput
	}
	externalID, err := normalizeRequired(input.ID, maxExternalDeviceIDBytes, false)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	displayName, err := normalizeOptional(input.DeviceName, maxDisplayNameBytes, false)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	serial, err := normalizeOptional(input.SerialNumber, maxNormalizedFieldBytes, true)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	model, err := normalizeOptional(input.Model, maxNormalizedFieldBytes, false)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	operatingSystem, err := normalizeOptional(input.OperatingSystem, maxNormalizedFieldBytes, false)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	if operatingSystem != nil {
		canonical, canonicalErr := canonicalOperatingSystem(*operatingSystem)
		if canonicalErr != nil {
			return ExternalDeviceRecord{}, canonicalErr
		}
		operatingSystem = &canonical
	}
	osVersion, err := normalizeOptional(input.OSVersion, maxOSVersionBytes, false)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	ownerType, err := normalizeOptional(input.ManagedDeviceOwnerType, maxNormalizedFieldBytes, false)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	compliance, err := normalizeOptional(input.ComplianceState, maxNormalizedFieldBytes, false)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	enrollmentType, err := normalizeOptional(input.DeviceEnrollmentType, maxNormalizedFieldBytes, false)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	entraID, err := normalizeOptionalUUID(input.AzureADDeviceID)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	registrationState, err := normalizeOptional(input.DeviceRegistrationState, maxNormalizedFieldBytes, false)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	enrolledAt, err := normalizeOptionalTimestamp(input.EnrolledDateTime)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	lastCheckInAt, err := normalizeOptionalTimestamp(input.LastSyncDateTime)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	normalizedGroups, err := normalizeGroupIDs(groupIDs)
	if err != nil {
		return ExternalDeviceRecord{}, err
	}
	return ExternalDeviceRecord{
		ID:                      uuid.New(),
		ProviderConfigurationID: providerConfigurationID,
		ProviderKind:            providerKind,
		ExternalDeviceID:        externalID,
		SnapshotID:              snapshotID,
		SyncRunID:               syncRunID,
		RetrievedAt:             retrievedAt.UTC(),
		DisplayName:             displayName,
		SerialNumber:            serial,
		Model:                   model,
		OperatingSystem:         operatingSystem,
		OSVersion:               osVersion,
		OwnerType:               ownerType,
		ComplianceState:         compliance,
		EnrolledAt:              enrolledAt,
		LastCheckInAt:           lastCheckInAt,
		EnrollmentType:          enrollmentType,
		EntraDeviceID:           entraID,
		RegistrationState:       registrationState,
		GroupMembershipState:    groupState,
		TransitiveGroupIDs:      normalizedGroups,
	}, nil
}

func NormalizeAgentEndpointFacts(endpointID uuid.UUID, serial, model, operatingSystem, osVersion *string) (AgentEndpointFacts, error) {
	if endpointID == uuid.Nil {
		return AgentEndpointFacts{}, ErrInvalidInput
	}
	serialNumber, err := normalizeOptional(serial, maxNormalizedFieldBytes, true)
	if err != nil {
		return AgentEndpointFacts{}, err
	}
	modelIdentifier, err := normalizeOptional(model, maxNormalizedFieldBytes, false)
	if err != nil {
		return AgentEndpointFacts{}, err
	}
	osName, err := normalizeOptional(operatingSystem, maxNormalizedFieldBytes, false)
	if err != nil {
		return AgentEndpointFacts{}, err
	}
	if osName != nil {
		canonical, canonicalErr := canonicalOperatingSystem(*osName)
		if canonicalErr != nil {
			return AgentEndpointFacts{}, canonicalErr
		}
		osName = &canonical
	}
	version, err := normalizeOptional(osVersion, maxOSVersionBytes, false)
	if err != nil {
		return AgentEndpointFacts{}, err
	}
	return AgentEndpointFacts{EndpointID: endpointID, SerialNumber: serialNumber, ModelIdentifier: modelIdentifier, OperatingSystem: osName, OSVersion: version}, nil
}

func normalizeRequired(value string, maximum int, serial bool) (string, error) {
	normalized, err := normalizeString(value, maximum)
	if err != nil || normalized == "" {
		return "", ErrInvalidInput
	}
	if serial {
		return normalizeSerial(normalized)
	}
	return normalized, nil
}

func normalizeOptional(value *string, maximum int, serial bool) (*string, error) {
	if value == nil {
		return nil, nil
	}
	normalized, err := normalizeString(*value, maximum)
	if err != nil {
		return nil, err
	}
	if normalized == "" {
		return nil, nil
	}
	if serial {
		normalized, err = normalizeSerial(normalized)
		if err != nil {
			return nil, err
		}
	}
	return &normalized, nil
}

func normalizeString(value string, maximum int) (string, error) {
	if !utf8.ValidString(value) {
		return "", ErrInvalidInput
	}
	normalized := strings.TrimSpace(norm.NFC.String(value))
	if len([]byte(normalized)) > maximum || strings.ContainsRune(normalized, '\x00') {
		return "", ErrInvalidInput
	}
	for _, character := range normalized {
		if unicode.IsControl(character) {
			return "", ErrInvalidInput
		}
	}
	return normalized, nil
}

func normalizeSerial(value string) (string, error) {
	for index := 0; index < len(value); index++ {
		if value[index] > 0x7f {
			return "", ErrInvalidInput
		}
	}
	return strings.ToUpper(value), nil
}

func canonicalOperatingSystem(value string) (string, error) {
	normalized, err := normalizeString(value, maxNormalizedFieldBytes)
	if err != nil || normalized == "" {
		return "", ErrInvalidInput
	}
	switch strings.ToLower(normalized) {
	case "macos", "mac os", "os x", "osx":
		return "macos", nil
	case "windows", "windows 10", "windows 11":
		return "windows", nil
	case "linux":
		return "linux", nil
	case "ios":
		return "ios", nil
	case "ipados", "ipad os":
		return "ipados", nil
	default:
		return strings.ToLower(normalized), nil
	}
}

func normalizeOptionalUUID(value *string) (*string, error) {
	if value == nil {
		return nil, nil
	}
	normalized, err := normalizeString(*value, maxGroupIDBytes)
	if err != nil || normalized == "" {
		return nil, err
	}
	parsed, err := uuid.Parse(normalized)
	if err != nil {
		return nil, ErrInvalidInput
	}
	canonical := parsed.String()
	return &canonical, nil
}

func normalizeOptionalTimestamp(value *string) (*time.Time, error) {
	if value == nil {
		return nil, nil
	}
	normalized := strings.TrimSpace(*value)
	if normalized == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339, normalized)
	if err != nil {
		return nil, ErrInvalidInput
	}
	parsed = parsed.UTC()
	return &parsed, nil
}

func normalizeGroupIDs(values []string) ([]string, error) {
	if len(values) > maxGroupIDs {
		return nil, ErrInvalidInput
	}
	if values == nil {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		normalized, err := normalizeString(value, maxGroupIDBytes)
		if err != nil || normalized == "" {
			return nil, ErrInvalidInput
		}
		parsed, err := uuid.Parse(normalized)
		if err != nil {
			return nil, ErrInvalidInput
		}
		canonical := parsed.String()
		if _, exists := seen[canonical]; exists {
			return nil, ErrInvalidInput
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	sort.Strings(result)
	return result, nil
}

func tupleForExternal(record ExternalDeviceRecord) (identityTuple, bool) {
	if record.SerialNumber == nil || record.Model == nil || record.OperatingSystem == nil || record.OSVersion == nil || *record.SerialNumber == "" || *record.Model == "" || *record.OperatingSystem == "" || *record.OSVersion == "" {
		return identityTuple{}, false
	}
	serial, err := normalizeSerial(*record.SerialNumber)
	if err != nil {
		return identityTuple{}, false
	}
	osName, err := canonicalOperatingSystem(*record.OperatingSystem)
	if err != nil {
		return identityTuple{}, false
	}
	model, err := normalizeString(*record.Model, maxNormalizedFieldBytes)
	if err != nil || model == "" {
		return identityTuple{}, false
	}
	version, err := normalizeString(*record.OSVersion, maxOSVersionBytes)
	if err != nil || version == "" {
		return identityTuple{}, false
	}
	return identityTuple{serial: serial, model: model, operatingSystem: osName, osVersion: osversion.Canonical(version)}, true
}

func tupleForEndpoint(endpoint AgentEndpointFacts) (identityTuple, bool) {
	if endpoint.Incompatible || endpoint.SerialNumber == nil || endpoint.ModelIdentifier == nil || endpoint.OperatingSystem == nil || endpoint.OSVersion == nil || *endpoint.SerialNumber == "" || *endpoint.ModelIdentifier == "" || *endpoint.OperatingSystem == "" || *endpoint.OSVersion == "" {
		return identityTuple{}, false
	}
	serial, err := normalizeSerial(*endpoint.SerialNumber)
	if err != nil {
		return identityTuple{}, false
	}
	model, err := normalizeString(*endpoint.ModelIdentifier, maxNormalizedFieldBytes)
	if err != nil || model == "" {
		return identityTuple{}, false
	}
	osName, err := canonicalOperatingSystem(*endpoint.OperatingSystem)
	if err != nil {
		return identityTuple{}, false
	}
	version, err := normalizeString(*endpoint.OSVersion, maxOSVersionBytes)
	if err != nil || version == "" {
		return identityTuple{}, false
	}
	return identityTuple{serial: serial, model: model, operatingSystem: osName, osVersion: osversion.Canonical(version)}, true
}

type identityTuple struct {
	serial, model, operatingSystem, osVersion string
}

func (tuple identityTuple) key() string {
	return tuple.serial + "\x00" + tuple.model + "\x00" + tuple.operatingSystem + "\x00" + tuple.osVersion
}

func evidenceFor(external ExternalDeviceRecord, endpoint AgentEndpointFacts) CorrelationEvidence {
	externalTuple, externalComplete := tupleForExternal(external)
	endpointTuple, endpointComplete := tupleForEndpoint(endpoint)
	evidence := CorrelationEvidence{}
	if externalComplete && endpointComplete {
		evidence.SerialEqual = externalTuple.serial == endpointTuple.serial
		evidence.ModelEqual = externalTuple.model == endpointTuple.model
		evidence.OperatingSystemEqual = externalTuple.operatingSystem == endpointTuple.operatingSystem
		evidence.OSVersionEqual = externalTuple.osVersion == endpointTuple.osVersion
	}
	evidence.Digest = evidenceDigest(evidence)
	return evidence
}

func evidenceDigest(evidence CorrelationEvidence) []byte {
	value := fmt.Sprintf("serial=%t;model=%t;os=%t;version=%t;reason=%s", evidence.SerialEqual, evidence.ModelEqual, evidence.OperatingSystemEqual, evidence.OSVersionEqual, evidence.Reason)
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

func correlationReason(status CorrelationStatus) string {
	switch status {
	case CorrelationVerified:
		return "explicit-owner-binding"
	case CorrelationHigh:
		return "unique-full-tuple"
	case CorrelationConflict:
		return "conflicting-or-ambiguous-evidence"
	default:
		return "insufficient-evidence"
	}
}
