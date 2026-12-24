// Package externaldevicemetadata owns the control-plane seam for read-only
// device metadata reported by an external device manager.
//
// External facts are deliberately modelled separately from agent observations
// in this package.  A caller must choose which source it is rendering; there
// is no merge operation that could accidentally make an external observation
// authoritative for a BrewMDM endpoint.
package externaldevicemetadata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const (
	// ProviderKindMicrosoftIntuneGraph is the first registered runtime
	// provider.  Keep this value stable because it is persisted in snapshots.
	ProviderKindMicrosoftIntuneGraph = "microsoft_intune_graph"

	// Source labels are serialized with every source-specific read projection.
	SourceAgentObserved         = "agent-observed"
	SourceMicrosoftIntuneGraph  = ProviderKindMicrosoftIntuneGraph
	GroupMembershipNotCollected = "not_collected"
	GroupMembershipCollected    = "collected"
	GroupMembershipUnavailable  = "unavailable"
)

type CorrelationStatus string
type CorrelationConfidence string

const (
	CorrelationVerified     CorrelationStatus     = "verified"
	CorrelationHigh         CorrelationStatus     = "high"
	CorrelationUncorrelated CorrelationStatus     = "uncorrelated"
	CorrelationConflict     CorrelationStatus     = "conflict"
	ConfidenceVerified      CorrelationConfidence = "verified"
	ConfidenceHigh          CorrelationConfidence = "high"
	ConfidenceNone          CorrelationConfidence = "none"
)

var (
	ErrInvalidInput      = errors.New("external device metadata input is invalid")
	ErrUnavailable       = errors.New("external device metadata is unavailable")
	ErrUnauthorized      = errors.New("external device metadata read is unauthorized")
	ErrNotFound          = errors.New("external device metadata resource is unavailable")
	ErrDuplicateExternal = errors.New("external device metadata contains a duplicate provider identifier")
)

// ProviderConfiguration contains only identifiers and custody coordinates.
// Secret material is resolved by the provider at execution time and is never
// represented by this type.
type ProviderConfiguration struct {
	ID              uuid.UUID `json:"id"`
	ProviderKind    string    `json:"providerKind"`
	TenantID        uuid.UUID `json:"tenantId"`
	ClientID        uuid.UUID `json:"clientId"`
	SecretReference string    `json:"-"`
	SecretVersion   int64     `json:"-"`
	Enabled         bool      `json:"enabled"`
	Revision        int64     `json:"revision"`
}

type ProviderConfigurationView struct {
	ID                        uuid.UUID `json:"id"`
	ProviderKind              string    `json:"providerKind"`
	TenantID                  uuid.UUID `json:"tenantId"`
	ClientID                  uuid.UUID `json:"clientId"`
	SecretReferenceConfigured bool      `json:"secretReferenceConfigured"`
	Enabled                   bool      `json:"enabled"`
	Revision                  int64     `json:"revision"`
}

// ProviderSummary is the browser discovery shape. It intentionally omits
// tenant/client identifiers, secret custody coordinates and revisions.
type ProviderSummary struct {
	ID                        uuid.UUID `json:"id"`
	ProviderKind              string    `json:"providerKind"`
	Enabled                   bool      `json:"enabled"`
	SecretReferenceConfigured bool      `json:"secretReferenceConfigured"`
}

func (configuration ProviderConfiguration) Public() ProviderConfigurationView {
	return ProviderConfigurationView{
		ID:                        configuration.ID,
		ProviderKind:              configuration.ProviderKind,
		TenantID:                  configuration.TenantID,
		ClientID:                  configuration.ClientID,
		SecretReferenceConfigured: configuration.SecretReference != "" && configuration.SecretVersion > 0,
		Enabled:                   configuration.Enabled,
		Revision:                  configuration.Revision,
	}
}

// ExternalDeviceRecord is the normalized, bounded shape admitted from a
// provider.  It intentionally contains no raw provider response.
type ExternalDeviceRecord struct {
	ID                      uuid.UUID  `json:"id"`
	ProviderConfigurationID uuid.UUID  `json:"providerConfigurationId"`
	ProviderKind            string     `json:"providerKind"`
	ExternalDeviceID        string     `json:"externalDeviceId"`
	SnapshotID              uuid.UUID  `json:"snapshotId"`
	SyncRunID               uuid.UUID  `json:"syncRunId"`
	RetrievedAt             time.Time  `json:"retrievedAt"`
	DisplayName             *string    `json:"displayName"`
	SerialNumber            *string    `json:"serialNumber"`
	Model                   *string    `json:"model"`
	OperatingSystem         *string    `json:"operatingSystem"`
	OSVersion               *string    `json:"osVersion"`
	OwnerType               *string    `json:"ownerType"`
	ComplianceState         *string    `json:"complianceState"`
	EnrolledAt              *time.Time `json:"enrolledAt"`
	LastCheckInAt           *time.Time `json:"lastCheckInAt"`
	EnrollmentType          *string    `json:"enrollmentType"`
	EntraDeviceID           *string    `json:"entraDeviceId"`
	RegistrationState       *string    `json:"registrationState"`
	GroupMembershipState    string     `json:"groupMembershipState"`
	TransitiveGroupIDs      []string   `json:"transitiveGroupIds"`
}

// AgentEndpointFacts is the current agent-observed identity tuple used by
// correlation.  Incompatible is an explicit safety stop; it is not inferred
// from external state.
type AgentEndpointFacts struct {
	EndpointID      uuid.UUID `json:"endpointId"`
	SerialNumber    *string   `json:"serialNumber"`
	ModelIdentifier *string   `json:"modelIdentifier"`
	OperatingSystem *string   `json:"operatingSystem"`
	OSVersion       *string   `json:"osVersion"`
	Incompatible    bool      `json:"incompatible"`
}

// OwnerBinding is an immutable, versioned explicit Owner association.  The
// correlation evaluator only consumes active bindings; it never creates or
// changes one during sync.
type OwnerBinding struct {
	ID                      uuid.UUID `json:"id"`
	ProviderConfigurationID uuid.UUID `json:"providerConfigurationId"`
	ExternalDeviceID        string    `json:"externalDeviceId"`
	EndpointID              uuid.UUID `json:"endpointId"`
	Revision                int64     `json:"revision"`
	Active                  bool      `json:"active"`
}

type CorrelationEvidence struct {
	SerialEqual          bool   `json:"serialEqual"`
	ModelEqual           bool   `json:"modelEqual"`
	OperatingSystemEqual bool   `json:"operatingSystemEqual"`
	OSVersionEqual       bool   `json:"osVersionEqual"`
	Reason               string `json:"reason"`
	Digest               []byte `json:"digest,omitempty"`
}

// CorrelationResult is one explicit result for an external record, endpoint,
// or pair.  Uncorrelated is represented as one-sided rows; neither side is
// silently dropped when the other side has no counterpart.
type CorrelationResult struct {
	ID                      uuid.UUID             `json:"id"`
	ProviderConfigurationID uuid.UUID             `json:"providerConfigurationId"`
	SnapshotID              uuid.UUID             `json:"snapshotId"`
	ExternalRecordID        uuid.UUID             `json:"externalRecordId"`
	ExternalDeviceID        string                `json:"externalDeviceId,omitempty"`
	EndpointID              uuid.UUID             `json:"endpointId"`
	Status                  CorrelationStatus     `json:"status"`
	Confidence              CorrelationConfidence `json:"confidence"`
	Evidence                CorrelationEvidence   `json:"evidence"`
	EvaluatedAt             time.Time             `json:"evaluatedAt"`
}

type Snapshot struct {
	ProviderConfigurationID uuid.UUID              `json:"providerConfigurationId"`
	ProviderKind            string                 `json:"providerKind"`
	ID                      uuid.UUID              `json:"id"`
	SyncRunID               uuid.UUID              `json:"syncRunId"`
	RetrievedAt             time.Time              `json:"retrievedAt"`
	SourceDigest            []byte                 `json:"-"`
	Records                 []ExternalDeviceRecord `json:"records"`
	Correlations            []CorrelationResult    `json:"correlations"`
}

type ProviderState string

const (
	ProviderNeverConfigured ProviderState = "never_configured"
	ProviderCurrent         ProviderState = "current"
	ProviderStale           ProviderState = "stale"
	ProviderFailed          ProviderState = "failed"
)

type ProviderStatus struct {
	ProviderConfigurationID uuid.UUID     `json:"providerConfigurationId"`
	ProviderKind            string        `json:"providerKind"`
	State                   ProviderState `json:"state"`
	LastSuccessfulAt        *time.Time    `json:"lastSuccessfulAt"`
	LastAttemptAt           *time.Time    `json:"lastAttemptAt"`
	FailureClass            *string       `json:"failureClass"`
}

type ExternalDeviceView struct {
	Record      ExternalDeviceRecord `json:"record"`
	Correlation CorrelationResult    `json:"correlation"`
	Provider    ProviderStatus       `json:"provider"`
}

type ExternalDevicePage struct {
	Items    []ExternalDeviceView `json:"items"`
	Provider ProviderStatus       `json:"provider"`
}

type UncorrelatedEndpoint struct {
	EndpointID uuid.UUID             `json:"endpointId"`
	Status     CorrelationStatus     `json:"status"`
	Confidence CorrelationConfidence `json:"confidence"`
	Provider   ProviderStatus        `json:"provider"`
}

type UncorrelatedEndpointPage struct {
	Items    []UncorrelatedEndpoint `json:"items"`
	Provider ProviderStatus         `json:"provider"`
}

// AgentObservedFacts and ExternalFacts are separate fields by construction.
// AgentFacts is retained as the already-authenticated JSON observation; it is
// not decoded and merged with external fields.
type AgentObservedFacts struct {
	Source        string          `json:"source"`
	ObservationID uuid.UUID       `json:"observationId"`
	CollectedAt   time.Time       `json:"collectedAt"`
	AcceptedAt    time.Time       `json:"acceptedAt"`
	Facts         json.RawMessage `json:"facts"`
}

type ExternalFacts struct {
	Source      string               `json:"source"`
	ObservedAt  time.Time            `json:"observedAt"`
	PublishedAt *time.Time           `json:"publishedAt,omitempty"` // Import time of the matched snapshot, not a provider observation.
	Record      ExternalDeviceRecord `json:"record"`
}

type DeviceMetadataView struct {
	EndpointID  uuid.UUID           `json:"endpointId"`
	Provider    ProviderStatus      `json:"provider"`
	Agent       *AgentObservedFacts `json:"agentObserved"`
	External    *ExternalFacts      `json:"external"`
	Correlation *CorrelationResult  `json:"correlation"`
}

// Provider is the runtime inventory seam.  Implementations return only a
// normalized complete inventory; publication is performed by the control
// plane store after correlation.
type Provider interface {
	Kind() string
	Inventory(context.Context, uuid.UUID, uuid.UUID, time.Time) ([]ExternalDeviceRecord, error)
}

// Registry is the closed runtime provider registry.  The constructor below
// registers Intune/Graph as the first provider; later providers can be added
// only with a distinct, explicit kind.
type Registry struct {
	providers map[string]Provider
}

func NewRegistry(first Provider) (*Registry, error) {
	if first == nil || first.Kind() == "" {
		return nil, ErrInvalidInput
	}
	return &Registry{providers: map[string]Provider{first.Kind(): first}}, nil
}

func (registry *Registry) Provider(kind string) (Provider, bool) {
	if registry == nil || registry.providers == nil {
		return nil, false
	}
	provider, ok := registry.providers[kind]
	return provider, ok
}

func (registry *Registry) Add(provider Provider) error {
	if registry == nil || provider == nil || provider.Kind() == "" {
		return ErrInvalidInput
	}
	if registry.providers == nil {
		registry.providers = map[string]Provider{}
	}
	if _, exists := registry.providers[provider.Kind()]; exists {
		return fmt.Errorf("provider kind %q is already registered", provider.Kind())
	}
	registry.providers[provider.Kind()] = provider
	return nil
}

func (snapshot Snapshot) Validate() error {
	if snapshot.ProviderConfigurationID == uuid.Nil || snapshot.ID == uuid.Nil || snapshot.SyncRunID == uuid.Nil || snapshot.ProviderKind == "" || snapshot.RetrievedAt.IsZero() || len(snapshot.SourceDigest) != 32 {
		return ErrInvalidInput
	}
	seen := make(map[string]struct{}, len(snapshot.Records))
	for index := range snapshot.Records {
		record := snapshot.Records[index]
		if err := record.Validate(); err != nil {
			return err
		}
		if record.ProviderConfigurationID != snapshot.ProviderConfigurationID || record.ProviderKind != snapshot.ProviderKind || record.SnapshotID != snapshot.ID || record.SyncRunID != snapshot.SyncRunID {
			return ErrInvalidInput
		}
		if _, ok := seen[record.ExternalDeviceID]; ok {
			return ErrDuplicateExternal
		}
		seen[record.ExternalDeviceID] = struct{}{}
	}
	for index := range snapshot.Correlations {
		if err := snapshot.Correlations[index].Validate(); err != nil {
			return err
		}
		if snapshot.Correlations[index].ProviderConfigurationID != snapshot.ProviderConfigurationID || snapshot.Correlations[index].SnapshotID != snapshot.ID {
			return ErrInvalidInput
		}
	}
	return nil
}

func (record ExternalDeviceRecord) Validate() error {
	if record.ID == uuid.Nil || record.ProviderConfigurationID == uuid.Nil || record.ProviderKind == "" || record.ExternalDeviceID == "" || record.SnapshotID == uuid.Nil || record.SyncRunID == uuid.Nil || record.RetrievedAt.IsZero() {
		return ErrInvalidInput
	}
	if record.ProviderKind != ProviderKindMicrosoftIntuneGraph || (record.GroupMembershipState != GroupMembershipNotCollected && record.GroupMembershipState != GroupMembershipCollected && record.GroupMembershipState != GroupMembershipUnavailable) {
		return ErrInvalidInput
	}
	return nil
}

func (result CorrelationResult) Validate() error {
	if result.ID == uuid.Nil || result.ProviderConfigurationID == uuid.Nil || result.SnapshotID == uuid.Nil || result.EvaluatedAt.IsZero() {
		return ErrInvalidInput
	}
	switch result.Status {
	case CorrelationVerified:
		if result.Confidence != ConfidenceVerified || result.ExternalDeviceID == "" || result.ExternalRecordID == uuid.Nil || result.EndpointID == uuid.Nil {
			return ErrInvalidInput
		}
	case CorrelationHigh:
		if result.Confidence != ConfidenceHigh || result.ExternalDeviceID == "" || result.ExternalRecordID == uuid.Nil || result.EndpointID == uuid.Nil {
			return ErrInvalidInput
		}
	case CorrelationUncorrelated:
		if result.Confidence != ConfidenceNone || (result.ExternalDeviceID == "" && result.EndpointID == uuid.Nil) || (result.ExternalDeviceID != "" && result.EndpointID != uuid.Nil) {
			return ErrInvalidInput
		}
	case CorrelationConflict:
		externalSide := result.ExternalDeviceID != "" && result.ExternalRecordID != uuid.Nil
		partialExternalSide := (result.ExternalDeviceID == "") != (result.ExternalRecordID == uuid.Nil)
		endpointSide := result.EndpointID != uuid.Nil
		if result.Confidence != ConfidenceNone || partialExternalSide || externalSide == endpointSide {
			return ErrInvalidInput
		}
	default:
		return ErrInvalidInput
	}
	return nil
}
