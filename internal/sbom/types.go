package sbom

import (
	"errors"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const (
	MaximumComponents = 10_000
	ArtifactRetention = 24 * time.Hour
)

type Format string

const (
	CycloneDX17JSON Format = "cyclonedx-1.7-json"
	SPDX301JSONLD   Format = "spdx-3.0.1-jsonld"
)

type Scope struct {
	Type     string `json:"type"`
	DeviceID string `json:"deviceId,omitempty"`
}

func FleetScope() Scope { return Scope{Type: "fleet"} }
func (scope Scope) valid() bool {
	return scope.Type == "fleet" && scope.DeviceID == "" || scope.Type == "device" && canonicalid.Valid(scope.DeviceID)
}
func (format Format) valid() bool { return format == CycloneDX17JSON || format == SPDX301JSONLD }
func (format Format) contentType() string {
	if format == CycloneDX17JSON {
		return "application/vnd.cyclonedx+json"
	}
	return "application/ld+json"
}

type InventorySelection struct {
	DeviceID                      string    `json:"deviceId"`
	InventoryHeadObservationID    string    `json:"inventoryHeadObservationId"`
	InventoryContentObservationID string    `json:"inventoryContentObservationId"`
	SourceCollectionTime          time.Time `json:"sourceCollectionTime"`
	ContentCollectionTime         time.Time `json:"contentCollectionTime"`
	EvidenceDigest                string    `json:"evidenceDigest"`
	EvidenceContentHash           string    `json:"evidenceContentHash"`
	EvidenceContentHashAlgorithm  string    `json:"evidenceContentHashAlgorithm"`
}

type Component struct {
	DeviceID                      string
	InventoryHeadObservationID    string
	InventoryContentObservationID string
	SourceCollectionTime          time.Time
	ContentCollectionTime         time.Time
	EvidenceDigest                string
	EvidenceContentHash           string
	EvidenceContentHashAlgorithm  string
	Kind                          string
	Tap                           string
	Token                         string
	InstalledVersion              string
	InstalledVersionSubindex      int
	Licence                       *string
}

type ProvenanceSummary struct {
	DevicesInScope                    int        `json:"devicesInScope"`
	DevicesRepresented                int        `json:"devicesRepresented"`
	DevicesOmittedNoSnapshot          int        `json:"devicesOmittedNoSnapshot"`
	ComponentsOmittedRequiredEvidence int        `json:"componentsOmittedRequiredEvidence"`
	PURLsOmittedUnmappable            int        `json:"purlsOmittedUnmappable"`
	LicencesNoAssertion               int        `json:"licencesNoAssertion"`
	SourceCollectionTimeEarliest      *time.Time `json:"sourceCollectionTimeEarliest"`
	SourceCollectionTimeLatest        *time.Time `json:"sourceCollectionTimeLatest"`
}

type MaterializeInput struct {
	InstanceID        string
	ArtifactID        string
	Format            Format
	Scope             Scope
	SourceAt          time.Time
	GeneratedAt       time.Time
	MaximumComponents int
	Truncated         bool
	Selections        []InventorySelection
	Components        []Component
	Summary           ProvenanceSummary
}

type MaterializedDocument struct {
	Content     []byte
	ContentType string
	Summary     ProvenanceSummary
}

type Artifact struct {
	ID                     string    `json:"id"`
	Format                 Format    `json:"format"`
	Scope                  Scope     `json:"scope"`
	SigningEpoch           uint64    `json:"signingEpoch"`
	KeyFingerprint         string    `json:"keyFingerprint"`
	SourceAt               time.Time `json:"sourceAt"`
	GeneratedAt            time.Time `json:"generatedAt"`
	MaximumComponents      int       `json:"maximumComponents"`
	ComponentCount         int       `json:"componentCount"`
	Truncated              bool      `json:"truncated"`
	DocumentSHA256         string    `json:"documentSha256"`
	VerifierMetadataSHA256 string    `json:"verifierMetadataSha256"`
	BundleSHA256           string    `json:"bundleSha256"`
	Content                []byte    `json:"-"`
	ExpiresAt              time.Time `json:"expiresAt"`
}

var (
	ErrInvalidInput        = errors.New("sbom input is invalid")
	ErrUnavailable         = errors.New("sbom service is unavailable")
	ErrNotFound            = errors.New("sbom artifact is not available")
	ErrUnsupportedEvidence = errors.New("sbom evidence cannot form a conformant document")
)
