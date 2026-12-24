// Package softwareupdate owns source-side DDM update catalogue and campaign evidence.
package softwareupdate

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

const CatalogueURL = "https://gdmf.apple.com/v2/pmv"
const MaximumCatalogueBytes = 1 << 20

type LocalDateTime string

// ParseLocalDateTime is the shared device-local deadline reading.
func ParseLocalDateTime(value string) (LocalDateTime, error) {
	parsed, err := updateenforcement.ParseLocalDateTime(value)
	return LocalDateTime(parsed), err
}

// compareVersions compares canonical integer components without machine-integer overflow.
func compareVersions(a, b string) (int, error) {
	return updateenforcement.CompareVersions(a, b)
}

type MemberPhase string
type MemberDisposition string

const (
	PhasePending            MemberPhase       = "pending"
	PhaseBase               MemberPhase       = "base"
	PhaseTarget             MemberPhase       = "target"
	PhaseCompliant          MemberPhase       = "compliant"
	PhaseAlreadyNewer       MemberPhase       = "already-newer"
	PhaseWithdrawn          MemberPhase       = "withdrawn"
	DispositionEnforced     MemberDisposition = "enforced"
	DispositionCompliant    MemberDisposition = "compliant"
	DispositionAlreadyNewer MemberDisposition = "already-newer"
)

type TargetChoice struct {
	ProductVersion      string  `json:"productVersion"`
	BuildSelection      string  `json:"buildSelection"`
	Build               *string `json:"build"`
	ProductVersionExtra *string `json:"productVersionExtra"`
	PrerequisiteBuild   *string `json:"prerequisiteBuild"`
}

func (target TargetChoice) validate() error {
	if cmp, err := compareVersions(target.ProductVersion, "27"); err != nil || cmp < 0 {
		return errors.New("unsupported update target")
	}
	switch target.BuildSelection {
	case "version-only":
		if target.Build != nil || target.ProductVersionExtra != nil || target.PrerequisiteBuild != nil {
			return errors.New("invalid ordinary target")
		}
	case "supplemental-build":
		if target.Build == nil || *target.Build == "" || target.ProductVersionExtra == nil || *target.ProductVersionExtra == "" || target.PrerequisiteBuild == nil || *target.PrerequisiteBuild == "" {
			return errors.New("invalid supplemental target")
		}
	default:
		return errors.New("invalid build selection")
	}
	return nil
}

type Evidence[T any] struct {
	State      string     `json:"state"`
	Value      *T         `json:"value"`
	ObservedAt *time.Time `json:"observedAt"`
	ReportID   *string    `json:"reportId"`
}

// DeviceUpdateFacts preserves the accepted typed projection and immutable report receipts.
// Catalogue is the selected validated snapshot used to establish exact applicable builds.
type DeviceUpdateFacts struct {
	EnrolmentID      string
	DeviceFacts      statusfacts.DeviceFacts
	ReportReceivedAt map[string]time.Time
	Catalogue        Catalogue
	At               time.Time
	family           string // set by the mixed-family update preview
}

type ReleaseSource struct {
	SourceSet        string   `json:"sourceSet"`
	PostingDate      string   `json:"postingDate"`
	ExpirationDate   string   `json:"expirationDate"`
	SupportedDevices []string `json:"supportedDevices"`
}
type Release struct {
	OSFamily            string          `json:"osFamily"`
	ProductVersion      string          `json:"productVersion"`
	Build               string          `json:"build"`
	ProductVersionExtra *string         `json:"productVersionExtra"`
	PrerequisiteBuild   *string         `json:"prerequisiteBuild"`
	Sources             []ReleaseSource `json:"sources"`
}
type Catalogue struct {
	ParserVersion int       `json:"parserVersion"`
	Releases      []Release `json:"releases"`
	fetchedAt     time.Time // Set only when reading the current currency snapshot.
}
type ApplicableRelease struct {
	Release               Release `json:"release"`
	Available             bool    `json:"available"`
	PrerequisiteSatisfied *bool   `json:"prerequisiteSatisfied"`
}

func itemEvidence[T any](document statusfacts.DeviceFacts, name string) (Evidence[T], error) {
	for _, item := range document.Items {
		if item.StatusItem != name {
			continue
		}
		result := Evidence[T]{State: item.State, ObservedAt: item.ObservedAt, ReportID: item.ReportID}
		if item.State == "reported" {
			var value T
			if err := json.Unmarshal(item.Value, &value); err != nil {
				return Evidence[T]{}, errors.New("invalid typed update evidence")
			}
			result.Value = &value
		}
		return result, nil
	}
	return Evidence[T]{State: "unreported"}, nil
}
