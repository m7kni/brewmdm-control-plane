// Package catalogue owns read-time policy/inventory catalogue projections and
// request lifecycle values. Display overrides are applied after eligibility.
package catalogue

import (
	"errors"
	"sort"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var ErrInvalidProjectionInput = errors.New("catalogue projection input is invalid")

const CaskSelfInstallUnavailableReason = "Cask self-install is unavailable."

// Metadata is supplied from the endpoint's accepted Homebrew observation. It
// is intentionally a narrow copy of the protocol input until the control plane
// moves to the Wave 6 protocol revision and can expose CatalogueEntryV1
// directly at this boundary.
type Metadata struct {
	Kind             string
	Identity         string
	DisplayName      string
	Description      *string
	Homepage         *string
	AvailableVersion *string
}

type Entry struct {
	Presentation                 *Presentation     `json:"presentation,omitempty"`
	Kind                         string            `json:"kind"`
	Identity                     string            `json:"identity"`
	DisplayName                  string            `json:"displayName"`
	Description                  *string           `json:"description"`
	Homepage                     *string           `json:"homepage"`
	AvailableVersion             *string           `json:"availableVersion"`
	GlobalPopularity             *GlobalPopularity `json:"globalPopularity"`
	Required                     bool              `json:"required"`
	SelfInstallable              bool              `json:"selfInstallable"`
	SelfInstallUnavailableReason *string           `json:"selfInstallUnavailableReason"`
}

type GlobalPopularityMetric string

const (
	GlobalPopularityFormulaInstallOnRequest GlobalPopularityMetric = "formula-install-on-request"
	GlobalPopularityCaskInstall             GlobalPopularityMetric = "cask-install"
)

// GlobalPopularity is a raw upstream signal rather than a BrewMDM judgement.
// Consumers can compare the count without freezing an arbitrary rare/common
// threshold into the API contract.
type GlobalPopularity struct {
	Metric         GlobalPopularityMetric `json:"metric"`
	WindowDays     int                    `json:"windowDays"`
	Installs30Days int64                  `json:"installs30Days"`
}

// ProjectionService creates a deterministic, network-free catalogue from one
// active policy, one endpoint's metadata and that endpoint's installed set.
// It cannot fetch, mutate policy, or persist an entry.
type ProjectionService struct{}

func (ProjectionService) Project(policy protocol.EffectivePolicyPayloadV2, metadata []Metadata, installed map[string]bool) ([]Entry, error) {
	if _, err := protocol.CanonicalizeEffectivePolicyPayloadV2(policy); err != nil {
		return nil, ErrInvalidProjectionInput
	}
	if installed == nil {
		installed = map[string]bool{}
	}
	entries := make([]Entry, 0, len(metadata))
	seen := make(map[string]struct{}, len(metadata))
	for _, value := range metadata {
		if !validMetadata(value) {
			return nil, ErrInvalidProjectionInput
		}
		key := value.Kind + "\x00" + value.Identity
		if _, duplicate := seen[key]; duplicate {
			return nil, ErrInvalidProjectionInput
		}
		seen[key] = struct{}{}
		if installed[key] || !permitted(policy, value.Kind, value.Identity) {
			continue
		}
		entry := Entry{
			Kind: value.Kind, Identity: value.Identity, DisplayName: value.DisplayName,
			Description: copyText(value.Description), Homepage: copyText(value.Homepage),
			AvailableVersion: copyText(value.AvailableVersion), Required: required(policy, value.Kind, value.Identity),
		}
		if value.Kind == "formula" {
			entry.SelfInstallable = true
		} else {
			reason := CaskSelfInstallUnavailableReason
			entry.SelfInstallUnavailableReason = &reason
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].DisplayName == entries[j].DisplayName {
			if entries[i].Kind == entries[j].Kind {
				return entries[i].Identity < entries[j].Identity
			}
			return entries[i].Kind < entries[j].Kind
		}
		return entries[i].DisplayName < entries[j].DisplayName
	})
	return entries, nil
}

func validMetadata(value Metadata) bool {
	if (value.Kind != "formula" && value.Kind != "cask") || value.Identity == "" || value.DisplayName == "" {
		return false
	}
	return true
}

func permitted(policy protocol.EffectivePolicyPayloadV2, kind, identity string) bool {
	section := policy.Formulae
	if kind == "cask" {
		section = policy.Casks
	}
	if contains(section.Prohibited, identity) {
		return false
	}
	return section.Admission == protocol.EffectivePolicyAdmissionV2Open || contains(section.Allowed, identity)
}

func required(policy protocol.EffectivePolicyPayloadV2, kind, identity string) bool {
	section := policy.Formulae
	if kind == "cask" {
		section = policy.Casks
	}
	return contains(section.Required, identity)
}

func contains(values []string, wanted string) bool {
	index := sort.SearchStrings(values, wanted)
	return index < len(values) && values[index] == wanted
}

func copyText(value *string) *string {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}
