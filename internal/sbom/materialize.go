package sbom

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

func Materialize(input MaterializeInput) (MaterializedDocument, error) {
	if !validUUID(input.InstanceID) || !validUUID(input.ArtifactID) || !input.Format.valid() || !input.Scope.valid() || input.MaximumComponents <= 0 || input.MaximumComponents > MaximumComponents || input.SourceAt.IsZero() || input.GeneratedAt.Before(input.SourceAt) || len(input.Components) > input.MaximumComponents || (input.Truncated && len(input.Components) != input.MaximumComponents) {
		return MaterializedDocument{}, ErrInvalidInput
	}
	normalizeInput(&input)
	if !validMaterializeEvidence(input) {
		return MaterializedDocument{}, ErrInvalidInput
	}
	var content []byte
	var err error
	switch input.Format {
	case CycloneDX17JSON:
		content, err = materializeCycloneDX(input)
	case SPDX301JSONLD:
		content, err = materializeSPDX(input)
	default:
		err = ErrInvalidInput
	}
	if err != nil {
		return MaterializedDocument{}, err
	}
	return MaterializedDocument{Content: content, ContentType: input.Format.contentType(), Summary: input.Summary}, nil
}

func normalizeInput(input *MaterializeInput) {
	input.SourceAt = input.SourceAt.UTC()
	input.GeneratedAt = input.GeneratedAt.UTC()
	if input.Selections == nil {
		input.Selections = []InventorySelection{}
	}
	if input.Components == nil {
		input.Components = []Component{}
	}
	if input.Summary.SourceCollectionTimeEarliest != nil {
		value := input.Summary.SourceCollectionTimeEarliest.UTC()
		input.Summary.SourceCollectionTimeEarliest = &value
	}
	if input.Summary.SourceCollectionTimeLatest != nil {
		value := input.Summary.SourceCollectionTimeLatest.UTC()
		input.Summary.SourceCollectionTimeLatest = &value
	}
	sort.Slice(input.Selections, func(i, j int) bool { return input.Selections[i].DeviceID < input.Selections[j].DeviceID })
	for index := range input.Selections {
		input.Selections[index].SourceCollectionTime = input.Selections[index].SourceCollectionTime.UTC()
		input.Selections[index].ContentCollectionTime = input.Selections[index].ContentCollectionTime.UTC()
	}
	for index := range input.Components {
		input.Components[index].SourceCollectionTime = input.Components[index].SourceCollectionTime.UTC()
		input.Components[index].ContentCollectionTime = input.Components[index].ContentCollectionTime.UTC()
	}
	sort.SliceStable(input.Components, func(i, j int) bool {
		left, right := input.Components[i], input.Components[j]
		return strings.Join([]string{left.DeviceID, left.Kind, left.Tap, left.Token, left.InstalledVersion, fmt.Sprintf("%010d", left.InstalledVersionSubindex)}, "\x00") < strings.Join([]string{right.DeviceID, right.Kind, right.Tap, right.Token, right.InstalledVersion, fmt.Sprintf("%010d", right.InstalledVersionSubindex)}, "\x00")
	})
}

func validMaterializeEvidence(input MaterializeInput) bool {
	selections := make(map[string]InventorySelection, len(input.Selections))
	for _, selection := range input.Selections {
		if !validUUID(selection.DeviceID) || !validUUID(selection.InventoryHeadObservationID) || !validUUID(selection.InventoryContentObservationID) ||
			selection.SourceCollectionTime.IsZero() || selection.ContentCollectionTime.IsZero() || !lowerHexDigest(selection.EvidenceDigest) ||
			selection.EvidenceContentHash == "" || selection.EvidenceContentHashAlgorithm == "" {
			return false
		}
		if _, duplicate := selections[selection.DeviceID]; duplicate {
			return false
		}
		selections[selection.DeviceID] = selection
	}
	if input.Scope.Type == "device" && (len(input.Selections) != 1 || input.Selections[0].DeviceID != input.Scope.DeviceID) {
		return false
	}
	purlsOmitted, licencesNoAssertion := 0, 0
	for _, component := range input.Components {
		selection, ok := selections[component.DeviceID]
		if !ok || component.InventoryHeadObservationID != selection.InventoryHeadObservationID ||
			component.InventoryContentObservationID != selection.InventoryContentObservationID ||
			!component.SourceCollectionTime.Equal(selection.SourceCollectionTime) || !component.ContentCollectionTime.Equal(selection.ContentCollectionTime) ||
			component.EvidenceDigest != selection.EvidenceDigest || component.EvidenceContentHash != selection.EvidenceContentHash ||
			component.EvidenceContentHashAlgorithm != selection.EvidenceContentHashAlgorithm ||
			(component.Kind != "formula" && component.Kind != "cask") || component.Tap == "" || component.Token == "" || component.InstalledVersionSubindex < 0 {
			return false
		}
		if _, ok := packageURL(component); !ok {
			purlsOmitted++
		}
		if component.Licence == nil || (!affirmativeNoLicence(*component.Licence) && !validLicenceExpression(*component.Licence)) {
			licencesNoAssertion++
		}
	}
	if input.Summary.PURLsOmittedUnmappable != purlsOmitted || input.Summary.LicencesNoAssertion != licencesNoAssertion {
		return false
	}
	return validMaterializeSummary(input.Summary, input.Selections)
}

func validMaterializeSummary(summary ProvenanceSummary, selections []InventorySelection) bool {
	if summary.DevicesInScope < 0 || summary.DevicesRepresented != len(selections) || summary.DevicesOmittedNoSnapshot < 0 ||
		summary.DevicesRepresented+summary.DevicesOmittedNoSnapshot != summary.DevicesInScope || summary.ComponentsOmittedRequiredEvidence < 0 {
		return false
	}
	if len(selections) == 0 {
		return summary.SourceCollectionTimeEarliest == nil && summary.SourceCollectionTimeLatest == nil
	}
	earliest, latest := selections[0].SourceCollectionTime, selections[0].SourceCollectionTime
	for _, selection := range selections[1:] {
		if selection.SourceCollectionTime.Before(earliest) {
			earliest = selection.SourceCollectionTime
		}
		if selection.SourceCollectionTime.After(latest) {
			latest = selection.SourceCollectionTime
		}
	}
	return summary.SourceCollectionTimeEarliest != nil && summary.SourceCollectionTimeLatest != nil &&
		summary.SourceCollectionTimeEarliest.Equal(earliest) && summary.SourceCollectionTimeLatest.Equal(latest)
}

func canonicalMarshal(value any) ([]byte, error) {
	return CanonicalJSON(value)
}

func canonicalTime(value time.Time) string { return value.UTC().Format(time.RFC3339Nano) }

func validUUID(value string) bool { return canonicalid.Valid(value) }

func componentReference(component Component) string {
	return "urn:uuid:" + uuid.NewSHA1(uuid.NameSpaceURL, []byte(strings.Join([]string{component.DeviceID, component.Kind, component.Tap, component.Token, component.InstalledVersion, fmt.Sprint(component.InstalledVersionSubindex)}, "\x00"))).String()
}
