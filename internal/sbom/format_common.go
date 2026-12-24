package sbom

import (
	"net/url"
	"regexp"
	"strings"
)

var spdxExpression = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]*(?: WITH [A-Za-z0-9][A-Za-z0-9.+-]*)?(?: (?:AND|OR) [A-Za-z0-9][A-Za-z0-9.+-]*(?: WITH [A-Za-z0-9][A-Za-z0-9.+-]*)?)*$`)

func validLicenceExpression(value string) bool {
	return value != "" && value != "NOASSERTION" && value != "NONE" && spdxExpression.MatchString(value)
}

func affirmativeNoLicence(value string) bool {
	return value == "NONE" || value == "None" || value == "NoneLicense"
}

func packageURL(component Component) (string, bool) {
	if (component.Kind != "formula" && component.Kind != "cask") || component.Tap == "" || component.Token == "" || component.InstalledVersion == "" || component.Tap != strings.ToLower(component.Tap) || component.Token != strings.ToLower(component.Token) {
		return "", false
	}
	parts := strings.Split(component.Tap, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	escape := func(value string) string {
		encoded := url.PathEscape(value)
		encoded = strings.ReplaceAll(encoded, "@", "%40")
		return encoded
	}
	return "pkg:brew/" + escape(parts[0]) + "/" + escape(parts[1]) + "/" + escape(component.Token) + "@" + escape(component.InstalledVersion), true
}

func componentProperties(component Component) map[string]any {
	return map[string]any{
		"brewmdm:deviceId":                      component.DeviceID,
		"brewmdm:inventoryHeadObservationId":    component.InventoryHeadObservationID,
		"brewmdm:inventoryContentObservationId": component.InventoryContentObservationID,
		"brewmdm:packageKind":                   component.Kind,
		"brewmdm:tap":                           component.Tap,
		"brewmdm:token":                         component.Token,
		"brewmdm:evidenceDigest":                component.EvidenceDigest,
		"brewmdm:evidenceContentHash":           component.EvidenceContentHash,
		"brewmdm:evidenceContentHashAlgorithm":  component.EvidenceContentHashAlgorithm,
		"brewmdm:sourceCollectionTime":          canonicalTime(component.SourceCollectionTime),
		"brewmdm:contentCollectionTime":         canonicalTime(component.ContentCollectionTime),
	}
}

func exportProperties(input MaterializeInput) map[string]any {
	result := map[string]any{
		"brewmdm:scopeType":                         input.Scope.Type,
		"brewmdm:sourceAt":                          canonicalTime(input.SourceAt),
		"brewmdm:generatedAt":                       canonicalTime(input.GeneratedAt),
		"brewmdm:maximumComponents":                 input.MaximumComponents,
		"brewmdm:componentCount":                    len(input.Components),
		"brewmdm:truncated":                         input.Truncated,
		"brewmdm:devicesInScope":                    input.Summary.DevicesInScope,
		"brewmdm:devicesRepresented":                input.Summary.DevicesRepresented,
		"brewmdm:devicesOmittedNoSnapshot":          input.Summary.DevicesOmittedNoSnapshot,
		"brewmdm:componentsOmittedRequiredEvidence": input.Summary.ComponentsOmittedRequiredEvidence,
		"brewmdm:purlsOmittedUnmappable":            input.Summary.PURLsOmittedUnmappable,
		"brewmdm:licencesNoAssertion":               input.Summary.LicencesNoAssertion,
		"brewmdm:inventorySelections":               input.Selections,
	}
	if input.Scope.Type == "device" {
		result["brewmdm:scopeDeviceId"] = input.Scope.DeviceID
	}
	if input.Summary.SourceCollectionTimeEarliest != nil {
		result["brewmdm:sourceCollectionTimeEarliest"] = canonicalTime(*input.Summary.SourceCollectionTimeEarliest)
	} else {
		result["brewmdm:sourceCollectionTimeEarliest"] = nil
	}
	if input.Summary.SourceCollectionTimeLatest != nil {
		result["brewmdm:sourceCollectionTimeLatest"] = canonicalTime(*input.Summary.SourceCollectionTimeLatest)
	} else {
		result["brewmdm:sourceCollectionTimeLatest"] = nil
	}
	return result
}
