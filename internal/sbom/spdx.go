package sbom

import (
	"fmt"
	"strings"
	"time"
)

const spdxContext = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

func materializeSPDX(input MaterializeInput) ([]byte, error) {
	base := "urn:uuid:" + input.ArtifactID
	creationID, creatorID, documentID, sbomID := "_:creationInfo", base+"#creator", base+"#document", base+"#sbom"
	graph := []any{
		map[string]any{"@id": creationID, "type": "CreationInfo", "specVersion": "3.0.1", "createdBy": []string{creatorID}, "created": spdxTime(input.GeneratedAt)},
		map[string]any{"spdxId": creatorID, "type": "Organization", "name": "BrewMDM", "creationInfo": creationID},
		map[string]any{"spdxId": documentID, "type": "SpdxDocument", "name": "BrewMDM SBOM " + input.ArtifactID, "rootElement": []string{sbomID}, "creationInfo": creationID},
	}
	packageIDs := make([]string, 0, len(input.Components))
	for index, component := range input.Components {
		packageID := fmt.Sprintf("%s#package-%d", base, index)
		packageIDs = append(packageIDs, packageID)
		item := map[string]any{"spdxId": packageID, "type": "software_Package", "name": component.Token, "software_copyrightText": "NOASSERTION", "creationInfo": creationID}
		if component.InstalledVersion != "" {
			item["software_packageVersion"] = component.InstalledVersion
		}
		if purl, ok := packageURL(component); ok {
			item["software_packageUrl"] = purl
		} else {
			item["software_downloadLocation"] = "NOASSERTION"
		}
		graph = append(graph, item)
		annotationID := fmt.Sprintf("%s#provenance-%d", base, index)
		statement, err := canonicalMarshal(componentProperties(component))
		if err != nil {
			return nil, err
		}
		graph = append(graph, map[string]any{"spdxId": annotationID, "type": "Annotation", "annotationType": "other", "subject": packageID, "contentType": "application/json", "statement": string(statement), "creationInfo": creationID})
		licenceID := "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense"
		if component.Licence != nil && affirmativeNoLicence(*component.Licence) {
			licenceID = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoneLicense"
		} else if component.Licence != nil && validLicenceExpression(*component.Licence) {
			licenceID = fmt.Sprintf("%s#license-%d", base, index)
			graph = append(graph, map[string]any{"spdxId": licenceID, "type": "simplelicensing_LicenseExpression", "simplelicensing_licenseExpression": *component.Licence, "creationInfo": creationID})
		}
		for _, relation := range []string{"hasDeclaredLicense", "hasConcludedLicense"} {
			graph = append(graph, map[string]any{"spdxId": fmt.Sprintf("%s#%s-%d", base, strings.ToLower(relation), index), "type": "Relationship", "relationshipType": relation, "from": packageID, "to": []string{licenceID}, "creationInfo": creationID})
		}
	}
	graph = append(graph, map[string]any{"spdxId": sbomID, "type": "software_Sbom", "element": packageIDs, "software_sbomType": []string{"analyzed"}, "creationInfo": creationID})
	exportStatement, err := canonicalMarshal(exportProperties(input))
	if err != nil {
		return nil, err
	}
	graph = append(graph, map[string]any{"spdxId": base + "#provenance", "type": "Annotation", "annotationType": "other", "subject": sbomID, "contentType": "application/json", "statement": string(exportStatement), "creationInfo": creationID})
	return canonicalMarshal(map[string]any{"@context": spdxContext, "@graph": graph})
}

func spdxTime(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05Z") }
