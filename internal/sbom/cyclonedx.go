package sbom

import (
	"fmt"
	"sort"
	"strconv"
)

func materializeCycloneDX(input MaterializeInput) ([]byte, error) {
	export := exportProperties(input)
	exportList := make([]map[string]string, 0, len(export))
	for name, value := range export {
		var text string
		if name == "brewmdm:inventorySelections" {
			canonical, err := canonicalMarshal(value)
			if err != nil {
				return nil, err
			}
			text = string(canonical)
		} else {
			switch typed := value.(type) {
			case nil:
				text = ""
			case bool:
				text = strconv.FormatBool(typed)
			case int:
				text = strconv.Itoa(typed)
			default:
				text = fmt.Sprint(typed)
			}
		}
		exportList = append(exportList, map[string]string{"name": name, "value": text})
	}
	sort.Slice(exportList, func(i, j int) bool { return exportList[i]["name"] < exportList[j]["name"] })

	components := make([]map[string]any, 0, len(input.Components))
	for _, component := range input.Components {
		properties := componentProperties(component)
		propertyList := make([]map[string]string, 0, len(properties))
		for name, value := range properties {
			propertyList = append(propertyList, map[string]string{"name": name, "value": fmt.Sprint(value)})
		}
		sort.Slice(propertyList, func(i, j int) bool { return propertyList[i]["name"] < propertyList[j]["name"] })
		item := map[string]any{
			"type": "application", "bom-ref": componentReference(component), "name": component.Token,
			"properties": propertyList,
		}
		if component.InstalledVersion != "" {
			item["version"] = component.InstalledVersion
		}
		if purl, ok := packageURL(component); ok {
			item["purl"] = purl
		}
		if component.Licence != nil && validLicenceExpression(*component.Licence) {
			item["licenses"] = []map[string]any{{"expression": *component.Licence}}
		}
		components = append(components, item)
	}
	document := map[string]any{
		"$schema":   "http://cyclonedx.org/schema/bom-1.7.schema.json",
		"bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": "urn:uuid:" + input.ArtifactID,
		"version":    1,
		"metadata":   map[string]any{"timestamp": canonicalTime(input.GeneratedAt), "properties": exportList},
		"components": components,
	}
	return canonicalMarshal(document)
}
