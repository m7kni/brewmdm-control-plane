package httpapi

import (
	"maps"
	"strings"
)

func addMatchingExportOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	for _, entry := range []struct {
		path, method string
		columns      []string
	}{
		{"/api/v1/devices", "get", deviceCSVColumns},
		{"/api/v1/inventory/homebrew/package-rollups", "get", packageCSVColumns},
		{"/api/v1/operations", "get", operationCSVColumns},
		{"/api/v1/directory-users/search", "post", peopleCSVColumns},
		{"/api/v1/device-groups", "get", groupCSVColumns},
	} {
		path, _ := paths[entry.path].(map[string]any)
		operation, _ := path[entry.method].(map[string]any)
		responses, _ := operation["responses"].(map[string]any)
		response, _ := responses["200"].(map[string]any)
		content, ok := response["content"].(map[string]any)
		if !ok {
			continue
		}
		content["text/csv"] = map[string]any{"schema": map[string]any{"type": "string"}}
		headers, _ := response["headers"].(map[string]any)
		headers = maps.Clone(headers)
		if headers == nil {
			headers = make(map[string]any)
		}
		headers["BrewMDM-Export-Rows"] = map[string]any{"description": "Number of data rows in the CSV (excluding its header)", "schema": map[string]any{"type": "integer", "minimum": 0}}
		headers["BrewMDM-Export-Capped"] = map[string]any{"description": "Whether a server limit stopped the export before the source ended", "schema": map[string]any{"type": "boolean"}}
		response["headers"] = headers
		description, _ := operation["description"].(string)
		description += " Send exactly Accept: text/csv to export matching rows without a cursor. The export uses the same filters and credential as JSON. Where a scoped read token is accepted, the same scoped filters and projection apply. Export count and cap headers are present only on CSV responses."
		if entry.path == "/api/v1/devices" {
			description += " The session and full-access agent CSV excludes devices hidden by the MDM inactivity preference unless showHidden=1 is supplied. This option is not accepted on JSON or scoped-token reads. A capped CSV reports only the data rows in the file, not the total matching count."
		}
		operation["description"] = strings.TrimSpace(description)
		columns := "When exporting CSV, optionally select these columns as a comma-separated list in output order: " + strings.Join(entry.columns, ", ") + ". The default is all exportable columns for the credential."
		if _, scoped := operation["x-brewmdm-required-token-scope"]; scoped && entry.path == "/api/v1/devices" {
			columns += " For a scoped read token the available columns are: " + strings.Join(scopedDeviceCSVColumns, ", ") + "."
		}
		parameter := map[string]any{"name": matchingColumnsHeader, "in": "header", "required": false, "description": columns, "schema": map[string]any{"type": "string"}}
		switch parameters := operation["parameters"].(type) {
		case []map[string]any:
			operation["parameters"] = append(parameters, parameter)
		case []any:
			operation["parameters"] = append(parameters, parameter)
		case nil:
			operation["parameters"] = []map[string]any{parameter}
		}
	}
}
