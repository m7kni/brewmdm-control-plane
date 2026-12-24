package httpapi

import (
	"reflect"
	"strings"
	"testing"
)

func TestWaveSixOpenAPIIncludesClosedCatalogueAndReportContracts(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addCatalogueOpenAPI(document)
	addAgentCatalogueOpenAPI(document)
	addWaveSixDepthOpenAPI(document, true, true)
	addReportOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{
		"/api/v1/catalogue", "/api/v1/catalogue/requests", "/api/v1/catalogue/requests/{requestId}/approve", "/api/v1/catalogue/requests/{requestId}/rebase", "/api/v1/catalogue/requests/{requestId}/reject", "/api/v1/catalogue/requests/{requestId}/withdraw",
		"/agent/v1/catalogue/query", "/agent/v1/catalogue/self-installs", "/agent/v1/catalogue/requests",
		"/api/v1/device-enrollment/claims", "/api/v1/devices/{deviceId}/inventory/homebrew/history", "/api/v1/devices/{deviceId}/inventory/homebrew/history/diff", "/api/v1/inventory/homebrew/packages", "/api/v1/inventory/homebrew/packages/history", "/api/v1/devices/{deviceId}/compliance/homebrew/history", "/api/v1/devices/{deviceId}/timeline", "/api/v1/devices/{deviceId}/packages/adoption",
		"/api/v1/reports", "/api/v1/reports/{type}", "/api/v1/report-recipients", "/api/v1/report-schedules", "/api/v1/report-schedules/{scheduleId}", "/api/v1/report-schedules/next-run",
	} {
		if paths[path] == nil {
			t.Fatalf("Wave 6 OpenAPI omits %s", path)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"CatalogueEntryV1", "CatalogueRequestV1", "CatalogueRequestListV1", "AgentCatalogueEntryV1", "AgentCatalogueQueryResponseV1", "AgentCatalogueSelfInstallAcceptedV1", "EnrollmentClaimQueuePageV1", "InventoryPackageChangeV1", "InventoryHistoryItemV1", "InventoryHistoryPageV1", "InventoryHistoryDiffV1", "PackageCurrentDeviceV1", "PackageCurrentDevicePageV1", "PackageHistoryEventV1", "PackageHistoryEventPageV1", "ComplianceHistoryPageV1", "DeviceTimelinePageV1", "PackageAdoptionItemV1", "PackageAdoptionPageV1", "ReportMetadataV1", "ReportDocumentV1", "ReportScheduleV1", "ReportScheduleDigestV1", "ReportScheduleListV1", "ReportScheduleCreateV1", "ReportScheduleUpdateV1", "ReportScheduleNextRunV1"} {
		schema, ok := schemas[name].(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Fatalf("Wave 6 schema %s is not closed: %#v", name, schema)
		}
	}
	for path, want := range map[string][]string{
		"/api/v1/devices/{deviceId}/inventory/homebrew/history":      {"deviceId", "search", "projectionOutcome", "changesComplete", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
		"/api/v1/devices/{deviceId}/inventory/homebrew/history/diff": {"deviceId", "fromObservationId", "toObservationId", "search", "kind", "changeKind", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
		"/api/v1/inventory/homebrew/packages":                        {"kind", "identity", "search", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
		"/api/v1/inventory/homebrew/packages/history":                {"kind", "identity", "search", "changeKind", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
		"/api/v1/devices/{deviceId}/compliance/homebrew/history":     {"deviceId", "search", "operation", "status", "outcome", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
		"/api/v1/devices/{deviceId}/timeline":                        {"deviceId", "search", "kind", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
		"/api/v1/devices/{deviceId}/packages/adoption":               {"deviceId", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
		"/api/v1/report-recipients":                                  {"cursor"},
	} {
		operation := paths[path].(map[string]any)["get"].(map[string]any)
		parameters, ok := operation["parameters"].([]map[string]any)
		if !ok {
			t.Fatalf("%s OpenAPI parameters = %#v", path, operation["parameters"])
		}
		got := make([]string, 0, len(parameters))
		for _, parameter := range parameters {
			got = append(got, parameter["name"].(string))
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s OpenAPI parameters = %#v, want %#v", path, got, want)
		}
	}
	scheduleList := schemas["ReportScheduleListV1"].(map[string]any)
	if !reflect.DeepEqual(scheduleList["required"], []string{"available", "items", "nextCursor"}) {
		t.Fatalf("report schedule list required fields = %#v", scheduleList["required"])
	}
	recipientList := schemas["ReportRecipientListV1"].(map[string]any)
	if !reflect.DeepEqual(recipientList["required"], []string{"items", "nextCursor"}) {
		t.Fatalf("report recipient list required fields = %#v", recipientList["required"])
	}
	reportTypes := schemas["ReportMetadataV1"].(map[string]any)["properties"].(map[string]any)["types"].(map[string]any)["items"].(map[string]any)["enum"]
	if !reflect.DeepEqual(reportTypes, []string{"compliance-posture", "software-inventory", "policy-violations", "operation-outcomes", "endpoint-update-variants", "patch-compliance", "title-patch", "custom-attributes"}) {
		t.Fatalf("report type vocabulary = %#v", reportTypes)
	}
	onDemand := paths["/api/v1/reports/{type}"].(map[string]any)["get"].(map[string]any)
	selector, ok := onDemand["parameters"].([]map[string]any)
	if !ok || len(selector) != 6 || selector[5]["name"] != "format" || selector[1]["name"] != "cursor" || selector[0]["name"] != "titleId" || selector[0]["in"] != "query" || selector[0]["required"] != false ||
		selector[0]["schema"].(map[string]any)["format"] != "uuid" || onDemand["responses"].(map[string]any)["404"] == nil {
		t.Fatalf("on-demand title selector or missing-title response not documented: %+v", onDemand)
	}
	for name, required := range map[string][]string{
		"ReportScheduleV1":       {"id", "types", "windowSeconds", "cadenceSeconds", "scheduleKind", "attachCsv", "recipients", "nextDueAt", "lastDigest", "createdAt", "updatedAt"},
		"ReportScheduleCreateV1": {"types", "windowSeconds", "recipientEmailIdentityIds"},
		"ReportScheduleUpdateV1": {"types", "windowSeconds", "recipientEmailIdentityIds", "expectedUpdatedAt"},
	} {
		schema := schemas[name].(map[string]any)
		if !reflect.DeepEqual(schema["required"], required) {
			t.Fatalf("%s required fields = %#v, want %#v", name, schema["required"], required)
		}
		properties := schema["properties"].(map[string]any)
		for _, property := range []string{"cadenceSeconds", "scheduleKind", "localTime", "localWeekday", "localMonthDay", "timeZone", "attachCsv"} {
			if properties[property] == nil {
				t.Fatalf("%s omits %s", name, property)
			}
		}
	}
	nextRunParameters := paths["/api/v1/report-schedules/next-run"].(map[string]any)["get"].(map[string]any)["parameters"].([]map[string]any)
	wantNextRunParameters := []struct {
		name     string
		required bool
	}{{"scheduleKind", true}, {"localTime", true}, {"localWeekday", false}, {"localMonthDay", false}, {"timeZone", true}}
	if len(nextRunParameters) != len(wantNextRunParameters) {
		t.Fatalf("next run parameters = %#v", nextRunParameters)
	}
	for index, want := range wantNextRunParameters {
		if nextRunParameters[index]["name"] != want.name || nextRunParameters[index]["in"] != "query" || nextRunParameters[index]["required"] != want.required {
			t.Fatalf("next run parameters = %#v", nextRunParameters)
		}
	}
	scheduleOperation := paths["/api/v1/report-schedules"].(map[string]any)["get"].(map[string]any)
	parameters, ok := scheduleOperation["parameters"].([]map[string]any)
	if !ok || len(parameters) != 5 {
		t.Fatalf("report schedule list OpenAPI parameters = %#v", scheduleOperation["parameters"])
	}
	wantNames := []string{"search", "type", "sort", "direction", "cursor"}
	for index, name := range wantNames {
		if parameters[index]["name"] != name || parameters[index]["in"] != "query" || parameters[index]["required"] != false {
			t.Fatalf("report schedule parameter %d = %#v, want optional query %q", index, parameters[index], name)
		}
	}
	for path, want := range map[string][]string{
		"/api/v1/catalogue":                {"search", "kind", "required", "selfInstallable", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
		"/api/v1/catalogue/requests":       {"search", "state", "kind", "creatorKind", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
		"/api/v1/device-enrollment/claims": {"search", "state", "placement", "sort", "direction", "cursor", "choiceCursor", "confirmationCursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"},
	} {
		operation := paths[path].(map[string]any)["get"].(map[string]any)
		parameters := operation["parameters"].([]map[string]any)
		got := make([]string, 0, len(parameters))
		for _, parameter := range parameters {
			got = append(got, parameter["name"].(string))
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s OpenAPI query parameters = %#v, want %#v", path, got, want)
		}
	}
}

func TestWaveSixDeviceGroupAndMetadataPathsDeclareRequiredCoordinates(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addDeviceGroupOpenAPI(document)
	addDeviceMetadataOpenAPI(document)
	paths := document["paths"].(map[string]any)
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	predicateAlternatives, ok := schemas["DynamicGroupPredicateV1"].(map[string]any)["oneOf"].([]map[string]any)
	if !ok || len(predicateAlternatives) != 14 {
		t.Fatalf("dynamic predicate contract = %#v, want fourteen fact-specific alternatives", schemas["DynamicGroupPredicateV1"])
	}
	for _, alternative := range predicateAlternatives {
		if alternative["additionalProperties"] != false {
			t.Fatalf("dynamic predicate alternative is not closed: %#v", alternative)
		}
	}
	if _, ok := paths["/api/v1/device-groups/rule/options"].(map[string]any)["get"]; !ok {
		t.Fatal("dynamic-group predicate-options path is absent")
	}
	if _, ok := paths["/api/v1/device-groups/rule/preview"].(map[string]any)["post"]; !ok {
		t.Fatal("dynamic-group rule preview path is absent")
	}

	assertPathParameters := func(path, method string, want ...string) {
		t.Helper()
		operation := paths[path].(map[string]any)[method].(map[string]any)
		parameters, ok := operation["parameters"].([]map[string]any)
		if !ok {
			t.Fatalf("%s %s parameters = %#v", method, path, operation["parameters"])
		}
		got := make([]string, 0, len(want))
		for _, parameter := range parameters {
			if parameter["in"] == "path" {
				if parameter["required"] != true {
					t.Fatalf("%s %s path parameter is not required: %#v", method, path, parameter)
				}
				got = append(got, parameter["name"].(string))
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s %s path parameters = %#v, want %#v", method, path, got, want)
		}
	}

	assertPathParameters("/api/v1/device-groups/{groupId}", "get", "groupId")
	assertPathParameters("/api/v1/device-groups/{groupId}/revisions", "post", "groupId")
	assertPathParameters("/api/v1/device-groups/{groupId}/revisions/{revision}", "get", "groupId", "revision")
	assertPathParameters("/api/v1/devices/{deviceId}/custodians", "get", "deviceId")
	assertPathParameters("/api/v1/devices/{deviceId}/custodians", "post", "deviceId")
	assertPathParameters("/api/v1/devices/{deviceId}/notes", "get", "deviceId")
	assertPathParameters("/api/v1/devices/{deviceId}/notes", "post", "deviceId")
	assertPathParameters("/api/v1/devices/{deviceId}/notes/search", "post", "deviceId")
	assertPathParameters("/api/v1/devices/{deviceId}/notes/{noteId}/supersede", "post", "deviceId", "noteId")
	assertPathParameters("/api/v1/devices/{deviceId}/notes/{noteId}/redact", "post", "deviceId", "noteId")
	assertPathParameters("/api/v1/directory-users/{directoryUserId}", "get", "directoryUserId")
}

func TestDeviceGroupReviseOpenAPIListsExpectedRevisionAndStaleConflict(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addDeviceGroupOpenAPI(document)
	paths := document["paths"].(map[string]any)
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	requestRef := func(path string) string {
		operation := paths[path].(map[string]any)["post"].(map[string]any)
		body := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
		return body["schema"].(map[string]any)["$ref"].(string)
	}
	const prefix = "#/components/schemas/"
	reviseSchema := schemas[strings.TrimPrefix(requestRef("/api/v1/device-groups/{groupId}/revisions"), prefix)].(map[string]any)
	if _, ok := reviseSchema["properties"].(map[string]any)["expectedRevision"]; !ok {
		t.Fatalf("revise request schema omits expectedRevision: %#v", reviseSchema)
	}
	createSchema := schemas[strings.TrimPrefix(requestRef("/api/v1/device-groups"), prefix)].(map[string]any)
	if _, ok := createSchema["properties"].(map[string]any)["expectedRevision"]; ok {
		t.Fatal("create request schema must not accept expectedRevision")
	}
	conflict := paths["/api/v1/device-groups/{groupId}/revisions"].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)["409"].(map[string]any)
	schema := conflict["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	found := false
	for _, alternative := range schema["oneOf"].([]any) {
		object, ok := alternative.(map[string]any)
		if !ok {
			continue
		}
		properties, ok := object["properties"].(map[string]any)
		if !ok {
			continue
		}
		if code, ok := properties["error"].(map[string]any); ok && code["const"] == "stale-group-revision" {
			found = true
		}
	}
	if !found {
		t.Fatalf("revise 409 omits stale-group-revision: %#v", schema)
	}
}
