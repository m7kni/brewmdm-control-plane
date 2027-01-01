package httpapi

import (
	"reflect"
	"strings"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

// The closed DTO shape is the server's actual response contract. Bounds come
// from the same owner API authority as the parser and browser, not a second pin.
func cohortSchema(typ reflect.Type, limits adminapi.CohortLimits) map[string]any {
	if typ == reflect.TypeFor[time.Time]() {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	if typ.Kind() == reflect.Pointer {
		return map[string]any{"anyOf": []any{cohortSchema(typ.Elem(), limits), map[string]any{"type": "null"}}}
	}
	switch typ.Kind() {
	case reflect.String:
		schema := map[string]any{"type": "string", "maxLength": limits.ReasonUTF8Bytes}
		switch typ {
		case reflect.TypeFor[cohort.Kind]():
			schema["enum"] = []string{"profile", "declaration", "app", "update-policy"}
		case reflect.TypeFor[cohort.Class]():
			schema["enum"] = []string{"included", "excluded", "unknown", "conflicting"}
		case reflect.TypeFor[cohort.Delta]():
			schema["enum"] = []string{"add", "change", "withdraw", "unchanged"}
		}
		return schema
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int64, reflect.Uint64:
		return map[string]any{"type": "integer", "minimum": 0}
	case reflect.Slice:
		return map[string]any{"type": "array", "maxItems": limits.Targets * limits.Workloads, "items": cohortSchema(typ.Elem(), limits)}
	case reflect.Map:
		return map[string]any{"type": "object", "maxProperties": limits.Exceptions, "additionalProperties": cohortSchema(typ.Elem(), limits)}
	case reflect.Struct:
		properties := map[string]any{}
		required := []string{}
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			if field.Anonymous {
				embedded := cohortSchema(field.Type, limits)
				for name, schema := range embedded["properties"].(map[string]any) {
					properties[name] = schema
				}
				required = append(required, embedded["required"].([]string)...)
				continue
			}
			parts := strings.Split(field.Tag.Get("json"), ",")
			if len(parts) == 0 || parts[0] == "-" || parts[0] == "" {
				continue
			}
			name := parts[0]
			schema := cohortSchema(field.Type, limits)
			if field.Type.Kind() == reflect.Slice {
				switch name {
				case "items", "sources", "devices", "groups":
					schema["maxItems"] = limits.PageItems
				case "workloads", "policies":
					schema["maxItems"] = limits.Workloads
				case "includeGroups", "excludeGroups":
					schema["maxItems"] = limits.Rules
				case "reasons":
					schema["maxItems"] = limits.Rules + limits.Workloads
				}
				if typ == reflect.TypeFor[softwareupdate.Preview]() && name == "devices" {
					schema["maxItems"] = limits.Targets
				}
				if name == "policies" && (typ == reflect.TypeFor[softwareupdate.Preview]() || typ == reflect.TypeFor[softwareupdate.DeviceView]() || typ == reflect.TypeFor[softwareupdate.EnforcementState]()) {
					// Retained revisions can exceed one publication's Workloads bound.
					// Each array element occupies at least one encoded byte, so the
					// response-byte bound is also a conservative item-count bound.
					schema["maxItems"] = limits.ResponseBytes
				}
			}
			properties[name] = schema
			if !strings.Contains(field.Tag.Get("json"), "omitempty") {
				required = append(required, name)
			}
		}
		return closedOpenAPIObject(required, properties)
	default:
		return map[string]any{}
	}
}
func addMDMCohortOpenAPI(document map[string]any) {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return
	}
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	addMDMDeadlineAcknowledgementSchemas(schemas)
	security["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	security["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	schemas["MDMCohortRequest"] = cohortSchema(reflect.TypeFor[cohortPreviewInput](), limits)
	schemas["MDMCohortPreviewResult"] = map[string]any{"oneOf": []any{map[string]any{"$ref": "#/components/schemas/MDMCohortPreview"}, cohortSchema(reflect.TypeFor[cohort.Impact](), limits)}}
	schemas["MDMCohortPreview"] = cohortSchema(reflect.TypeFor[cohort.Preview](), limits)
	schemas["MDMCohortPage"] = cohortSchema(reflect.TypeFor[cohort.Page](), limits)
	schemas["MDMCohortPublication"] = cohortSchema(reflect.TypeFor[cohort.Publication](), limits)
	schemas["MDMCohortChoices"] = cohortSchema(reflect.TypeFor[cohort.Choices](), limits)
	schemas["MDMCohortUpdatePreview"] = cohortSchema(reflect.TypeFor[softwareupdate.Preview](), limits)
	schemas["MDMCohortPublishRequest"] = closedOpenAPIObject([]string{"overrideReason"}, map[string]any{"overrideReason": map[string]any{"type": "string", "maxLength": limits.ReasonUTF8Bytes}, "deadlineAcknowledgements": map[string]any{"$ref": "#/components/schemas/MDMUpdateDeadlineAcknowledgements"}})
	schemas["MDMCohortRoleRequest"] = closedOpenAPIObject([]string{"role"}, map[string]any{"role": map[string]any{"type": "string", "enum": []string{"laptop", "server"}}})
	schemas["MDMCohortEmpty"] = closedOpenAPIObject([]string{}, map[string]any{})
	schemas["MDMCohortRoleReceipt"] = closedOpenAPIObject([]string{"status"}, map[string]any{"status": map[string]any{"const": "annotated"}})
	add := func(path, method, id, response, body, param string, cursor bool) {
		operation := map[string]any{"operationId": id, "summary": id, "security": []any{map[string]any{"BrowserSessionCookie": []any{}, "BrowserCSRFCookie": []any{}}}, "responses": map[string]any{"200": pppcJSONResponse("Cohort response", response)}}
		parameters := []any{map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}, map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}}
		if param != "" {
			parameters = append(parameters, map[string]any{"name": param, "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}})
		}
		if cursor {
			parameters = append(parameters, map[string]any{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string", "maxLength": limits.CursorUTF8Bytes}})
		}
		if body != "" {
			operation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + body}}}}
			parameters = append(parameters, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}}, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string"}})
		}
		operation["parameters"] = parameters
		describeMDMRouteFailures(operation, map[string]string{"400": "invalid-cohort-request", "401": "unauthorized", "403": "cohort-forbidden", "404": "cohort-not-found", "409": "cohort-preview-stale", "503": "cohort-unavailable"})
		// Preserve the shared full failure envelope, including optional parameter.
		// Several cohort paths emit more than one code for a given status.
		for status, codes := range map[string][]string{
			"400": {"invalid-request", "invalid-cohort-request"},
			"409": {"cohort-preview-stale", "cohort-targets-blocked"},
			"503": {"cohort-unavailable", "cohort-response-bound"},
		} {
			response := operation["responses"].(map[string]any)[status].(map[string]any)
			schema := response["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			schema["properties"].(map[string]any)["error"] = map[string]any{"enum": codes}
		}
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		paths[path].(map[string]any)[method] = operation
	}
	schemas["MDMConfigurationRollout"] = cohortSchema(reflect.TypeFor[cohort.Rollout](), limits)
	schemas["MDMConfigurationRolloutView"] = cohortSchema(reflect.TypeFor[cohort.RolloutView](), limits)
	schemas["MDMConfigurationRolloutPage"] = cohortSchema(reflect.TypeFor[cohort.RolloutPage](), limits)
	schemas["MDMConfigurationRolloutStart"] = cohortSchema(reflect.TypeFor[cohort.RolloutStart](), limits)
	add(configurationRolloutsPath, "get", "listMDMConfigurationRollouts", "MDMConfigurationRolloutPage", "", "", false)
	list := paths[configurationRolloutsPath].(map[string]any)["get"].(map[string]any)
	list["parameters"] = append(list["parameters"].([]any), map[string]any{
		"name": "status", "in": "query", "required": false, "schema": map[string]any{"enum": []string{"halted"}},
	})
	add(configurationRolloutPath, "get", "readMDMConfigurationRollout", "MDMConfigurationRolloutView", "", "rolloutId", false)
	add(configurationRolloutsPath, "post", "startMDMConfigurationRollout", "MDMConfigurationRollout", "MDMConfigurationRolloutStart", "", false)
	add(configurationRolloutPath+"/approve", "post", "approveMDMConfigurationRollout", "MDMConfigurationRollout", "MDMCohortEmpty", "rolloutId", false)

	prefix := "/api/v1/mdm/cohorts/"
	previewPath := prefix + "previews"
	add(previewPath, "post", "previewMDMCohort", "MDMCohortPreviewResult", "MDMCohortRequest", "", false)
	paths[previewPath].(map[string]any)["post"].(map[string]any)["description"] = "Select at least one include group or enrolment profile role. All devices (macOS) is the built-in group id all-macos-devices; use it as the sole include group. It is not an exclude group and does not bypass enrolment, role or delivery eligibility. Excluded groups and per-device exceptions retain their existing precedence. Preview does not publish the assignment. A browser Owner or Admin can supply draft setting keys for one workload to estimate impact without saving a source or issuing a publication receipt."
	add(prefix+"previews/{previewId}", "get", "readMDMCohortPreview", "MDMCohortPage", "", "previewId", true)
	publishPath := prefix + "previews/{previewId}/publish"
	add(publishPath, "post", "publishMDMCohort", "MDMCohortPublication", "MDMCohortPublishRequest", "previewId", false)
	paths[publishPath].(map[string]any)["post"].(map[string]any)["description"] = "Publish a current preview as the same actor who prepared it. An issued Owner or Admin agent credential records its exact use on the publication instead of a browser session. Owner overrides retain prior desired state for unresolved targets; deadline extensions still need exact acknowledgements. A spent withdrawal preview cannot be published."
	add(prefix+"publications/{publicationId}", "get", "readMDMCohortPublication", "MDMCohortPublication", "", "publicationId", false)
	add(prefix+"publications/{publicationId}/targets", "get", "readMDMCohortPublicationTargets", "MDMCohortPage", "", "publicationId", true)
	add(prefix+"publications/{publicationId}/reconcile", "post", "reconcileMDMCohortPublication", "MDMCohortPublication", "MDMCohortEmpty", "publicationId", false)
	add(prefix+"sources", "get", "readMDMCohortSources", "MDMCohortChoices", "", "", false)
	add(prefix+"update-preview", "get", "readMDMCohortUpdatePreview", "MDMCohortUpdatePreview", "", "", false)
	add(prefix+"profile-roles/{issuanceId}", "put", "annotateMDMCohortProfileRole", "MDMCohortRoleReceipt", "MDMCohortRoleRequest", "issuanceId", false)
}
