package httpapi

import (
	"maps"
	"reflect"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticsexport"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/lostmode"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/policyterm"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func (paths operationPaths) content(route, code string, content map[string]any) {
	op := paths.edit(route)
	if op == nil {
		return
	}
	responses := op["responses"].(map[string]any)
	original, _ := responses[code].(map[string]any)
	if original == nil {
		return
	}
	response := maps.Clone(original)
	response["content"] = content
	responses[code] = response
}

func addHandlerResults(paths operationPaths) {
	jsonResult := func(route, code string, schema map[string]any) {
		paths.content(route, code, responseContent("application/json", schema))
	}
	ok := func(route string, schema map[string]any) { jsonResult(route, "200", schema) }
	items := func(field string, t any) map[string]any {
		return wireObject(map[string]any{field: wireSchema(reflect.TypeOf(t))})
	}
	str, integer, stamp := dtoSchema[string](), dtoSchema[int](), dtoSchema[time.Time]()
	for route, value := range map[string]string{"GET /healthz": "ok", "GET /readyz": "ready"} {
		ok(route, wireObject(map[string]any{"status": map[string]any{"const": value}}))
	}
	jsonResult("GET /readyz", "503", wireObject(map[string]any{"status": map[string]any{"const": "not-ready"}}))
	ok("GET /api/v1/system/info", map[string]any{"type": "object", "required": []string{"service", "version"}, "properties": map[string]any{"service": str, "version": str, "commitSha": str}})
	obj := map[string]any{"type": "object"}
	ok("GET /api/v1/openapi.json", wireObject(map[string]any{"openapi": str, "info": obj, "paths": obj, "components": obj}))
	ok("GET /api/v1/advisory/health", items("items", []advisory.ProviderHealth{}))
	ok("GET /api/v1/onboarding", dtoSchema[onboarding.View]())
	ok("GET /api/v1/commands", wireSchema(reflect.TypeOf(command.OwnerCommandListResponse(nil, ""))))
	jsonResult("POST /api/v1/commands", "201", dtoSchema[command.CommandInvocation]())
	ok("GET /api/v1/version-locks/assignments", items("items", []versionlock.AssignmentVisibility{}))
	ok("GET /api/v1/vetted-commands", items("items", []vettedcommand.Check{}))
	jsonResult("POST /api/v1/vetted-commands", "201", dtoSchema[vettedcommand.Check]())
	jsonResult("POST /api/v1/vetted-commands/{checkId}/runs", "201", dtoSchema[vettedcommand.Run]())
	ok("PUT /api/v1/vetted-commands/{checkId}/groups", items("groups", []vettedcommand.GroupTarget{}))
	ok("GET /api/v1/scripts/{scriptId}", dtoSchema[managedscript.Script]())
	jsonResult("POST /api/v1/scripts", "201", dtoSchema[managedscript.Script]())
	jsonResult("POST /api/v1/scripts/{scriptId}/revisions", "201", dtoSchema[managedscript.Script]())
	ok("PUT /api/v1/scripts/{scriptId}/assignments", items("assignments", []managedscript.Assignment{}))
	ok("POST /api/v1/brewfiles/{brewfileId}/activate", dtoSchema[brewfile.ActivationReceipt]())
	ok("POST /api/v1/agent/install-candidate-licence-evidence", dtoSchema[policyterm.EvidenceReceipt]())
	jsonResult("POST /api/v1/conformance/remediate", "201", items("operation", OwnerOperationDetail{}))
	for _, action := range []string{"approve", "reject"} {
		ok("POST /api/v1/device-enrollment/claims/{claimId}/"+action, wireObject(map[string]any{"claimId": str, "status": str}))
	}
	for _, kind := range []string{"terms", "version-ceilings"} {
		ok("POST /api/v1/policy/"+kind+"/activate", wireObject(map[string]any{"status": str, "receipt": wireObject(map[string]any{"policyId": str, "revision": integer, "activatedAt": stamp, "activatedByOwnerUserId": str})}))
	}
	for action, receipt := range map[string]any{
		"activation-lock/policy": activationlock.PolicyReceipt{}, "destructive-commands": destructive.Receipt{}, "lost-mode": lostmode.Receipt{}, "recovery-lock/changes": recoverylock.Receipt{}, "remote-operations": remoteops.Receipt{}, "settings-commands": settings.Receipt{},
	} {
		jsonResult("POST /api/v1/mdm/enrolments/{enrolmentId}/"+action, "202", wireSchema(reflect.TypeOf(receipt)))
	}
	ok("GET /api/v1/mdm/profile-editors/filevault/schema", wireObject(map[string]any{
		"target": dtoSchema[schema.Target](), "appleRevision": str, "payloadTypes": dtoSchema[[]string](), "mode": dtoSchema[[]string](),
		"fields": map[string]any{"type": "array", "items": wireObject(map[string]any{"payloadType": str, "inputKey": str, "path": str, "wireKey": str, "title": str, "help": str, "valueType": str, "required": dtoSchema[bool](), "support": dtoSchema[[]schema.Support](), "available": dtoSchema[bool]()})},
	}))
	const notifications = "/api/v1/notifications/"
	ok("GET "+notifications+"event-records/{recordId}", dtoSchema[notification.EventRecordView]())
	ok("GET "+notifications+"events", items("items", []notification.Event{}))
	ok("GET "+notifications+"sinks", items("items", []notification.SinkView{}))
	ok("GET "+notifications+"subscriptions", items("items", []notification.SubscriptionView{}))
	jsonResult("POST "+notifications+"sinks", "201", dtoSchema[notification.SinkView]())
	ok("PUT "+notifications+"sinks/{sinkId}", dtoSchema[notification.SinkView]())
	ok("POST "+notifications+"sinks/{sinkId}/resume", dtoSchema[notification.SinkView]())
	ok("POST "+notifications+"sinks/{sinkId}/test", dtoSchema[notification.TestResult]())
	jsonResult("POST "+notifications+"subscriptions", "201", dtoSchema[notification.SubscriptionView]())
	jsonResult("POST "+notifications+"subscriptions/batch", "201", items("items", []notification.SubscriptionView{}))
	addDownloadResults(paths)
	addDeviceResults(paths)
	addSCIMResults(paths)
}

func addDownloadResults(paths operationPaths) {
	ok := func(name string, schema map[string]any) {
		paths.content("GET /api/v1/"+name, "200", responseContent("application/json", schema))
	}
	ok("audit-events/export-event-types", wireObject(map[string]any{"items": dtoSchema[[]string]()}))
	ok("audit-events/exports", wireObject(map[string]any{"items": dtoSchema[[]auditexport.HistoryItem]()}))
	ok("audit-events/people", wireObject(map[string]any{"items": dtoSchema[[]auditexport.PersonOption]()}))
	ok("audit-events/timeline", dtoSchema[auditexport.TimelinePage]())
	ok("sbom-verifier-metadata", dtoSchema[sbom.VerifierMetadata]())
	zip := responseContent("application/zip", map[string]any{"type": "string", "format": "binary"})
	paths.content("GET /api/v1/sbom-artifacts/{artifactId}", "200", zip)
	paths.content("POST /api/v1/sbom-artifacts", "201", zip)
	export := func(scope, rows map[string]any, extra string, value map[string]any) map[string]any {
		content := responseContent("application/json", wireObject(map[string]any{"schemaVersion": dtoSchema[int](), "scope": scope, "rows": rows, "rowCount": dtoSchema[int](), "maximumRows": dtoSchema[int](), "truncated": dtoSchema[bool](), "evidenceDigest": dtoSchema[string](), "createdAt": dtoSchema[time.Time](), "expiresAt": dtoSchema[time.Time](), extra: value}))
		content["text/csv"] = map[string]any{"schema": dtoSchema[string]()}
		return content
	}
	audit := export(dtoSchema[auditexport.Scope](), dtoSchema[[]auditexport.Event](), "redaction", dtoSchema[string]())
	paths.content("POST /api/v1/audit-events/export", "201", audit)
	paths.content("GET /api/v1/audit-events/exports/{artifactID}", "200", audit)
	paths.content("POST /api/v1/command-analytics/exports", "201", export(dtoSchema[commandanalyticsexport.Scope](), dtoSchema[[]commandanalyticsexport.Row](), "sourceTruncated", dtoSchema[bool]()))
}

func addDeviceResults(paths operationPaths) {
	str, integer, stamp := dtoSchema[string](), dtoSchema[int](), dtoSchema[time.Time]()
	ok := func(route string, schema map[string]any) {
		paths.content("POST "+route, "200", responseContent("application/json", schema))
	}
	ok("/app/v1/notices/{id}/read", wireObject(map[string]any{"schemaVersion": map[string]any{"const": 1}}))
	ok("/agent/v1/device-facts", dtoSchema[devicefacts.ReportResult]())
	for _, name := range []string{"tap-trust-application-reports", "version-lock/application-receipts"} {
		ok("/agent/v1/"+name, wireObject(map[string]any{"status": str, "receivedAt": stamp}))
	}
	ok("/agent/v1/scripts/results", map[string]any{"oneOf": []any{
		wireObject(map[string]any{"status": str, "receipt": wireObject(map[string]any{"runId": str, "acceptedAt": stamp})}),
		wireObject(map[string]any{scriptReadinessMember: dtoSchema[map[string]string]()}),
	}})
	protocol := map[string]any{"const": deviceauthv2.DeviceAuthenticationV2ProtocolVersion}
	ok("/agent/v1/authentication/challenges", wireObject(map[string]any{"messageType": str, "protocolVersion": protocol, "instanceId": str, "proofKind": str, "challenge": str, "challengeId": str, "deviceId": str, "keyId": str, "method": str, "registeredRoute": str, "issuedAt": integer, "expiresAt": integer, "bodyDigest": str}))
	ok("/agent/v1/authentication/session", map[string]any{"type": "object", "required": []string{"credentialState", "receipt"}, "properties": map[string]any{
		"credentialState": str,
		"receipt":         wireObject(map[string]any{"instanceId": str, "deviceId": str, "keyId": str, "challengeId": str, "sessionId": str, "issuedAt": stamp, "idleExpiresAt": stamp, "absoluteExpiresAt": stamp}),
		"session":         wireObject(map[string]any{"messageType": str, "protocolVersion": protocol, "authorizationScheme": str, "sessionToken": str, "issuedAt": integer, "idleExpiresAt": integer, "expiresAt": integer}),
	}})
}

func addSCIMResults(paths operationPaths) {
	str, integer, boolean := dtoSchema[string](), dtoSchema[int](), dtoSchema[bool]()
	status := dtoSchema[struct {
		scim.ConsoleStatus
		BaseURL              string               `json:"baseUrl"`
		ConnectionConfigured bool                 `json:"connectionConfigured"`
		ObservedAt           time.Time            `json:"observedAt"`
		LastRequestAt        *time.Time           `json:"lastRequestAt"`
		LastUnverifiedAt     *time.Time           `json:"lastUnverifiedAt"`
		Requests             []scimRequestOutcome `json:"requests"`
	}]()
	// MappingScope and the nullable custom UUID have their own JSON encoders.
	groups := status["properties"].(map[string]any)["groups"].(map[string]any)
	groups["items"].(map[string]any)["properties"].(map[string]any)["scope"] = accessScopeSchema()
	paths.content("GET /api/v1/scim/status", "200", responseContent("application/json", status))
	changes := dtoSchema[[]scim.MappingChange]()
	fields := changes["items"].(map[string]any)["properties"].(map[string]any)
	fields["currentCustomRoleId"] = map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	fields["currentScope"] = map[string]any{"anyOf": []any{accessScopeSchema(), map[string]any{"type": "null"}}}
	fields["nextScope"] = accessScopeSchema()
	paths.content("POST /api/v1/scim/group-mappings/preview", "200", responseContent("application/json", wireObject(map[string]any{"version": accessVersionSchema(), "changes": changes, "observedAt": dtoSchema[time.Time]()})))
	schemas := map[string]any{"type": "array", "items": str}
	user := map[string]any{"type": "object", "required": []string{"schemas", "id", "externalId", "userName", "displayName", "active"}, "properties": map[string]any{"schemas": schemas, "id": str, "externalId": str, "userName": str, "displayName": str, "active": boolean, "title": str, scimEnterpriseUserSchema: wireObject(map[string]any{"department": str})}}
	group := wireObject(map[string]any{"schemas": schemas, "id": str, "externalId": str, "displayName": str, "members": map[string]any{"type": "array", "items": wireObject(map[string]any{"value": str})}})
	for kind, resource := range map[string]map[string]any{"Users": user, "Groups": group, "Schemas": wireObject(map[string]any{"id": str, "name": str}), "ResourceTypes": wireObject(map[string]any{"id": str, "name": str, "schemas": schemas, "endpoint": str, "schema": str})} {
		base := "/scim/v2/" + kind
		list := wireObject(map[string]any{"schemas": schemas, "totalResults": integer, "startIndex": integer, "itemsPerPage": integer, "Resources": map[string]any{"type": "array", "items": resource}})
		paths.content("GET "+base, "200", responseContent("application/scim+json", list))
		if kind == "Users" || kind == "Groups" {
			content := responseContent("application/scim+json", resource)
			paths.content("POST "+base, "201", content)
			for _, method := range []string{"GET", "PUT", "PATCH"} {
				paths.content(method+" "+base+"/{id}", "200", content)
			}
		}
	}
	config := map[string]any{"schemas": schemas}
	for _, feature := range strings.Fields("patch bulk filter changePassword sort etag") {
		config[feature] = wireObject(map[string]any{"supported": boolean})
	}
	paths.content("GET /scim/v2/ServiceProviderConfig", "200", responseContent("application/scim+json", wireObject(config)))
}
