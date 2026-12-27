package httpapi

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// addPostureBenchmarkOpenAPI documents the security benchmark routes. It
// follows addPostureOpenAPI, whose rule result schema it reuses.
func addPostureBenchmarkOpenAPI(document map[string]any, limits adminapi.PostureLimits) {
	if limits.FactMaxAge == 0 {
		limits, _ = adminapi.PostureLimitsV1()
	}
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	str := map[string]any{"type": "string"}
	boolean := map[string]any{"type": "boolean"}
	count := map[string]any{"type": "integer", "minimum": 0}
	positive := map[string]any{"type": "integer", "minimum": 1}
	timestamp := map[string]any{"type": "string", "format": "date-time", "pattern": "Z$"}
	uuidString := map[string]any{"type": "string", "format": "uuid"}
	identity := map[string]any{"type": "string", "pattern": "^sha256:[0-9a-f]{64}$", "description": "The revision identity: SHA-256 of its canonical bytes."}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	array := func(items map[string]any) map[string]any { return map[string]any{"type": "array", "items": items} }
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []any{schema, map[string]any{"type": "null"}}}
	}
	disposition := map[string]any{"type": "string", "enum": []string{string(benchmark.Enforceable), string(benchmark.CheckOnly), string(benchmark.Unsupported)}}
	reason := map[string]any{"type": "string", "enum": []string{string(benchmark.ReasonValidatedSettingAndEvidence), string(benchmark.ReasonNoSupportedSetting), string(benchmark.ReasonNoEquivalentEvidence)}}
	filePin := closedOpenAPIObject([]string{"path", "blob"}, map[string]any{"path": str, "blob": str})
	source := closedOpenAPIObject([]string{"project", "repository", "release", "commit", "baseline", "licence", "credits"}, map[string]any{
		"project": str, "repository": str, "release": str, "commit": str, "baseline": filePin, "credits": filePin,
		"licence": closedOpenAPIObject([]string{"id", "url", "file"}, map[string]any{"id": str, "url": str, "file": filePin}),
	})
	binding := closedOpenAPIObject([]string{"policyId", "policyVersion", "ruleId", "fact"}, map[string]any{"policyId": str, "policyVersion": positive, "ruleId": str, "fact": str})
	configuration := closedOpenAPIObject([]string{"family", "schema", "payloadType", "keys", "target"}, map[string]any{
		"family": str, "schema": str, "payloadType": str,
		"keys": array(closedOpenAPIObject([]string{"path", "boolean"}, map[string]any{"path": str, "boolean": boolean})),
		"target": closedOpenAPIObject([]string{"os", "osVersion", "channel", "enrollment", "scope", "supervised"}, map[string]any{
			"os": str, "osVersion": str, "channel": str, "enrollment": str, "scope": str, "supervised": boolean,
		}),
	})
	summaryRequired := []string{"title", "revision", "release", "baseline", "counts"}
	summaryFields := func() map[string]any {
		return map[string]any{
			"title": str, "revision": identity, "release": str,
			"baseline": closedOpenAPIObject([]string{"id", "os", "version"}, map[string]any{"id": str, "os": str, "version": str}),
			"counts": closedOpenAPIObject([]string{"enforceable", "checkOnly", "unsupported"}, map[string]any{
				"enforceable": count, "checkOnly": count, "unsupported": count,
			}),
		}
	}
	schemas["PostureBenchmarkSummary"] = closedOpenAPIObject(summaryRequired, summaryFields())
	schemas["PostureBenchmarkImport"] = closedOpenAPIObject([]string{"id", "baselineId", "version", "revision", "checkPolicyId", "checkPolicyName", "checkPolicyRetired", "checkPolicyRevision", "checkPolicyCurrentRevision", "importedBy", "importedAt"}, map[string]any{
		"id": uuidString, "baselineId": str, "version": positive, "revision": identity, "checkPolicyId": uuidString, "checkPolicyName": str,
		"checkPolicyRetired":         boolean,
		"checkPolicyRevision":        map[string]any{"type": "integer", "minimum": 1, "description": "The check policy revision the import created."},
		"checkPolicyCurrentRevision": map[string]any{"type": "integer", "minimum": 1, "description": "The check policy's revision now. A higher one means an Owner or Admin has changed or ended the policy since the import."},
		"importedBy":                 uuidString, "importedAt": timestamp,
	})
	release := summaryFields()
	release["latestImportVersion"], release["hasLiveImport"] = count, boolean
	schemas["PostureBenchmarkCatalogueRelease"] = closedOpenAPIObject(append(append([]string{}, summaryRequired...), "latestImportVersion", "hasLiveImport"), release)
	schemas["PostureBenchmarkCatalogue"] = closedOpenAPIObject([]string{"schemaVersion", "releases", "refusedReleases", "imports", "nextCursor"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "releases": array(ref("PostureBenchmarkCatalogueRelease")),
		"refusedReleases": map[string]any{"type": "array", "description": "Shipped releases that no longer match the product and are not offered, each with the fixed code that says why.", "items": closedOpenAPIObject([]string{"name", "code"}, map[string]any{"name": str, "code": str})},
		"imports":         array(ref("PostureBenchmarkImport")),
		"nextCursor":      nullable(str),
	})
	schemas["PostureBenchmarkRule"] = closedOpenAPIObject([]string{"id", "path", "blob", "checkId", "disposition", "reason", "configuration", "posture", "missing"}, map[string]any{
		"id": str, "path": str, "blob": str, "checkId": nullable(str), "disposition": disposition, "reason": reason,
		"configuration": nullable(configuration), "posture": nullable(binding),
		"missing": map[string]any{"oneOf": []any{str, map[string]any{"type": "null"}}, "description": "For an unsupported rule, the evidence BrewMDM lacks."},
	})
	detail := summaryFields()
	detail["shipped"], detail["source"], detail["attribution"] = boolean, source, str
	detail["scope"] = closedOpenAPIObject([]string{"kind", "name"}, map[string]any{"kind": map[string]any{"type": "string", "enum": []string{benchmark.ScopeSubset, benchmark.ScopeProfile}}, "name": str})
	detail["rules"] = array(ref("PostureBenchmarkRule"))
	schemas["PostureBenchmarkDetail"] = closedOpenAPIObject(append(append([]string{}, summaryRequired...), "shipped", "source", "attribution", "scope", "rules"), detail)
	schemas["PostureBenchmarkDetailResponse"] = closedOpenAPIObject([]string{"schemaVersion", "benchmark"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "benchmark": ref("PostureBenchmarkDetail")})
	states := map[string]any{}
	for _, state := range []posture.RuleState{posture.RuleCompliant, posture.RuleNonCompliant, posture.RuleStale, posture.RuleUnknown, posture.RuleExcepted, posture.RuleNotApplicable, posture.RuleSwitchedOff, posture.RuleEvaluationError} {
		states[string(state)] = count
	}
	schemas["PostureBenchmarkFleet"] = closedOpenAPIObject([]string{"schemaVersion", "revision", "asOf", "macs", "rules"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "revision": identity, "asOf": timestamp, "macs": count,
		"rules": array(closedOpenAPIObject([]string{"id", "states", "unavailable", "notApplicable"}, map[string]any{
			"id": str, "unavailable": count,
			"notApplicable": map[string]any{"type": "integer", "minimum": 0, "description": "Macs on another macOS version than the one the revision was reviewed for."},
			"states":        map[string]any{"type": "object", "additionalProperties": false, "properties": states, "description": "Macs in each posture rule state; a state with none is absent."},
		})),
	})
	schemas["PostureBenchmarkDevice"] = closedOpenAPIObject([]string{"schemaVersion", "revision", "enrolmentId", "rules", "asOf", "checkPolicies"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "revision": identity, "enrolmentId": uuidString, "asOf": timestamp,
		"checkPolicies": map[string]any{"type": "array", "items": ref("PostureAppliedPolicy"), "description": "The check policies the device was evaluated under; every result's sources are indexes into it."},
		"rules": array(closedOpenAPIObject([]string{"id", "disposition", "reason", "posture", "evidence", "result"}, map[string]any{
			"id": str, "disposition": disposition, "reason": reason, "posture": nullable(binding),
			"evidence":    map[string]any{"type": "string", "enum": []string{string(benchmark.EvidenceVerdict), string(benchmark.EvidenceUnavailable), string(benchmark.EvidenceNotApplicable), string(benchmark.EvidenceCoverageGap)}},
			"unavailable": map[string]any{"type": "string", "enum": []string{benchmark.UnavailableNoVerdict, benchmark.UnavailableOtherEnrolment, benchmark.UnavailableOSVersion, benchmark.UnavailablePolicyMismatch, benchmark.UnavailableRuleAbsent, benchmark.UnavailablePredicateChange}},
			"result":      nullable(ref("PostureRuleResult")),
		})),
	})
	schemas["PostureBenchmarkImportRequest"] = closedOpenAPIObject([]string{"revision", "checkPolicyName"}, map[string]any{
		"revision": identity, "checkPolicyName": map[string]any{"type": "string", "minLength": 1, "maxLength": limits.CheckPolicyNameMaxChars},
	})
	schemas["PostureBenchmarkImportResponse"] = closedOpenAPIObject([]string{"schemaVersion", "import"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "import": ref("PostureBenchmarkImport")})

	header := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	read := []map[string]any{header("X-CSRF-Token", str), header("Sec-Fetch-Site", map[string]any{"const": "same-origin"}), header("Sec-Fetch-Mode", map[string]any{"const": "cors"})}
	write := append(append([]map[string]any{}, read...), header("Origin", map[string]any{"type": "string", "format": "uri"}), header("Content-Type", map[string]any{"const": "application/json"}))
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	operation := func(summary, description string, parameters []map[string]any, mediaType string, schema map[string]any, extra map[string]string) map[string]any {
		op := map[string]any{"summary": summary, "description": description, "security": security, "parameters": parameters,
			"responses": map[string]any{"200": map[string]any{"description": "OK", "content": map[string]any{mediaType: map[string]any{"schema": schema}}, "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}}}}
		codes := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"}
		for status, code := range extra {
			codes[status] = code
		}
		addOpenAPIErrorSchemas(op, codes)
		return op
	}
	const jsonType = "application/json"
	revisionPath := map[string]any{"name": "revision", "in": "path", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}, "description": "The revision identity without its sha256: prefix."}
	named := append([]map[string]any{revisionPath}, read...)
	notFound := map[string]string{"404": "not-found"}
	cursor := map[string]any{"name": "cursor", "in": "query", "required": false, "schema": str, "description": "Use the previous page's nextCursor to read older imports. Omit to start at the newest."}
	paths[postureBenchmarksPath] = map[string]any{
		"get": operation("List security benchmarks", "Lists shipped and refused releases and one page of import history, newest first. Per-release import status is independent of the page. Read-only; requires fleet.read.", append(append([]map[string]any{}, read...), cursor), jsonType, ref("PostureBenchmarkCatalogue"), nil),
	}
	paths[postureBenchmarkPath] = map[string]any{
		"get": operation("Read one benchmark revision", "Reads a shipped or imported revision: its pinned source, attribution and every rule with its disposition (enforceable, check-only or unsupported), the reason, and the configuration intent and posture binding it maps to. Read-only; requires fleet.read.", named, jsonType, ref("PostureBenchmarkDetailResponse"), notFound),
	}
	paths[postureBenchmarkFleetPath] = map[string]any{
		"get": operation("Read a benchmark's mapped rules across the fleet", "Counts every Mac that has a posture verdict in each posture rule state, per mapped rule, with device and cohort exceptions already applied. There is no total across rules. Read-only; requires fleet.read.", named, jsonType, ref("PostureBenchmarkFleet"), notFound),
	}
	paths[postureBenchmarkDevicePath] = map[string]any{
		"get": operation("Read a benchmark's rules for one device", "Joins the revision to the device's posture verdict. A deviation is the posture rule result itself; an excepted result stays a time-bounded waiver. A missing or mismatched verdict is unavailable, a device on another macOS version than the reviewed one is not applicable and an unsupported rule is a coverage gap: none is compliance. Read-only; requires fleet.read.",
			append([]map[string]any{{"name": "enrolmentId", "in": "path", "required": true, "schema": uuidString}}, named...), jsonType, ref("PostureBenchmarkDevice"), notFound),
	}
	paths[postureBenchmarkProfilePath] = map[string]any{
		"get": operation("Download a benchmark's configuration", "Renders the enforceable rules of a shipped revision, for the macOS version it was reviewed for, as one unsigned configuration profile. Downloading it sends nothing to any device. A revision that is no longer shipped is a 409. Requires fleet.read.", named, "application/x-apple-aspen-config", map[string]any{"type": "string", "format": "binary"}, map[string]string{"404": "not-found", "409": "invalid-state"}),
	}
	importOperation := operation("Import a benchmark revision", "Records a shipped revision as the baseline's next version and creates its posture checks as a new check policy assigned to no group, in one transaction. It changes what no device is held to, grants no exception and sends nothing to any device. A revision whose imported check policy is still live, a name already used by a live policy and the live policy limit are each a 409. Requires the same Owner or Admin authority as creating a check policy, with identity.manage: a signed-in browser session, or an issuer's agent credential. Idempotency-Key is refused.",
		write, jsonType, ref("PostureBenchmarkImportResponse"), map[string]string{"404": "not-found", "409": "invalid-state"})
	importOperation["requestBody"] = map[string]any{"required": true, "content": map[string]any{jsonType: map[string]any{"schema": ref("PostureBenchmarkImportRequest")}}}
	paths[postureBenchmarkImportsPath] = map[string]any{"post": importOperation}
}
