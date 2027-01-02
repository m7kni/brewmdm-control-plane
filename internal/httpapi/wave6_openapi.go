package httpapi

import (
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

func addPackageRollupOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	packageKind := map[string]any{"type": "string", "enum": []string{"formula", "cask"}}
	installation := map[string]any{"type": "string", "enum": []string{"explicit", "transitive"}}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	versionCounts := map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"version", "endpointCount"}, map[string]any{
		"version": map[string]any{"type": "string"}, "endpointCount": map[string]any{"type": "integer", "minimum": 1},
	})}
	schemas["PackageRollupVersionSummaryV1"] = closedOpenAPIObject([]string{"installed", "current", "unknownCurrentEndpoints", "truncated"}, map[string]any{
		"installed": versionCounts, "current": versionCounts, "unknownCurrentEndpoints": map[string]any{"type": "integer", "minimum": 0}, "truncated": map[string]any{"type": "boolean"},
	})
	schemas["PackageRollupV1"] = closedOpenAPIObject([]string{"kind", "identity", "devicesInstalled", "outdatedDevices", "dependencyCount", "dependentCount", "installation", "asOf"}, map[string]any{
		"kind": packageKind, "identity": map[string]any{"type": "string"}, "devicesInstalled": map[string]any{"type": "integer", "minimum": 1},
		"outdatedDevices": map[string]any{"type": "integer", "minimum": 0}, "dependencyCount": map[string]any{"type": "integer", "minimum": 0}, "dependentCount": map[string]any{"type": "integer", "minimum": 0}, "installation": installation, "asOf": dateTime,
		"versionSummary": ref("PackageRollupVersionSummaryV1"),
	})
	schemas["PackageRollupPageV1"] = closedOpenAPIObject([]string{"items", "truncated"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("PackageRollupV1")}, "truncated": map[string]any{"type": "boolean"},
	})
	schemas["PackageRollupDeviceV1"] = closedOpenAPIObject([]string{"deviceId", "deviceName", "installedVersions", "outdated", "currentVersion", "installation", "asOf"}, map[string]any{
		"deviceId": map[string]any{"type": "string", "format": "uuid"}, "deviceName": map[string]any{"type": "string"},
		"installedVersions": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "outdated": map[string]any{"type": "boolean"},
		"currentVersion": nullableString, "installation": installation, "asOf": dateTime,
	})
	schemas["PackageRollupDetailV1"] = closedOpenAPIObject([]string{"kind", "identity", "devices", "truncated"}, map[string]any{
		"kind": packageKind, "identity": map[string]any{"type": "string"}, "devices": map[string]any{"type": "array", "items": ref("PackageRollupDeviceV1")}, "truncated": map[string]any{"type": "boolean"},
	})
	query := func(name string, required bool, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": required, "schema": schema}
	}
	outdated := query("outdated", false, map[string]any{"type": "string", "enum": []string{"true"}})
	hideDependencies := query("hideDependencies", false, map[string]any{"type": "string", "enum": []string{"true"}})
	list := waveSixBrowserOperation("List the package-first current inventory projection", nil, ref("PackageRollupPageV1"), "200")
	list["parameters"] = []map[string]any{query("kind", true, packageKind), query("search", false, map[string]any{"type": "string"}), outdated, hideDependencies, query("includeVersionSummaries", false, map[string]any{"type": "string", "enum": []string{"true"}})}
	detail := waveSixBrowserOperation("Read current per-device versions for one package", nil, ref("PackageRollupDetailV1"), "200")
	detail["parameters"] = []map[string]any{query("kind", true, packageKind), query("identity", true, map[string]any{"type": "string"}), outdated}
	paths["/api/v1/inventory/homebrew/package-rollups"] = map[string]any{"get": list}
	paths["/api/v1/inventory/homebrew/package-rollups/detail"] = map[string]any{"get": detail}
	addBrowserSessionPaths(document, paths)
}

func addLicenseRollupOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	schemas["LicenseRollupV1"] = closedOpenAPIObject([]string{"license", "devices", "formulae"}, map[string]any{
		"license":  map[string]any{"type": []string{"string", "null"}},
		"devices":  map[string]any{"type": "integer", "minimum": 1},
		"formulae": map[string]any{"type": "integer", "minimum": 1},
	})
	schemas["LicenseRollupPageV1"] = closedOpenAPIObject([]string{"items"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("LicenseRollupV1")},
	})
	paths["/api/v1/inventory/homebrew/licence-rollups"] = map[string]any{
		"get": waveSixBrowserOperation("List current formula licence exposure", nil, ref("LicenseRollupPageV1"), "200"),
	}
	addBrowserSessionPaths(document, paths)
}

func addAdvisoryOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	count := map[string]any{"type": "integer", "minimum": 0}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	schemas["AdvisoryRefreshV1"] = closedOpenAPIObject([]string{"provider", "providerState", "inventoryAsOf", "providerAsOf", "completedAt"}, map[string]any{
		"provider": map[string]any{"const": "osv"}, "providerState": map[string]any{"type": "string", "enum": []string{"available", "unavailable", "disabled"}},
		"inventoryAsOf": dateTime, "providerAsOf": dateTime, "completedAt": dateTime,
	})
	schemas["AdvisoryCoverageV1"] = closedOpenAPIObject([]string{"seedCoverage", "assessedInstallations", "mappedInstallations", "unmappedInstallations", "catalogueVersion", "catalogueApprovedFormulae", "cataloguePendingFormulae", "catalogueAmbiguousFormulae", "catalogueRejectedFormulae", "catalogueStaleFormulae"}, map[string]any{
		"seedCoverage": map[string]any{"const": "partial"}, "assessedInstallations": count, "mappedInstallations": count, "unmappedInstallations": count,
		"catalogueVersion": map[string]any{"type": "string", "minLength": 1}, "catalogueApprovedFormulae": count, "cataloguePendingFormulae": count,
		"catalogueAmbiguousFormulae": count, "catalogueRejectedFormulae": count, "catalogueStaleFormulae": count,
	})
	schemas["AdvisoryAssessmentStatesV1"] = closedOpenAPIObject([]string{"unmapped", "providerUnavailable", "zeroFindings", "findings", "disabled"}, map[string]any{
		"unmapped": count, "providerUnavailable": count, "zeroFindings": count, "findings": count, "disabled": count,
	})
	schemas["AdvisoryFindingSummaryV1"] = closedOpenAPIObject([]string{"token", "installedVersion", "advisoryId", "severity", "fixedVersion", "source", "mappingConfidence", "affectedInstallations"}, map[string]any{
		"token": map[string]any{"type": "string"}, "installedVersion": map[string]any{"type": "string"}, "advisoryId": map[string]any{"type": "string"},
		"severity": map[string]any{"type": "string"}, "fixedVersion": map[string]any{"type": []string{"string", "null"}}, "source": map[string]any{"const": "osv.dev"},
		"mappingConfidence": map[string]any{"const": "curated"}, "affectedInstallations": map[string]any{"type": "integer", "minimum": 1},
	})
	nullableDateTime := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	schemas["AdvisoryAssessmentProviderHealthV1"] = closedOpenAPIObject([]string{"provider", "status", "lastAttemptAt", "lastSuccessAt", "advisoriesSeen", "consecutiveFailures", "versionsWaiting", "versionsStale", "remedyPath"}, map[string]any{
		"provider":      map[string]any{"type": "string", "enum": []string{"osv", "nvd", "epss", "kev"}},
		"status":        map[string]any{"type": "string", "enum": []string{"healthy", "failing", "stale", "disabled"}},
		"lastAttemptAt": nullableDateTime, "lastSuccessAt": nullableDateTime,
		"advisoriesSeen": count, "consecutiveFailures": count,
		"versionsWaiting": count, "versionsStale": count,
		"remedyPath": map[string]any{"const": advisory.ProviderRemedyPath},
	})
	stringOrNull := map[string]any{"type": []string{"string", "null"}}
	schemas["AdvisoryAppAssessmentV1"] = closedOpenAPIObject([]string{"enrolmentId", "identity", "platform", "state", "installedVersion", "advisoryId", "fixedVersion", "severity", "observedAt"}, map[string]any{
		"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "identity": map[string]any{"type": "string", "minLength": 1},
		"platform":         map[string]any{"type": "string", "enum": []string{"macos", "ios", "ipados"}},
		"state":            map[string]any{"type": "string", "enum": []string{"unmapped", "zero-findings", "findings", "disabled", "provider-unavailable"}},
		"installedVersion": stringOrNull, "advisoryId": stringOrNull, "fixedVersion": stringOrNull, "severity": stringOrNull,
		"observedAt": map[string]any{"type": "string", "format": "date-time"},
	})
	appPage := closedOpenAPIObject([]string{"items", "truncated"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("AdvisoryAppAssessmentV1")}, "truncated": map[string]any{"type": "boolean"},
	})
	appPage["description"] = "Installed app evidence from MDM inventory. Omitted without fleet read authority or before the first refresh."
	schemas["AdvisoryOverviewV1"] = closedOpenAPIObject([]string{"refresh", "coverage", "states", "findings", "truncated", "providers"}, map[string]any{
		"refresh": map[string]any{"anyOf": []map[string]any{ref("AdvisoryRefreshV1"), {"type": "null"}}}, "coverage": ref("AdvisoryCoverageV1"),
		"states": ref("AdvisoryAssessmentStatesV1"), "findings": map[string]any{"type": "array", "items": ref("AdvisoryFindingSummaryV1")}, "truncated": map[string]any{"type": "boolean"},
		"providers": map[string]any{"type": "array", "items": ref("AdvisoryAssessmentProviderHealthV1")}, "appAssessments": appPage,
	})
	paths["/api/v1/vulnerabilities"] = map[string]any{
		"get": waveSixBrowserOperation("Read the latest fleet advisory assessment", nil, ref("AdvisoryOverviewV1"), "200"),
	}
	schemas["AdvisoryPackageFindingV1"] = closedOpenAPIObject([]string{"kind", "identity", "advisoryId", "severity", "severityVaries", "fixedVersion", "source", "affectedDevices", "acceptedDevices", "packageAdvisories", "packageAffectedDevices", "assessmentIncomplete"}, map[string]any{
		"kind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}, "identity": map[string]any{"type": "string"}, "advisoryId": map[string]any{"type": "string"},
		"severity": map[string]any{"type": "string"}, "severityVaries": map[string]any{"type": "boolean"}, "fixedVersion": map[string]any{"type": []string{"string", "null"}}, "source": map[string]any{"const": "osv.dev"},
		"affectedDevices": map[string]any{"type": "integer", "minimum": 1}, "acceptedDevices": count, "packageAdvisories": map[string]any{"type": "integer", "minimum": 1}, "packageAffectedDevices": map[string]any{"type": "integer", "minimum": 1},
		"assessmentIncomplete": map[string]any{"type": "boolean", "description": "The provider gave no complete answer for some installed version of this package. More advisories or affected devices may exist."},
	})
	schemas["AdvisoryPackageFindingPageV1"] = closedOpenAPIObject([]string{"items", "truncated"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("AdvisoryPackageFindingV1")}, "truncated": map[string]any{"type": "boolean"},
	})
	paths["/api/v1/vulnerabilities/packages"] = map[string]any{
		"get": waveSixBrowserOperation("List current findings grouped for package-first console depth", nil, ref("AdvisoryPackageFindingPageV1"), "200"),
	}
	schemas["AdvisoryFindingTransitionV1"] = closedOpenAPIObject([]string{"kind", "identity", "advisoryId", "transition", "resolutionReason", "installedVersions", "occurredAt", "affectedDevices"}, map[string]any{
		"kind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}, "identity": map[string]any{"type": "string"}, "advisoryId": map[string]any{"type": "string"},
		"transition":        map[string]any{"type": "string", "enum": []string{"detected", "resolved"}},
		"resolutionReason":  map[string]any{"type": []string{"string", "null"}, "enum": []any{"uninstalled", "no_longer_reported", nil}},
		"installedVersions": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string"}},
		"occurredAt":        dateTime, "affectedDevices": map[string]any{"type": "integer", "minimum": 1},
	})
	schemas["AdvisoryFindingTransitionPageV1"] = closedOpenAPIObject([]string{"items", "truncated"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("AdvisoryFindingTransitionV1")}, "truncated": map[string]any{"type": "boolean"},
	})
	changes := waveSixBrowserOperation("List append-only finding transitions", nil, ref("AdvisoryFindingTransitionPageV1"), "200")
	changes["parameters"] = []map[string]any{
		{"name": "state", "in": "query", "required": true, "schema": map[string]any{"type": "string", "enum": []string{"detected", "resolved"}}},
		{"name": "q", "in": "query", "required": false, "schema": map[string]any{"type": "string", "maxLength": 200}},
	}
	paths["/api/v1/vulnerabilities/changes"] = map[string]any{"get": changes}
	schemas["AdvisoryOpenFindingTrendV1"] = advisoryFindingTrendSchema()
	paths["/api/v1/vulnerabilities/trend"] = map[string]any{"get": waveSixBrowserOperation("Read reported vulnerability findings and completeness over available provider refreshes", nil, ref("AdvisoryOpenFindingTrendV1"), "200")}
	addBrowserSessionPaths(document, paths)
}

func advisoryFindingTrendSchema() map[string]any {
	point := closedOpenAPIObject([]string{"occurredAt", "openFindings", "completeness"}, map[string]any{
		"occurredAt":   map[string]any{"type": "string", "format": "date-time"},
		"openFindings": map[string]any{"type": "integer", "minimum": 0, "description": "Distinct reported findings across agent packages and Mac MDM apps. A total only when completeness is complete."},
		"completeness": map[string]any{"type": "string", "enum": []string{"complete", "partial", "missing"}, "description": "Partial observations have some current inventory but an incomplete total. Missing observations have no sampled inventory or predate completeness sampling."},
	})
	return closedOpenAPIObject([]string{"items"}, map[string]any{"items": map[string]any{"type": "array", "items": point}})
}

func addAdvisoryRiskOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	text := map[string]any{"type": "string", "minLength": 1}
	id := map[string]any{"type": "string", "format": "uuid"}
	body := closedOpenAPIObject([]string{"advisoryId", "reason", "expiresAt"}, map[string]any{
		"advisoryId": map[string]any{"type": "string", "pattern": `^CVE-[0-9]{4}-[0-9]{4,}$`},
		"reason":     text, "expiresAt": map[string]any{"type": "string", "format": "date-time"},
		"packageKind":     map[string]any{"type": "string", "enum": []string{"formula", "cask"}},
		"packageIdentity": text, "groupId": id,
	})
	receipt := closedOpenAPIObject([]string{"id"}, map[string]any{"id": id})
	operation := waveSixBrowserOperation("Accept a retained CVE risk as Owner or Admin until expiresAt. Optional packageKind and packageIdentity must be supplied together; groupId limits coverage to current members. Both scopes can be combined. The change is audited and contacts no devices.", body, receipt, "201")
	operation["responses"].(map[string]any)["404"] = map[string]any{"description": "No retained finding matches the requested scope"}
	paths[advisoryRiskPath] = map[string]any{"post": operation}
	addBrowserSessionPaths(document, paths)
}

func addOwnerDashboardOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	count := map[string]any{"type": "integer", "minimum": 0}
	observedAt := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	schemas["DashboardCountV1"] = closedOpenAPIObject([]string{"count", "observedAt"}, map[string]any{"count": count, "observedAt": observedAt})
	schemas["DashboardPackageV1"] = closedOpenAPIObject([]string{"kind", "identity", "deviceCount"}, map[string]any{
		"kind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}}, "identity": map[string]any{"type": "string"}, "deviceCount": map[string]any{"type": "integer", "minimum": 1},
	})
	schemas["DashboardOutdatedPackagesV1"] = closedOpenAPIObject([]string{"count", "observedAt", "packages"}, map[string]any{
		"count": count, "observedAt": observedAt, "packages": map[string]any{"type": "array", "items": ref("DashboardPackageV1")},
	})
	schemas["DashboardManagementCountsV1"] = closedOpenAPIObject([]string{"agentOnly", "mdmOnly", "dualChannel"}, map[string]any{
		"agentOnly": count, "mdmOnly": count, "dualChannel": count,
	})
	schemas["DashboardLivenessV1"] = closedOpenAPIObject([]string{"current", "stale", "neverSeen", "retired", "observedAt"}, map[string]any{
		"current": count, "stale": count, "neverSeen": map[string]any{"type": []string{"integer", "null"}, "minimum": 0}, "retired": count, "observedAt": observedAt,
		"linuxOnly":           map[string]any{"type": "boolean", "description": "True for a non-empty active fleet of Linux agents with no active MDM enrolments."},
		"currentByManagement": ref("DashboardManagementCountsV1"), "staleByManagement": ref("DashboardManagementCountsV1"),
	})
	schemas["DashboardPolicyDeviceV1"] = closedOpenAPIObject([]string{"id", "name", "source", "homebrew", "mdm", "observedAt"}, map[string]any{
		"id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"},
		"source":   map[string]any{"enum": []string{"agent", "enrolment"}},
		"homebrew": map[string]any{"type": "boolean"}, "mdm": map[string]any{"type": "boolean"},
		"observedAt": map[string]any{"type": "string", "format": "date-time"},
	})
	schemas["DashboardPolicyDeviationV1"] = closedOpenAPIObject([]string{"count", "observedAt", "stalePosture", "unknownPosture"}, map[string]any{
		"count": count, "observedAt": observedAt, "byManagement": ref("DashboardManagementCountsV1"),
		"stalePosture": count, "unknownPosture": count,
		"devices": map[string]any{"type": "array", "items": ref("DashboardPolicyDeviceV1"), "description": "Bounded drill-down from the same snapshot and device set as count, newest failures first. Compare the list size with count for coverage."},
	})
	schemas["DashboardOperationsV1"] = closedOpenAPIObject([]string{"running", "queued", "recentlyFailed", "observedAt"}, map[string]any{
		"running": count, "queued": count, "recentlyFailed": count, "observedAt": observedAt,
		"completedFailures": closedOpenAPIObject([]string{"count", "observedAt"}, map[string]any{"count": count, "observedAt": map[string]any{"type": "string", "format": "date-time"}}),
		"latestFailure": closedOpenAPIObject([]string{"operationId", "observedAt"}, map[string]any{
			"operationId": map[string]any{"type": []string{"string", "null"}, "format": "uuid", "description": "Null when the latest failed targets belong to different operations."},
			"observedAt":  map[string]any{"type": "string", "format": "date-time", "description": "Latest failed target terminal observation in the last 24 hours."},
		}),
	})
	schemas["DashboardMDMPushExpiryV1"] = closedOpenAPIObject([]string{"expiresAt", "observedAt"}, map[string]any{
		"expiresAt": map[string]any{"type": "string", "format": "date-time"}, "observedAt": map[string]any{"type": "string", "format": "date-time"},
	})
	schemas["DashboardMDMDeclarationsV1"] = closedOpenAPIObject([]string{"invalid", "observedAt", "firstIdentifier"}, map[string]any{
		"invalid": count, "observedAt": map[string]any{"type": "string", "format": "date-time"}, "firstIdentifier": map[string]any{"type": []string{"string", "null"}, "maxLength": statusfacts.DeclarationEvidenceIdentifierChars},
		"firstName": map[string]any{"type": "string"},
		"firstInvalid": closedOpenAPIObject([]string{"enrolmentId", "observedAt", "focusKey"}, map[string]any{
			"enrolmentId": map[string]any{"type": "string", "format": "uuid"},
			"observedAt":  map[string]any{"type": "string", "format": "date-time", "pattern": "Z$", "description": "Time of this device-reported declaration observation, not the fleet aggregate time."},
			"focusKey":    declarationFocusKeySchema(),
		}),
	})
	addFleetHistoryOpenAPI(schemas)
	schemas["OwnerDashboardV1"] = closedOpenAPIObject([]string{"liveness"}, map[string]any{
		"outdatedPackages": ref("DashboardOutdatedPackagesV1"), "agentReleaseMismatch": ref("DashboardCountV1"), "liveness": ref("DashboardLivenessV1"),
		"policyDeviation": ref("DashboardPolicyDeviationV1"), "operations": ref("DashboardOperationsV1"), "mdmPushExpiry": ref("DashboardMDMPushExpiryV1"), "mdmDeclarations": ref("DashboardMDMDeclarationsV1"),
		"dailyHistory": map[string]any{"$ref": "#/components/schemas/FleetTrendHistoryV1", "description": "Daily UTC device liveness, plus open findings only with vulnerabilities.read. Omitted when history is unavailable."},
	})
	declaration := closedOpenAPIObject([]string{"enrolmentId", "device", "name", "class", "identifier", "observedAt"}, map[string]any{
		"focusKey":    declarationFocusKeySchema(),
		"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "device": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"},
		"class": map[string]any{"enum": []string{"configuration", "activation", "asset", "management"}}, "identifier": map[string]any{"type": "string", "maxLength": statusfacts.DeclarationEvidenceIdentifierChars}, "observedAt": map[string]any{"type": "string", "format": "date-time"},
	})
	schemas["InvalidDeclarationPageV1"] = closedOpenAPIObject([]string{"total", "items"}, map[string]any{"total": count, "items": map[string]any{"type": "array", "items": declaration}})
	dashboard := waveSixBrowserOperation("Read capability-gated fleet dashboard aggregates", nil, map[string]any{"oneOf": []map[string]any{ref("OwnerDashboardV1"), ref("InvalidDeclarationPageV1")}}, "200")
	dashboard["parameters"] = []map[string]any{{"name": "invalidDeclarations", "in": "query", "required": false, "description": "Return a page of invalid status items on active device enrolments, starting at this zero-based offset.", "schema": map[string]any{"type": "integer", "minimum": 0}}}
	paths["/api/v1/dashboard"] = map[string]any{"get": dashboard}
	addBrowserSessionPaths(document, paths)
}

func addFleetHistoryOpenAPI(schemas map[string]any) {
	date := map[string]any{"type": "string", "format": "date"}
	observation := closedOpenAPIObject([]string{"day", "metric", "dimension", "count", "observedAt"}, map[string]any{
		"day": date, "metric": map[string]any{"type": "string", "enum": []string{"posture", "liveness", "vulnerabilities"}},
		"dimension":     map[string]any{"type": "string"},
		"count":         map[string]any{"type": []string{"integer", "null"}, "minimum": 0, "description": "The total. Null means the answer could not establish a total; zero means the total was observed and there were none."},
		"observedAt":    map[string]any{"type": "string", "format": "date-time", "description": "Capture time in UTC, not the refresh completion time."},
		"completeness":  map[string]any{"type": "string", "enum": []string{"complete", "partial", "missing"}, "description": "Coverage for new open-finding observations. Omitted on legacy count-only rows and other metrics."},
		"reportedCount": map[string]any{"type": "integer", "minimum": 0, "description": "The number actually reported. Matches count when complete and may be zero even when the total is unknown. Omitted when no evidence was usable or coverage was not recorded."},
	})
	coverage := func(level, countType string, hasReported bool) map[string]any {
		rule := map[string]any{
			"required": []string{"completeness"},
			"properties": map[string]any{
				"completeness": map[string]any{"const": level},
				"metric":       map[string]any{"const": "vulnerabilities"}, "dimension": map[string]any{"const": "open"},
				"count": map[string]any{"type": countType},
			},
		}
		if hasReported {
			rule["required"] = []string{"completeness", "reportedCount"}
		} else {
			rule["not"] = map[string]any{"required": []string{"reportedCount"}}
		}
		return rule
	}
	observation["oneOf"] = []map[string]any{
		{
			"properties": map[string]any{"count": map[string]any{"type": "integer"}},
			"not": map[string]any{"anyOf": []map[string]any{
				{"required": []string{"completeness"}}, {"required": []string{"reportedCount"}},
			}},
		},
		coverage("complete", "integer", true), coverage("partial", "null", true), coverage("missing", "null", false),
	}
	schemas["FleetTrendObservationV1"] = observation
	schemas["FleetTrendHistoryV1"] = closedOpenAPIObject([]string{"asOf", "items"}, map[string]any{
		"asOf": date, "items": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/FleetTrendObservationV1"}},
	})
}

func catalogueCreatorOpenAPISchemas() (map[string]any, map[string]any, map[string]any) {
	uuid := map[string]any{"type": "string", "format": "uuid"}
	localUser := closedOpenAPIObject([]string{"kind", "uid", "auditSessionId"}, map[string]any{
		"kind": map[string]any{"const": "local-macos-user"},
		"uid": map[string]any{
			"type": "integer", "minimum": catalogueprotocol.CatalogueV1LocalUserUIDMinimum, "maximum": catalogueprotocol.CatalogueV1LocalUserUIDMaximum,
		},
		"auditSessionId": map[string]any{
			"type": "integer", "minimum": catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMinimum, "maximum": catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMaximum,
		},
	})
	consoleCreator := closedOpenAPIObject([]string{"kind", "userId"}, map[string]any{"kind": map[string]any{"const": "console-user"}, "userId": uuid})
	deviceCreator := closedOpenAPIObject([]string{"kind", "deviceId", "localUser"}, map[string]any{"kind": map[string]any{"const": "device-self-service"}, "deviceId": uuid, "localUser": localUser})
	return localUser, consoleCreator, deviceCreator
}

func addCatalogueOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	nullableString := map[string]any{"type": []string{"string", "null"}}
	uuid := map[string]any{"type": "string", "format": "uuid"}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	packageKind := map[string]any{"type": "string", "enum": []string{"formula", "cask"}}
	requestState := map[string]any{"type": "string", "enum": []string{"pending", "approved", "rejected", "withdrawn"}}
	_, consoleCreator, deviceCreator := catalogueCreatorOpenAPISchemas()
	schemas["CatalogueEntryV1"] = closedOpenAPIObject([]string{"identity", "kind", "displayName", "description", "homepage", "availableVersion", "required", "selfInstallable", "selfInstallUnavailableReason"}, map[string]any{
		"presentation": ref("CataloguePresentation"), "identity": map[string]any{"type": "string"}, "kind": packageKind, "displayName": map[string]any{"type": "string"},
		"description": nullableString, "homepage": nullableString, "availableVersion": nullableString,
		"required": map[string]any{"type": "boolean"}, "selfInstallable": map[string]any{"type": "boolean"}, "selfInstallUnavailableReason": nullableString,
	})
	schemas["CatalogueListV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("CatalogueEntryV1")}, "nextCursor": nullableString,
	})
	availabilityStatus := map[string]any{"type": "string", "enum": []string{"bottle", "no-bottle", "hard-refused", "unknown"}}
	availabilityValue := closedOpenAPIObject([]string{"source", "packageKind", "packageIdentity", "platform", "architecture", "status", "bottleTag"}, map[string]any{
		"source":        map[string]any{"type": "string", "enum": []string{"control-plane-baseline", "endpoint-confirmation"}},
		"snapshotId":    map[string]any{"type": []any{"string", "null"}, "format": "uuid"},
		"observationId": map[string]any{"type": []any{"string", "null"}, "format": "uuid"},
		"packageKind":   packageKind, "packageIdentity": map[string]any{"type": "string"},
		"platform":     map[string]any{"type": "string", "enum": []string{"macos", "linux"}},
		"architecture": map[string]any{"type": "string", "enum": []string{"arm64", "x86_64"}},
		"status":       availabilityStatus, "bottleTag": nullableString,
		"collectedAt":    map[string]any{"type": []any{"string", "null"}, "format": "date-time"},
		"acceptedAt":     map[string]any{"type": []any{"string", "null"}, "format": "date-time"},
		"generatedAt":    map[string]any{"type": []any{"string", "null"}, "format": "date-time"},
		"sourceAsOf":     map[string]any{"type": []any{"string", "null"}, "format": "date-time"},
		"freshnessState": nullableString,
	})
	schemas["CatalogueAvailabilityValueV1"] = availabilityValue
	schemas["CatalogueAvailabilityBaselineV1"] = closedOpenAPIObject([]string{"id", "generatorFormat", "generatedAt", "sourceAsOf", "payloadDigest", "freshnessState", "complete", "activatedAt", "embedded", "ageSeconds"}, map[string]any{
		"id": uuid, "generatorFormat": map[string]any{"type": "string"}, "generatedAt": dateTime, "sourceAsOf": dateTime,
		"payloadDigest": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}, "freshnessState": map[string]any{"type": "string", "enum": []string{"fresh", "stale", "partial", "expired", "invalid"}},
		"complete": map[string]any{"type": "boolean"}, "activatedAt": dateTime,
		"embedded":   map[string]any{"type": "boolean", "description": "True when the baseline was published from the registry built into this binary and has not been checked upstream."},
		"ageSeconds": map[string]any{"type": "integer", "minimum": 0, "description": "Age of sourceAsOf when the response was produced."},
	})
	schemas["CatalogueAvailabilityDisagreementV1"] = closedOpenAPIObject([]string{"id", "deviceId", "packageKind", "packageIdentity", "platform", "architecture", "endpointObservationId", "baselineSnapshotId", "endpoint", "baseline", "detectedAt"}, map[string]any{
		"id": uuid, "deviceId": uuid, "packageKind": packageKind, "packageIdentity": map[string]any{"type": "string"},
		"platform": map[string]any{"type": "string", "enum": []string{"macos", "linux"}}, "architecture": map[string]any{"type": "string", "enum": []string{"arm64", "x86_64"}},
		"endpointObservationId": uuid, "baselineSnapshotId": uuid, "endpoint": ref("CatalogueAvailabilityValueV1"), "baseline": ref("CatalogueAvailabilityValueV1"), "detectedAt": dateTime,
	})
	schemas["CatalogueAvailabilityPackageV1"] = closedOpenAPIObject([]string{"items"}, map[string]any{
		"items": map[string]any{"type": "array", "minItems": 4, "maxItems": 4, "items": ref("CatalogueAvailabilityValueV1")},
	})
	schemas["CatalogueAvailabilityDisagreementListV1"] = closedOpenAPIObject([]string{"items", "limit"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("CatalogueAvailabilityDisagreementV1")}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 500},
	})
	nullableActivatedRevision := map[string]any{"type": []string{"integer", "null"}, "minimum": 1}
	schemas["CatalogueRequestV1"] = closedOpenAPIObject([]string{"requestId", "kind", "identity", "creator", "justification", "state", "createdAt", "stateChangedAt", "stateChangedByUserId", "rejectionReason", "proposedPolicyRevisionId", "activatedPolicyRevision"}, map[string]any{
		"requestId": uuid, "kind": packageKind, "identity": map[string]any{"type": "string"}, "creator": map[string]any{"oneOf": []any{consoleCreator, deviceCreator}},
		"justification": map[string]any{"type": "string"}, "state": requestState, "createdAt": map[string]any{"type": "integer", "minimum": 0}, "stateChangedAt": map[string]any{"type": "integer", "minimum": 0},
		"stateChangedByUserId": nullableString, "rejectionReason": nullableString, "proposedPolicyRevisionId": nullableString, "activatedPolicyRevision": nullableActivatedRevision,
	})
	schemas["CatalogueRequestPolicyProposalV1"] = closedOpenAPIObject([]string{"proposalId", "requestId", "kind", "identity", "status", "baseRevision", "activatedPolicyRevision", "proposedAt", "payload"}, map[string]any{
		"proposalId": uuid, "requestId": uuid, "kind": packageKind, "identity": map[string]any{"type": "string"},
		"status":       map[string]any{"type": "string", "enum": []string{"awaiting-activation", "stale-base", "active", "superseded"}},
		"baseRevision": map[string]any{"type": "integer", "minimum": 1}, "proposedAt": map[string]any{"type": "integer", "minimum": 0},
		"activatedPolicyRevision": nullableActivatedRevision,
		"payload":                 map[string]any{"type": "object", "description": "The stored draft policy without administrator contact"},
	})
	schemas["CatalogueRequestLimitsV1"] = closedOpenAPIObject([]string{"justificationUtf8BytesMaximum", "rejectionReasonUtf8BytesMaximum"}, map[string]any{
		"justificationUtf8BytesMaximum": map[string]any{"type": "integer", "minimum": 1}, "rejectionReasonUtf8BytesMaximum": map[string]any{"type": "integer", "minimum": 1},
	})
	schemas["CatalogueRequestListV1"] = closedOpenAPIObject([]string{"items", "nextCursor", "limits"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("CatalogueRequestV1")}, "nextCursor": nullableString, "limits": ref("CatalogueRequestLimitsV1"),
	})
	schemas["CatalogueRequestCreateV1"] = closedOpenAPIObject([]string{"kind", "identity", "justification"}, map[string]any{"kind": packageKind, "identity": map[string]any{"type": "string"}, "justification": map[string]any{"type": "string"}})
	schemas["CatalogueRequestRejectV1"] = closedOpenAPIObject([]string{"rejectionReason"}, map[string]any{"rejectionReason": map[string]any{"type": "string"}})

	catalogueList := waveSixBrowserOperation("Read endpoint-neutral catalogue projection", nil, ref("CatalogueListV1"), "200")
	catalogueList["parameters"] = []map[string]any{
		{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		{"name": "kind", "in": "query", "required": false, "schema": packageKind},
		{"name": "required", "in": "query", "required": false, "schema": map[string]any{"type": "boolean"}},
		{"name": "selfInstallable", "in": "query", "required": false, "schema": map[string]any{"type": "boolean"}},
		{"name": "sort", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"displayName", "identity", "kind", "availableVersion"}}},
		{"name": "direction", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"asc", "desc"}}},
		{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
	}
	paths["/api/v1/catalogue"] = map[string]any{"get": catalogueList}
	schemas["CataloguePresentation"] = closedOpenAPIObject([]string{}, cataloguePresentationProperties())
	properties := cataloguePresentationProperties()
	properties["kind"] = packageKind
	properties["identity"] = map[string]any{"type": "string"}
	paths["/api/v1/catalogue/presentation"] = map[string]any{"post": waveSixBrowserOperation("Replace the self-service presentation for a formula or cask. Omitted fields clear saved values. Requires catalogue.requests.manage.", closedOpenAPIObject([]string{"kind", "identity"}, properties), ref("CataloguePresentation"), "200")}
	availabilityBaseline := waveSixBrowserOperation("Read the current control-plane catalogue availability baseline. No-bottle means no prebuilt binary for the exact platform and architecture; it does not prove the package cannot be installed.", nil, ref("CatalogueAvailabilityBaselineV1"), "200")
	availabilityBaseline["responses"].(map[string]any)["404"] = map[string]any{"description": "Baseline is not available"}
	paths["/api/v1/catalogue/availability/baseline"] = map[string]any{"get": availabilityBaseline}
	availabilityDisagreements := waveSixBrowserOperation("List current endpoint-versus-baseline catalogue availability disagreements. Hard-refused is reserved for a package-manager refusal, not bottle absence.", nil, ref("CatalogueAvailabilityDisagreementListV1"), "200")
	availabilityDisagreements["parameters"] = []map[string]any{{"name": "limit", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 500}}}
	paths["/api/v1/catalogue/availability/disagreements"] = map[string]any{"get": availabilityDisagreements}
	packageAvailability := waveSixBrowserOperation("Read the built-in availability of one formula or cask for macOS and Linux on each architecture. It does not depend on any device. No-bottle means no prebuilt binary; it does not prove the package cannot be installed.", nil, ref("CatalogueAvailabilityPackageV1"), "200")
	packageAvailability["parameters"] = []map[string]any{
		{"name": "kind", "in": "query", "required": true, "schema": packageKind},
		{"name": "identity", "in": "query", "required": true, "description": "The full name, such as homebrew/core/jq.", "schema": map[string]any{"type": "string"}},
	}
	paths["/api/v1/catalogue/availability/package"] = map[string]any{"get": packageAvailability}
	requestList := waveSixBrowserOperation("List catalogue requests", nil, ref("CatalogueRequestListV1"), "200")
	requestList["parameters"] = []map[string]any{
		{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		{"name": "state", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"pending", "approved", "approved-awaiting-activation", "rejected", "withdrawn"}}},
		{"name": "kind", "in": "query", "required": false, "schema": packageKind},
		{"name": "creatorKind", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"console-user", "device-self-service"}}},
		{"name": "sort", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"createdAt", "identity"}}},
		{"name": "direction", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"asc", "desc"}}},
		{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
	}
	requests := map[string]any{
		"get":  requestList,
		"post": waveSixBrowserOperation("Create catalogue request", ref("CatalogueRequestCreateV1"), ref("CatalogueRequestV1"), "201"),
	}
	paths["/api/v1/catalogue/requests"] = requests
	proposal := waveSixBrowserOperation("Read the exact approved catalogue request policy draft; requires catalogue.requests.read and policy.read", nil, ref("CatalogueRequestPolicyProposalV1"), "200")
	proposal["parameters"] = []map[string]any{{"name": "proposalId", "in": "path", "required": true, "schema": uuid}}
	proposal["responses"].(map[string]any)["404"] = map[string]any{"description": "Approved policy proposal not found"}
	paths["/api/v1/catalogue/requests/proposals/{proposalId}"] = map[string]any{"get": proposal}
	approveBody := closedOpenAPIObject([]string{}, map[string]any{
		"activateAgainstRevision": map[string]any{"type": "integer", "minimum": 1, "description": "Also activate the proposal if this is still the current fleet revision. Requires policy.activate in addition to catalogue.requests.manage."},
	})
	paths["/api/v1/catalogue/requests/{requestId}/approve"] = withUUIDPath(map[string]any{"post": waveSixBrowserOperation("Approve a catalogue request, optionally also activating the proposal", approveBody, ref("CatalogueRequestV1"), "200")}, "requestId")
	paths["/api/v1/catalogue/requests/{requestId}/rebase"] = withUUIDPath(map[string]any{"post": waveSixBrowserOperation("Rebase a stale approved catalogue request draft onto the current active policy baseline", closedOpenAPIObject([]string{}, map[string]any{}), ref("CatalogueRequestV1"), "200")}, "requestId")
	paths["/api/v1/catalogue/requests/{requestId}/reject"] = withUUIDPath(map[string]any{"post": waveSixBrowserOperation("Reject catalogue request", ref("CatalogueRequestRejectV1"), ref("CatalogueRequestV1"), "200")}, "requestId")
	paths["/api/v1/catalogue/requests/{requestId}/withdraw"] = withUUIDPath(map[string]any{"post": waveSixBrowserOperation("Withdraw caller catalogue request", closedOpenAPIObject([]string{}, map[string]any{}), nil, "204")}, "requestId")
	addBrowserSessionPaths(document, paths)
}

func addAgentCatalogueOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	packageKind := map[string]any{"type": "string", "enum": []string{"formula", "cask"}}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	localUser, _, _ := catalogueCreatorOpenAPISchemas()
	packageReference := closedOpenAPIObject([]string{"kind", "identity"}, map[string]any{"kind": packageKind, "identity": map[string]any{"type": "string"}})
	requestCreator := closedOpenAPIObject([]string{"kind", "deviceId", "localUser"}, map[string]any{
		"kind": map[string]any{"const": "device-self-service"}, "deviceId": map[string]any{"type": "string", "format": "uuid"}, "localUser": localUser,
	})
	schemas["CataloguePresentation"] = closedOpenAPIObject([]string{}, cataloguePresentationProperties())
	schemas["AgentCatalogueEntryV1"] = closedOpenAPIObject([]string{"identity", "kind", "displayName", "description", "homepage", "availableVersion", "required", "selfInstallable", "selfInstallUnavailableReason"}, map[string]any{
		"presentation": ref("CataloguePresentation"), "identity": map[string]any{"type": "string"}, "kind": packageKind, "displayName": map[string]any{"type": "string"},
		"description": nullableString, "homepage": nullableString, "availableVersion": nullableString, "required": map[string]any{"type": "boolean"},
		"selfInstallable": map[string]any{"type": "boolean"}, "selfInstallUnavailableReason": nullableString,
	})
	schemas["AgentCatalogueRequestV1"] = closedOpenAPIObject([]string{"requestId", "kind", "identity", "creator", "justification", "state", "createdAt", "stateChangedAt", "stateChangedByUserId", "rejectionReason", "proposedPolicyRevisionId"}, map[string]any{
		"requestId": map[string]any{"type": "string", "format": "uuid"}, "kind": packageKind, "identity": map[string]any{"type": "string"}, "creator": requestCreator,
		"justification": map[string]any{"type": "string"}, "state": map[string]any{"type": "string", "enum": []string{"pending", "approved", "rejected", "withdrawn"}},
		"createdAt": map[string]any{"type": "integer", "minimum": 0}, "stateChangedAt": map[string]any{"type": "integer", "minimum": 0},
		"stateChangedByUserId": nullableString, "rejectionReason": nullableString, "proposedPolicyRevisionId": nullableString,
	})
	schemas["AgentCatalogueQueryV1"] = closedOpenAPIObject([]string{"schemaVersion", "localUser"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "localUser": localUser, "includePresentation": map[string]any{"type": "boolean", "description": "Include optional presentation objects on eligible Homebrew titles."}})
	schemas["AgentCatalogueSelfInstallV1"] = closedOpenAPIObject([]string{"schemaVersion", "package", "localUser"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "package": packageReference, "localUser": localUser})
	schemas["AgentCatalogueRequestCreateV1"] = closedOpenAPIObject([]string{"schemaVersion", "package", "localUser", "justification"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "package": packageReference, "localUser": localUser, "justification": map[string]any{"type": "string"}})
	schemas["AgentCatalogueQueryResponseV1"] = closedOpenAPIObject([]string{"schemaVersion", "entries", "requests", "limits"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "entries": map[string]any{"type": "array", "items": ref("AgentCatalogueEntryV1")},
		"requests": map[string]any{"type": "array", "items": ref("AgentCatalogueRequestV1")},
		"limits":   closedOpenAPIObject([]string{"justificationUtf8BytesMaximum"}, map[string]any{"justificationUtf8BytesMaximum": map[string]any{"type": "integer", "minimum": 1}}),
	})
	schemas["AgentCatalogueSelfInstallAcceptedV1"] = closedOpenAPIObject([]string{"schemaVersion", "status", "operationId"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "status": map[string]any{"const": "accepted"}, "operationId": map[string]any{"type": "string", "format": "uuid"}})
	schemas["AgentCatalogueRequestCreatedV1"] = closedOpenAPIObject([]string{"schemaVersion", "request"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "request": ref("AgentCatalogueRequestV1")})
	paths["/agent/v1/catalogue/query"] = map[string]any{"post": waveSixAgentOperation("Read the endpoint catalogue and caller-scoped request outcomes", ref("AgentCatalogueQueryV1"), ref("AgentCatalogueQueryResponseV1"), "200")}
	paths["/agent/v1/catalogue/self-installs"] = map[string]any{"post": waveSixAgentOperation("Request a policy-authorised normal operation", ref("AgentCatalogueSelfInstallV1"), ref("AgentCatalogueSelfInstallAcceptedV1"), "201")}
	paths["/agent/v1/catalogue/requests"] = map[string]any{"post": waveSixAgentOperation("Create a caller-scoped catalogue request", ref("AgentCatalogueRequestCreateV1"), ref("AgentCatalogueRequestCreatedV1"), "201")}
}

func addWaveSixDepthOpenAPI(document map[string]any, enrollmentQueue, fleetDepth bool) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	page := func(item string) map[string]any {
		return closedOpenAPIObject([]string{"deviceId", "items", "nextCursor"}, map[string]any{"deviceId": map[string]any{"type": "string", "format": "uuid"}, "items": map[string]any{"type": "array", "items": ref(item)}, "nextCursor": nullableString})
	}
	if enrollmentQueue {
		id := map[string]any{"type": "string", "format": "uuid"}
		text := map[string]any{"type": "string"}
		schemas["EnrollmentClaimQueueItemV1"] = closedOpenAPIObject([]string{"claimId", "keyFingerprint", "proposedDeviceName", "proposedPlacement", "state", "refusalReason", "refusedAt", "createdAt", "expiresAt"}, map[string]any{
			"claimId": id, "keyFingerprint": text, "proposedDeviceName": text, "proposedPlacement": nullableString, "state": map[string]any{"enum": []string{"proof-verified", "blocked"}}, "createdAt": dateTime, "expiresAt": dateTime,
			"refusalReason": map[string]any{"enum": []any{"active-name-conflict", nil}}, "refusedAt": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		})
		schemas["EnrollmentReaderChoiceV1"] = closedOpenAPIObject([]string{"selection", "name", "serial", "enrolment", "generation", "profile", "apply"}, map[string]any{
			"selection": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}, "name": text, "serial": text, "enrolment": id, "generation": id, "profile": text, "apply": id,
		})
		schemas["EnrollmentReaderConfirmationV1"] = closedOpenAPIObject([]string{"claim", "name", "occurrence", "active"}, map[string]any{
			"claim": id, "name": text, "occurrence": id, "active": map[string]any{"type": "boolean"},
		})
		schemas["EnrollmentClaimQueuePageV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{
			"items": map[string]any{"type": "array", "items": ref("EnrollmentClaimQueueItemV1")}, "nextCursor": nullableString,
			"readerChoices":          map[string]any{"type": "array", "items": ref("EnrollmentReaderChoiceV1")},
			"readerConfirmations":    map[string]any{"type": "array", "items": ref("EnrollmentReaderConfirmationV1")},
			"nextChoiceCursor":       map[string]any{"type": "string", "minLength": 1, "description": "Present when more suggested Macs follow. Pass it alone as choiceCursor."},
			"nextConfirmationCursor": map[string]any{"type": "string", "minLength": 1, "description": "Present when more confirmed matches follow. Pass it alone as confirmationCursor."},
		})
		claimList := waveSixBrowserOperation("List proof-verified enrollment claims", nil, ref("EnrollmentClaimQueuePageV1"), "200")
		claimList["responses"].(map[string]any)["200"].(map[string]any)["headers"].(map[string]any)[agentEnrollmentModeHeader] = map[string]any{
			"description": "Mac agent setup mode on this deployment, when bound. Independent of existing claims in the queue.",
			"schema": map[string]any{"type": "string", "enum": []AgentEnrollmentMode{
				AgentEnrollmentInteractive, AgentEnrollmentPreauthorisationRequired, AgentEnrollmentPreauthorisationUnavailable,
			}},
		}
		claimList["parameters"] = []map[string]any{
			{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
			{"name": "state", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"proof-verified", "blocked"}}},
			{"name": "placement", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
			{"name": "sort", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"proposedDeviceName", "createdAt", "expiresAt"}}},
			{"name": "direction", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"asc", "desc"}}},
			{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
			{"name": "choiceCursor", "in": "query", "required": false, "description": "Read the next page of suggested Macs alone, with no other parameter. The response has no claims or confirmations.", "schema": map[string]any{"type": "string"}},
			{"name": "confirmationCursor", "in": "query", "required": false, "description": "Read the next page of confirmed Mac matches alone, with no other parameter. The response has no claims or suggestions.", "schema": map[string]any{"type": "string"}},
		}
		paths["/api/v1/device-enrollment/claims"] = map[string]any{"get": claimList}
	}
	if fleetDepth {
		packageKind := map[string]any{"type": "string", "enum": []string{"formula", "cask"}}
		changeKind := map[string]any{"type": "string", "enum": []string{"added", "removed", "changed"}}
		boolean := map[string]any{"type": "boolean"}
		uuid := map[string]any{"type": "string", "format": "uuid"}
		versions := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
		query := func(name string, schema map[string]any) map[string]any {
			return map[string]any{"name": name, "in": "query", "required": false, "schema": schema}
		}
		deviceID := map[string]any{"name": "deviceId", "in": "path", "required": true, "schema": uuid}
		search := query("search", map[string]any{"type": "string"})
		direction := query("direction", map[string]any{"type": "string", "enum": []string{"asc", "desc"}})
		cursor := query("cursor", map[string]any{"type": "string"})
		schemas["InventoryPackageChangeV1"] = closedOpenAPIObject([]string{"kind", "identity", "changeKind", "beforeInstalledVersions", "afterInstalledVersions", "beforeInstalledVersionCount", "afterInstalledVersionCount", "versionsComplete"}, map[string]any{
			"kind": packageKind, "identity": map[string]any{"type": "string"}, "changeKind": changeKind,
			"beforeInstalledVersions": versions, "afterInstalledVersions": versions,
			"beforeInstalledVersionCount": map[string]any{"type": "integer", "minimum": 0}, "afterInstalledVersionCount": map[string]any{"type": "integer", "minimum": 0}, "versionsComplete": map[string]any{"type": "boolean"},
		})
		schemas["InventoryHistoryItemV1"] = closedOpenAPIObject([]string{"observationId", "collectedAt", "acceptedAt", "lastSeenCollectedAt", "lastSeenAcceptedAt", "agentVersion", "homebrewVersion", "workbrewVersion", "projectionOutcome", "changesComplete"}, map[string]any{
			"observationId": map[string]any{"type": "string", "format": "uuid"}, "collectedAt": dateTime, "acceptedAt": dateTime,
			"lastSeenCollectedAt": dateTime, "lastSeenAcceptedAt": dateTime,
			"agentVersion": map[string]any{"type": "string"}, "homebrewVersion": map[string]any{"type": "string"}, "workbrewVersion": nullableString,
			"projectionOutcome": map[string]any{"type": "string", "enum": []string{"baseline", "advanced-changed"}},
			"changesComplete":   map[string]any{"type": "boolean"},
		})
		schemas["InventoryHistoryDiffV1"] = closedOpenAPIObject([]string{"deviceId", "fromObservationId", "toObservationId", "changesComplete", "changes", "nextCursor"}, map[string]any{
			"deviceId": map[string]any{"type": "string", "format": "uuid"}, "fromObservationId": map[string]any{"type": "string", "format": "uuid"}, "toObservationId": map[string]any{"type": "string", "format": "uuid"},
			"changesComplete": map[string]any{"type": "boolean"}, "changes": map[string]any{"type": "array", "items": ref("InventoryPackageChangeV1")}, "nextCursor": nullableString,
		})
		schemas["PackageCurrentDeviceV1"] = closedOpenAPIObject([]string{"deviceId", "deviceName", "firstObservedAt"}, map[string]any{
			"deviceId": map[string]any{"type": "string", "format": "uuid"}, "deviceName": map[string]any{"type": "string"}, "firstObservedAt": dateTime,
		})
		schemas["PackageCurrentDevicePageV1"] = closedOpenAPIObject([]string{"kind", "identity", "items", "nextCursor"}, map[string]any{
			"kind": packageKind, "identity": map[string]any{"type": "string"}, "items": map[string]any{"type": "array", "items": ref("PackageCurrentDeviceV1")}, "nextCursor": nullableString,
		})
		schemas["PackageHistoryEventV1"] = closedOpenAPIObject([]string{"deviceId", "deviceName", "observationId", "changeKind", "occurredAt", "beforeInstalledVersions", "afterInstalledVersions", "beforeInstalledVersionCount", "afterInstalledVersionCount", "versionsComplete"}, map[string]any{
			"deviceId": map[string]any{"type": "string", "format": "uuid"}, "deviceName": map[string]any{"type": "string"}, "observationId": map[string]any{"type": "string", "format": "uuid"},
			"changeKind": changeKind, "occurredAt": dateTime, "beforeInstalledVersions": versions, "afterInstalledVersions": versions,
			"beforeInstalledVersionCount": map[string]any{"type": "integer", "minimum": 0}, "afterInstalledVersionCount": map[string]any{"type": "integer", "minimum": 0}, "versionsComplete": map[string]any{"type": "boolean"},
		})
		schemas["PackageHistoryEventPageV1"] = closedOpenAPIObject([]string{"kind", "identity", "items", "nextCursor"}, map[string]any{
			"kind": packageKind, "identity": map[string]any{"type": "string"}, "items": map[string]any{"type": "array", "items": ref("PackageHistoryEventV1")}, "nextCursor": nullableString,
		})
		schemas["ComplianceHistoryItemV1"] = closedOpenAPIObject([]string{"executionId", "operation", "targetKind", "targetIdentity", "effectiveRevision", "outcome", "status", "acceptedAt"}, map[string]any{"executionId": map[string]any{"type": "string", "format": "uuid"}, "operation": map[string]any{"type": "string"}, "targetKind": map[string]any{"type": "string"}, "targetIdentity": map[string]any{"type": "string"}, "effectiveRevision": map[string]any{"type": "integer", "minimum": 1}, "outcome": map[string]any{"type": "string"}, "status": map[string]any{"type": "string"}, "acceptedAt": dateTime,
			"clearance": closedOpenAPIObject([]string{"actorUserId", "clearedAt", "reason"}, map[string]any{
				"actorUserId": map[string]any{"type": "string", "format": "uuid"}, "clearedAt": dateTime, "reason": map[string]any{"type": "string"},
			}),
		})
		schemas["DeviceTimelineItemV1"] = closedOpenAPIObject([]string{"kind", "occurredAt"}, map[string]any{"kind": map[string]any{"type": "string"}, "occurredAt": dateTime})
		schemas["InventoryHistoryPageV1"] = page("InventoryHistoryItemV1")
		schemas["ComplianceHistoryPageV1"] = page("ComplianceHistoryItemV1")
		schemas["DeviceTimelinePageV1"] = page("DeviceTimelineItemV1")
		inventoryHistory := waveSixBrowserOperation("Read Homebrew inventory history", nil, ref("InventoryHistoryPageV1"), "200")
		inventoryHistory["parameters"] = []map[string]any{
			deviceID, search,
			query("projectionOutcome", map[string]any{"type": "string", "enum": []string{"baseline", "advanced-changed"}}),
			query("changesComplete", boolean),
			query("sort", map[string]any{"type": "string", "enum": []string{"collectedAt", "acceptedAt", "lastSeenCollectedAt", "lastSeenAcceptedAt"}}), direction, cursor,
		}
		paths["/api/v1/devices/{deviceId}/inventory/homebrew/history"] = map[string]any{"get": inventoryHistory}
		diff := waveSixBrowserOperation("Compare two retained Homebrew inventory history points", nil, ref("InventoryHistoryDiffV1"), "200")
		diff["parameters"] = []map[string]any{
			deviceID,
			{"name": "fromObservationId", "in": "query", "required": true, "schema": uuid},
			{"name": "toObservationId", "in": "query", "required": true, "schema": uuid},
			search, query("kind", packageKind), query("changeKind", changeKind),
			query("sort", map[string]any{"type": "string", "enum": []string{"identity", "kind", "changeKind"}}), direction, cursor,
		}
		paths["/api/v1/devices/{deviceId}/inventory/homebrew/history/diff"] = map[string]any{"get": diff}
		packageParameters := []map[string]any{
			{"name": "kind", "in": "query", "required": true, "schema": packageKind},
			{"name": "identity", "in": "query", "required": true, "schema": map[string]any{"type": "string"}},
		}
		currentPackages := waveSixBrowserOperation("List devices currently carrying one package", nil, ref("PackageCurrentDevicePageV1"), "200")
		currentPackages["parameters"] = append(packageParameters, search, query("sort", map[string]any{"type": "string", "enum": []string{"deviceName", "firstObservedAt"}}), direction, cursor)
		packageHistory := waveSixBrowserOperation("List retained fleet changes for one package", nil, ref("PackageHistoryEventPageV1"), "200")
		packageHistory["parameters"] = append(packageParameters, search, query("changeKind", changeKind), query("sort", map[string]any{"type": "string", "enum": []string{"occurredAt", "deviceName", "changeKind"}}), direction, cursor)
		paths["/api/v1/inventory/homebrew/packages"] = map[string]any{"get": currentPackages}
		paths["/api/v1/inventory/homebrew/packages/history"] = map[string]any{"get": packageHistory}
		complianceHistory := waveSixBrowserOperation("Read Homebrew compliance history", nil, ref("ComplianceHistoryPageV1"), "200")
		complianceHistory["parameters"] = []map[string]any{
			deviceID, search,
			query("operation", map[string]any{"type": "string", "enum": []string{"install", "upgrade", "uninstall"}}),
			query("status", map[string]any{"type": "string", "enum": []string{"compliant", "non-compliant"}}),
			query("outcome", map[string]any{"type": "string", "enum": []string{"policy-unavailable-or-corrupt", "target-denied", "prediction-unavailable-or-ambiguous", "predicted-member-denied", "pre-state-changed", "executed-contained", "executed-with-admitted-divergence", "execution-failed-contained", "containment-breach", "containment-unknown"}}),
			query("sort", map[string]any{"type": "string", "enum": []string{"acceptedAt", "targetIdentity", "status"}}), direction, cursor,
		}
		paths["/api/v1/devices/{deviceId}/compliance/homebrew/history"] = map[string]any{"get": complianceHistory}
		timeline := waveSixBrowserOperation("Read device enrollment and check-in timeline", nil, ref("DeviceTimelinePageV1"), "200")
		timeline["parameters"] = []map[string]any{
			deviceID, search, query("kind", map[string]any{"type": "string", "enum": []string{"enrollment", "check-in"}}),
			query("sort", map[string]any{"type": "string", "enum": []string{"occurredAt"}}), direction, cursor,
		}
		paths["/api/v1/devices/{deviceId}/timeline"] = map[string]any{"get": timeline}
		strings := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
		schemas["PackageAdoptionItemV1"] = closedOpenAPIObject([]string{"kind", "identity", "state", "conflict", "minimumVersion", "observedVersions", "observedTaps", "installExecutionId", "effectiveRevision", "decidedAt", "confirmedAt", "stale"}, map[string]any{
			"kind": packageKind, "identity": map[string]any{"type": "string"},
			"state":            map[string]any{"type": "string", "enum": []string{"absent", "adopted", "platform-installed", "conflict"}},
			"conflict":         map[string]any{"type": []string{"string", "null"}, "enum": []any{"wrong-tap", "mixed-tap", "tap-unverifiable", "out-of-window", "version-unverifiable", nil}},
			"minimumVersion":   nullableString,
			"observedVersions": strings, "observedTaps": strings,
			"installExecutionId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
			"effectiveRevision":  map[string]any{"type": "integer", "minimum": 1}, "decidedAt": dateTime, "confirmedAt": dateTime, "stale": boolean,
		})
		schemas["PackageAdoptionPageV1"] = closedOpenAPIObject([]string{"deviceId", "items"}, map[string]any{
			"deviceId": map[string]any{"type": "string", "format": "uuid"}, "items": map[string]any{"type": "array", "items": ref("PackageAdoptionItemV1")},
		})
		adoption := waveSixBrowserOperation("Read required-package adoption and provenance", nil, ref("PackageAdoptionPageV1"), "200")
		adoption["parameters"] = []map[string]any{deviceID}
		paths["/api/v1/devices/{deviceId}/packages/adoption"] = map[string]any{"get": adoption}
	}
	addBrowserSessionPaths(document, paths)
}

func addReportOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	scheduleTypes := []string{"compliance-posture", "software-inventory", "policy-violations", "operation-outcomes", "endpoint-update-variants", "patch-compliance"}
	scheduleReportType := map[string]any{"type": "string", "enum": scheduleTypes}
	reportType := map[string]any{"type": "string", "enum": append(append([]string(nil), scheduleTypes...), "title-patch", "custom-attributes")}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	positive := map[string]any{"type": "integer", "minimum": 1}
	schemas["ReportLimitsV1"] = closedOpenAPIObject([]string{"maximumWindowSeconds", "defaultWindowSeconds", "maximumRowsPerReport", "maximumExportBytes", "scheduleCadenceMinimumSeconds", "defaultScheduleCadenceSeconds", "maximumRecipientsPerSchedule"}, map[string]any{
		"maximumWindowSeconds": positive, "defaultWindowSeconds": positive, "maximumRowsPerReport": positive, "maximumExportBytes": positive, "scheduleCadenceMinimumSeconds": positive, "defaultScheduleCadenceSeconds": positive, "maximumRecipientsPerSchedule": positive,
	})
	schemas["ReportMetadataV1"] = closedOpenAPIObject([]string{"types", "limits"}, map[string]any{"types": map[string]any{"type": "array", "items": reportType}, "limits": ref("ReportLimitsV1")})
	schemas["ReportWindowV1"] = closedOpenAPIObject([]string{"start", "end"}, map[string]any{"start": dateTime, "end": dateTime})
	schemas["ReportAvailabilityV1"] = closedOpenAPIObject([]string{"complete", "retentionHorizon", "notice"}, map[string]any{"complete": map[string]any{"type": "boolean"}, "retentionHorizon": map[string]any{"type": []string{"string", "null"}, "format": "date-time"}, "notice": map[string]any{"type": "string"}})
	addPostureReadSchemas(schemas)
	array := func(name string) map[string]any { return map[string]any{"type": "array", "items": ref(name)} }
	str := map[string]any{"type": "string"}
	schemas["ReportComplianceRuleV1"] = closedOpenAPIObject([]string{"ruleId", "state", "reason", "evidence", "sources"}, map[string]any{
		"ruleId": str, "state": str, "reason": str, "evidence": array("PostureEvidence"), "exceptionExpiresAt": dateTime,
		"sources": map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": 0}, "description": "Indexes into this device row's checkPolicies. Empty means the platform default requires the rule."},
	})
	schemas["ReportComplianceDeviceV1"] = closedOpenAPIObject([]string{"enrolmentId", "deviceId", "platform", "policyId", "policyVersion", "checkPolicies", "state", "reason", "rules"}, map[string]any{
		"enrolmentId": map[string]any{"type": "string", "description": "Empty for agent-only devices."}, "deviceId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		"platform": str, "policyId": str, "policyVersion": positive, "checkPolicies": array("PostureAppliedPolicy"), "state": str, "reason": str, "rules": array("ReportComplianceRuleV1"),
	})
	devicePosture := closedOpenAPIObject([]string{"complete", "devices"}, map[string]any{
		"complete": map[string]any{"type": "boolean"}, "devices": array("ReportComplianceDeviceV1"),
	})
	devicePosture["description"] = "Current device posture at generatedAt, not a historical reconstruction. Present only in on-demand compliance posture JSON for callers with both reports.read and fleet.read. Omitted from plain CSV and scheduled reports."
	schemas["ReportDevicePostureV1"] = devicePosture
	schemas["ReportDocumentV1"] = closedOpenAPIObject([]string{"type", "window", "generatedAt", "availability", "rows"}, map[string]any{
		"type": reportType, "window": ref("ReportWindowV1"), "generatedAt": dateTime, "availability": ref("ReportAvailabilityV1"), "rows": map[string]any{"type": "array", "items": map[string]any{"type": "object"}}, "devicePosture": ref("ReportDevicePostureV1"),
		"nextCursor": map[string]any{"type": "string", "minLength": 1, "description": "Present only when more rows follow. Repeat the request with the same type, start, end and titleId, and this value as cursor."},
	})
	schemas["ReportScheduleRecipientV1"] = closedOpenAPIObject([]string{"emailIdentityId", "delivery"}, map[string]any{"emailIdentityId": map[string]any{"type": "string", "format": "uuid"}, "delivery": map[string]any{"type": "string", "enum": []string{"available", "unavailable"}}})
	schemas["ReportSelectableRecipientV1"] = closedOpenAPIObject([]string{"emailIdentityId", "label"}, map[string]any{"emailIdentityId": map[string]any{"type": "string", "format": "uuid"}, "label": map[string]any{"type": "string"}})
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	recipientCursor := func(types any) map[string]any {
		return map[string]any{"type": types, "minLength": 1, "maxLength": limits.CursorUTF8Bytes}
	}
	schemas["ReportRecipientListV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{
		"items":      map[string]any{"type": "array", "maxItems": limits.PageItems, "items": ref("ReportSelectableRecipientV1")},
		"nextCursor": recipientCursor([]string{"string", "null"}),
	})
	nonnegative := map[string]any{"type": "integer", "minimum": 0}
	schemas["ReportScheduleDigestV1"] = closedOpenAPIObject([]string{"dueAt", "sent", "failed", "suppressed", "pending"}, map[string]any{"dueAt": dateTime, "sent": nonnegative, "failed": nonnegative, "suppressed": nonnegative, "pending": nonnegative})
	scheduleKind := map[string]any{"type": "string", "enum": []string{"interval", "daily", "weekly", "monthly"}, "default": "interval", "description": "interval repeats after cadenceSeconds. daily, weekly and monthly run at localTime in timeZone: a local time skipped by a clock change runs at the first valid instant after the gap, and a repeated local time runs once, at the first."}
	localTime := map[string]any{"type": "string", "pattern": "^([01][0-9]|2[0-3]):[0-5][0-9]$", "description": "Required for daily, weekly and monthly; absent for interval."}
	localWeekday := map[string]any{"type": "integer", "minimum": 0, "maximum": 6, "description": "0 is Sunday. Required for weekly; absent otherwise."}
	localMonthDay := map[string]any{"type": "integer", "minimum": 1, "maximum": 31, "description": "Required for monthly; absent otherwise. If this day is missing in a month, the schedule runs on that month's last day."}
	timeZone := map[string]any{"type": "string", "description": "IANA time zone name. Required for daily, weekly and monthly; absent for interval."}
	cadence := map[string]any{"type": "integer", "minimum": 1, "description": "Required for interval. daily, weekly and monthly omit it or send their nominal values of 86400, 604800 and 2592000 respectively."}
	attachCSV := map[string]any{"type": "boolean", "default": false, "description": "When true, each digest email attaches the generated report CSV files when they fit within the outbound email size limit. Recipients remain limited to verified console contacts."}
	schemas["ReportScheduleV1"] = closedOpenAPIObject([]string{"id", "types", "windowSeconds", "cadenceSeconds", "scheduleKind", "attachCsv", "recipients", "nextDueAt", "lastDigest", "createdAt", "updatedAt"}, map[string]any{
		"scheduleKind": scheduleKind, "localTime": localTime, "localWeekday": localWeekday, "localMonthDay": localMonthDay, "timeZone": timeZone,
		"id": map[string]any{"type": "string", "format": "uuid"}, "types": map[string]any{"type": "array", "items": scheduleReportType}, "windowSeconds": positive, "cadenceSeconds": positive, "attachCsv": map[string]any{"type": "boolean", "description": attachCSV["description"]},
		"recipients": map[string]any{"type": "array", "items": ref("ReportScheduleRecipientV1")}, "nextDueAt": dateTime, "lastDigest": map[string]any{"oneOf": []any{ref("ReportScheduleDigestV1"), map[string]any{"type": "null"}}}, "createdAt": dateTime, "updatedAt": dateTime,
	})
	schemas["ReportScheduleListV1"] = closedOpenAPIObject([]string{"available", "items", "nextCursor"}, map[string]any{
		"available": map[string]any{"type": "boolean"}, "reason": map[string]any{"type": "string"},
		"items": map[string]any{"type": "array", "items": ref("ReportScheduleV1")}, "nextCursor": map[string]any{"type": []string{"string", "null"}},
	})
	schemas["ReportScheduleNextRunV1"] = closedOpenAPIObject([]string{"nextDueAt"}, map[string]any{"nextDueAt": dateTime})
	schemas["ReportScheduleCreateV1"] = closedOpenAPIObject([]string{"types", "windowSeconds", "recipientEmailIdentityIds"}, map[string]any{
		"scheduleKind": scheduleKind, "localTime": localTime, "localWeekday": localWeekday, "localMonthDay": localMonthDay, "timeZone": timeZone, "attachCsv": attachCSV,
		"types": map[string]any{"type": "array", "items": scheduleReportType}, "windowSeconds": positive, "cadenceSeconds": cadence, "recipientEmailIdentityIds": map[string]any{"type": "array", "items": map[string]any{"type": "string", "format": "uuid"}},
	})
	update := closedOpenAPIObject([]string{"types", "windowSeconds", "recipientEmailIdentityIds", "expectedUpdatedAt"}, map[string]any{
		"scheduleKind": scheduleKind, "localTime": localTime, "localWeekday": localWeekday, "localMonthDay": localMonthDay, "timeZone": timeZone, "attachCsv": attachCSV,
		"types": map[string]any{"type": "array", "items": scheduleReportType}, "windowSeconds": positive, "cadenceSeconds": cadence, "recipientEmailIdentityIds": map[string]any{"type": "array", "items": map[string]any{"type": "string", "format": "uuid"}}, "expectedUpdatedAt": dateTime,
	})
	schemas["ReportScheduleUpdateV1"] = update
	paths["/api/v1/reports"] = map[string]any{"get": waveSixBrowserOperation("Read report metadata", nil, ref("ReportMetadataV1"), "200")}
	generate := waveSixBrowserOperation("Generate an on-demand report", nil, ref("ReportDocumentV1"), "200")
	generate["description"] = "The custom-attributes report requires both reports.read and custom-attributes.read. It shows a current snapshot of typed agent and script observations for active Macs, not a historical window or policy eligibility. Stale rows can retain the last value with an unknown source after a script failure. Failed and no-value rows have no value. Masking omits sensitive values by attribute name. The report cannot be scheduled.\n\nThe JSON answer has at most maximumRowsPerReport rows and about maximumExportBytes bytes. A longer report continues with nextCursor. Every page keeps the generatedAt time of the first one but reads the fleet again. It starts after the last row sent, also when that row is gone. A row whose own name or date changed between two pages can come twice or not at all. The CSV has every row, from one snapshot, with no limit."
	generate["responses"].(map[string]any)["403"] = map[string]any{"description": "Forbidden"}
	generate["parameters"] = []map[string]any{{"name": "titleId", "in": "query", "required": false, "schema": map[string]any{"type": "string", "format": "uuid"}, "description": "For title-patch only. A single, canonical catalogue item UUID limits the JSON or CSV to that title and its assigned Macs. On a Mac where App Auto-Patch holds the title, patcherProgress is publisher-changed when another team signed the installed app than the reviewed definition expects. patcherDetail then names both teams and says what to do, and otherwise is null. Without it, the report also lists each installed Homebrew formula and cask, and each managed iPhone and iPad app, with device, up-to-date and outdated counts."}, {"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string", "minLength": 1}, "description": "For JSON only. The nextCursor of the page before."},
		{"name": "type", "in": "path", "required": true, "schema": reportType},
		{"name": "start", "in": "query", "required": true, "schema": dateTime, "description": "Start of the reporting window, before end. See GET /api/v1/reports for the maximum window."},
		{"name": "end", "in": "query", "required": true, "schema": dateTime},
		{"name": "format", "in": "query", "schema": map[string]any{"type": "string", "enum": []string{"json", "csv"}, "default": "json"}},
	}
	success := generate["responses"].(map[string]any)["200"].(map[string]any)
	success["content"].(map[string]any)["text/csv"] = map[string]any{"schema": map[string]any{"type": "string"}}
	generate["responses"].(map[string]any)["404"] = map[string]any{"description": "Catalogue item not found"}
	paths["/api/v1/reports/{type}"] = map[string]any{"get": generate}
	listSchedules := waveSixBrowserOperation("List report schedules", nil, ref("ReportScheduleListV1"), "200")
	listSchedules["parameters"] = []map[string]any{
		{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
		{"name": "type", "in": "query", "required": false, "schema": scheduleReportType},
		{"name": "sort", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"createdAt"}}},
		{"name": "direction", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"ascending", "descending"}}},
		{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
	}
	listRecipients := waveSixBrowserOperation("List selectable report recipients, oldest contact first. A page can hold fewer than its bound: follow nextCursor until it is null.", nil, ref("ReportRecipientListV1"), "200")
	listRecipients["parameters"] = []map[string]any{{"name": "cursor", "in": "query", "required": false, "schema": recipientCursor("string"), "description": "The nextCursor of the page before. Any other value is 400."}}
	paths["/api/v1/report-recipients"] = map[string]any{"get": listRecipients}
	create := waveSixBrowserOperation("Create report schedule", ref("ReportScheduleCreateV1"), ref("ReportScheduleV1"), "200")
	create["parameters"] = browserSessionHeaders(true)
	paths["/api/v1/report-schedules"] = map[string]any{
		"get": listSchedules, "post": create,
	}
	nextRun := waveSixBrowserOperation("Preview the next run of a daily, weekly or monthly report schedule", nil, ref("ReportScheduleNextRunV1"), "200")
	nextRun["parameters"] = []map[string]any{
		{"name": "scheduleKind", "in": "query", "required": true, "schema": map[string]any{"type": "string", "enum": []string{"daily", "weekly", "monthly"}}},
		{"name": "localTime", "in": "query", "required": true, "schema": localTime},
		{"name": "localWeekday", "in": "query", "required": false, "schema": localWeekday},
		{"name": "localMonthDay", "in": "query", "required": false, "schema": localMonthDay},
		{"name": "timeZone", "in": "query", "required": true, "schema": timeZone},
	}
	paths["/api/v1/report-schedules/next-run"] = map[string]any{"get": nextRun}
	mutations := withUUIDPath(map[string]any{
		"put": waveSixBrowserOperation("Update report schedule", ref("ReportScheduleUpdateV1"), ref("ReportScheduleV1"), "200"), "delete": waveSixBrowserOperation("Delete report schedule", nil, nil, "204"),
	}, "scheduleId")
	addBrowserSessionPaths(document, map[string]any{"/api/v1/report-schedules/{scheduleId}": mutations})
}

func addDeviceGroupOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	schemas["DeviceGroupV1"] = deviceGroupOpenAPISchema()
	schemas["DeviceGroupRevisionV1"] = deviceGroupRevisionOpenAPISchema()
	schemas["DeviceGroupMutationV1"] = closedOpenAPIObject([]string{"name", "endpointIds"}, map[string]any{"name": map[string]any{"type": "string"}, "description": map[string]any{"type": "string"}, "endpointIds": map[string]any{"type": "array", "items": uuid}, "enrolmentIds": map[string]any{"type": "array", "items": uuid, "uniqueItems": true, "description": "MDM-only device enrolment IDs. Correlated devices use their endpoint ID instead."}})
	schemas["DeviceGroupRevisionMutationV1"] = closedOpenAPIObject([]string{"name", "endpointIds"}, map[string]any{"name": map[string]any{"type": "string"}, "description": map[string]any{"type": "string"}, "endpointIds": map[string]any{"type": "array", "items": uuid}, "enrolmentIds": map[string]any{"type": "array", "items": uuid, "uniqueItems": true, "description": "Replace the static group's MDM-only members. Empty removes all; omission preserves current MDM membership. Requires a positive expectedRevision and a static group."}, "expectedRevision": map[string]any{"type": "integer", "minimum": 0, "maximum": maximumDeviceGroupExpectedRevision, "description": "The revision this edit was built on. A different current revision is refused with 409 stale-group-revision. Absent or 0 revises unconditionally only when enrolmentIds is omitted."}})
	schemas["DeviceGroupResultV1"] = closedOpenAPIObject([]string{"result"}, map[string]any{"result": closedOpenAPIObject([]string{"group", "revision", "replayed"}, map[string]any{"group": ref("DeviceGroupV1"), "revision": ref("DeviceGroupRevisionV1"), "replayed": map[string]any{"type": "boolean"}})})
	schemas["DeviceGroupCurrentV1"] = deviceGroupCurrentOpenAPISchema(ref)
	schemas["DeviceGroupPageV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{"items": map[string]any{"type": "array", "items": ref("DeviceGroupV1")}, "nextCursor": nullableString})
	schemas["DeviceGroupRevisionEnvelopeV1"] = closedOpenAPIObject([]string{"revision"}, map[string]any{"revision": ref("DeviceGroupRevisionV1")})
	equalityPredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact": map[string]any{"type": "string", "enum": []string{"ring", "policy_revision", "policy_conformance", "custodian", "asset_tag", "department", "location", "hardware_model"}}, "op": map[string]any{"type": "string", "enum": []string{"equals", "not_equals", "one_of", "matches"}}, "value": map[string]any{"type": "string"},
	})
	choicePredicate := func(fact string, choices ...string) map[string]any {
		return closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
			"fact": map[string]any{"const": fact}, "op": map[string]any{"type": "string", "enum": []string{"equals", "not_equals"}}, "value": map[string]any{"type": "string", "enum": choices},
		})
	}
	osPredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact": map[string]any{"const": "os_version"}, "op": map[string]any{"type": "string", "enum": []string{"equals", "not_equals", "less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal"}}, "value": map[string]any{"type": "string", "description": "Ordered comparisons require a numeric dotted version."},
	})
	mdmBooleanPredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact": map[string]any{"type": "string", "enum": []string{"supervised", "ade_enrolled", "filevault_on"}}, "op": map[string]any{"type": "string", "enum": []string{"equals", "not_equals"}}, "value": map[string]any{"type": "string", "enum": []string{"true", "false"}},
	})
	appPredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact": map[string]any{"const": "installed_app"}, "op": map[string]any{"type": "string", "enum": []string{"present", "absent"}}, "value": map[string]any{"type": "string", "description": "App bundle identifier."},
	})
	agePredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact": map[string]any{"type": "string", "enum": []string{"last_seen_age", "enrolment_age"}}, "op": map[string]any{"type": "string", "enum": []string{"less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal"}}, "value": map[string]any{"type": "string", "pattern": "^[0-9]+$"},
	})
	packagePresencePredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact": map[string]any{"const": "installed_package"}, "op": map[string]any{"type": "string", "enum": []string{"present", "absent"}}, "value": map[string]any{"type": "string"},
	})
	packageVersionPredicate := closedOpenAPIObject([]string{"fact", "op", "value", "package"}, map[string]any{
		"fact": map[string]any{"const": "installed_package"}, "op": map[string]any{"type": "string", "enum": []string{"version_equals", "version_not_equals"}}, "value": map[string]any{"type": "string"}, "package": map[string]any{"type": "string"},
	})
	// Inventory-wide facts (#1570). Values are checked by the server against
	// the fact's own vocabulary; rule/options describes each one.
	inventoryPredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact":    map[string]any{"type": "string", "enum": []string{"device_name", "serial_number", "migration_wave", "agent_present", "storage_free_gb", "storage_capacity_gb", "posture_verdict", "posture_rule", "installed_cask", "open_vulnerability"}},
		"op":      map[string]any{"type": "string", "enum": []string{"equals", "not_equals", "contains", "not_contains", "starts_with", "ends_with", "one_of", "matches", "less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal", "present", "absent", "version_equals", "version_not_equals"}},
		"value":   map[string]any{"type": "string", "minLength": 1},
		"package": map[string]any{"type": "string", "description": "The posture rule for posture_rule, or the cask for a version comparison."},
	})
	customAttributePredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact":  map[string]any{"type": "string", "pattern": "^custom_attribute\\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"},
		"op":    map[string]any{"type": "string", "enum": []string{"equals", "not_equals", "contains", "not_contains", "one_of", "matches", "less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal", "present", "absent"}},
		"value": map[string]any{"type": "string", "description": "Empty for present and absent; otherwise compared as the definition's value type."},
	})
	statusPredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact":  map[string]any{"type": "string", "pattern": "^ddm\\."},
		"op":    map[string]any{"type": "string", "enum": []string{"equals", "not_equals", "contains_identifier", "lacks_identifier", "one_of", "matches", "age_less_than", "age_greater_than_or_equal"}},
		"value": map[string]any{"type": "string", "minLength": 1},
	})
	notesPredicate := closedOpenAPIObject([]string{"fact", "op", "value"}, map[string]any{
		"fact": map[string]any{"const": "notes"}, "op": map[string]any{"type": "string", "enum": []string{"contains", "not_contains", "one_of", "matches"}}, "value": map[string]any{"type": "string"},
	})
	schemas["DynamicGroupPredicateV1"] = map[string]any{
		"description": "Text one_of compares against one value per line, ignoring case. Text matches uses a case-sensitive RE2 expression unless the expression supplies flags. See rule/options for valid combinations.",
		"oneOf": []map[string]any{equalityPredicate, agePredicate, packagePresencePredicate, packageVersionPredicate, inventoryPredicate, customAttributePredicate, statusPredicate, notesPredicate,
			choicePredicate("liveness", "current", "stale", "never-seen"), choicePredicate("platform", "macos", "linux", "ios", "ipados"),
			choicePredicate("enrolment_type", "device", "user-enrollment-device"), osPredicate, mdmBooleanPredicate, appPredicate},
	}
	schemas["DynamicGroupRuleV1"] = map[string]any{"oneOf": []map[string]any{
		closedOpenAPIObject([]string{"predicate"}, map[string]any{"predicate": ref("DynamicGroupPredicateV1")}),
		closedOpenAPIObject([]string{"all"}, map[string]any{"all": map[string]any{"type": "array", "minItems": 1, "items": ref("DynamicGroupRuleV1")}}),
		closedOpenAPIObject([]string{"any"}, map[string]any{"any": map[string]any{"type": "array", "minItems": 1, "items": ref("DynamicGroupRuleV1")}}),
		closedOpenAPIObject([]string{"not"}, map[string]any{"not": ref("DynamicGroupRuleV1")}),
	}}
	schemas["DynamicGroupRuleEnvelopeV1"] = closedOpenAPIObject([]string{"rule"}, map[string]any{"rule": ref("DynamicGroupRuleV1")})
	schemas["DynamicGroupRuleSavedV1"] = closedOpenAPIObject([]string{"saved"}, map[string]any{"saved": map[string]any{"const": true}})
	schemas["DynamicGroupEvaluationV1"] = closedOpenAPIObject([]string{"revision", "changed"}, map[string]any{"revision": ref("DeviceGroupRevisionV1"), "changed": map[string]any{"type": "boolean"}})
	choices := map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"value", "label"}, map[string]any{"value": map[string]any{"type": "string"}, "label": map[string]any{"type": "string"}})}
	stringList := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	schemas["DynamicGroupPredicateOptionV1"] = closedOpenAPIObject([]string{"fact", "operators", "label", "category", "valueKind", "choices", "valuelessOperators", "parameter", "unit", "source"}, map[string]any{
		"fact": map[string]any{"type": "string"}, "operators": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string"}},
		"label": map[string]any{"type": "string"}, "category": map[string]any{"type": "string"},
		"valueKind": map[string]any{"type": "string", "enum": []string{"text", "choice", "boolean", "number", "version", "seconds", "package", "group", "identifier", "string", "integer", "date-time", "date", "decimal"}},
		"choices":   choices, "valuelessOperators": stringList,
		"parameter": map[string]any{"oneOf": []map[string]any{{"type": "null"}, closedOpenAPIObject([]string{"label", "operators", "choices"}, map[string]any{"label": map[string]any{"type": "string"}, "operators": stringList, "choices": choices})}},
		"unit":      map[string]any{"type": "string"}, "source": map[string]any{"type": "string"},
	})
	schemas["DynamicGroupPreviewV1"] = closedOpenAPIObject([]string{"preview"}, map[string]any{"preview": closedOpenAPIObject([]string{"endpointIds", "counts"}, map[string]any{
		"endpointIds": map[string]any{"type": "array", "items": uuid},
		"counts": closedOpenAPIObject([]string{"matching", "notMatching", "unknown"}, map[string]any{
			"matching": map[string]any{"type": "integer", "minimum": 0}, "notMatching": map[string]any{"type": "integer", "minimum": 0},
			"unknown": map[string]any{"type": "integer", "minimum": 0, "description": "Subjects whose facts could not decide the rule; never members."},
		}),
		"unknownReasons": closedOpenAPIObject([]string{"missingOrInvalid", "stale", "unsupported"}, map[string]any{
			"missingOrInvalid": map[string]any{"type": "integer", "minimum": 0},
			"stale":            map[string]any{"type": "integer", "minimum": 0},
			"unsupported":      map[string]any{"type": "integer", "minimum": 0, "description": "Counts of affected devices can overlap if a rule needs multiple facts."},
		}),
	})})
	schemas["DynamicGroupPredicateOptionsV1"] = closedOpenAPIObject([]string{"options"}, map[string]any{"options": map[string]any{"type": "array", "items": ref("DynamicGroupPredicateOptionV1")}})
	list := waveSixBrowserOperation("List revisioned static device groups", nil, ref("DeviceGroupPageV1"), "200")
	list["parameters"] = []map[string]any{{"name": "search", "in": "query", "schema": map[string]any{"type": "string"}}, {"name": "cursor", "in": "query", "schema": map[string]any{"type": "string"}}}
	groupID := map[string]any{"name": "groupId", "in": "path", "required": true, "schema": uuid}
	revisionNumber := map[string]any{"name": "revision", "in": "path", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1}}
	readCurrent := waveSixBrowserOperation("Read the current exact group revision", nil, ref("DeviceGroupCurrentV1"), "200")
	readCurrent["parameters"] = []map[string]any{groupID}
	readCurrentHeaders := readCurrent["responses"].(map[string]any)["200"].(map[string]any)["headers"].(map[string]any)
	readCurrentHeaders[endpointMembersIncompleteHeader] = map[string]any{
		"description": "Present only when the byte cap caused optional endpoint display data to be omitted or shortened. The revision and its membership IDs are still exact.",
		"schema":      map[string]any{"type": "string", "const": "true"},
	}
	readCurrentHeaders[directoryMembersIncompleteHeader] = map[string]any{
		"description": "Present only when the byte cap caused current directory evidence to be omitted or shortened. The revision and its membership IDs are still exact.",
		"schema":      map[string]any{"type": "string", "const": "true"},
	}
	key := map[string]any{
		"name": "Idempotency-Key", "in": "header", "required": true,
		"schema":      map[string]any{"type": "string", "pattern": "^[!-~]+$"},
		"description": "Send one non-empty visible ASCII value without spaces. Reuse it only for an exact retry.",
	}
	create := waveSixBrowserOperation("Create a revisioned static device group", ref("DeviceGroupMutationV1"), ref("DeviceGroupResultV1"), "201")
	create["parameters"] = []map[string]any{key}
	revise := waveSixBrowserOperation("Append an immutable group revision", ref("DeviceGroupRevisionMutationV1"), ref("DeviceGroupResultV1"), "200")
	revise["parameters"] = []map[string]any{groupID, key}
	readRevision := waveSixBrowserOperation("Read an exact immutable group revision", nil, ref("DeviceGroupRevisionEnvelopeV1"), "200")
	readRevision["parameters"] = []map[string]any{groupID, revisionNumber}
	paths["/api/v1/device-groups"] = map[string]any{"get": list, "post": create}
	deleteGroup := waveSixBrowserOperation("Delete an unused device group", nil, nil, "204")
	deleteGroup["parameters"] = []map[string]any{groupID, {
		"name": "If-Match", "in": "header", "required": false,
		"description": "Required for an agent credential, optional for a browser session. Send the currentRevision from the group read as one quoted positive decimal integer.",
		"schema":      map[string]any{"type": "string", "pattern": `^"[1-9][0-9]*"$`},
	}}
	deleteGroup["responses"].(map[string]any)["404"] = map[string]any{"description": "Group not found"}
	addCodeOwnedConflict(deleteGroup)
	deleteConflict := deleteGroup["responses"].(map[string]any)["409"].(map[string]any)
	deleteConflict["description"] = "Group in use (reason may be agent-rollout-enabled or agent-enrolment-history), retained references, code-owned resource, or stale-group-revision if the If-Match revision is no longer current."
	deleteConflictSchema := deleteConflict["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	deleteConflictSchema["oneOf"] = append(deleteConflictSchema["oneOf"].([]any), closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"reason": map[string]any{"type": "string", "enum": []string{"agent-rollout-enabled", "agent-enrolment-history"}},
		"error":  map[string]any{"const": "group-in-use"}, "cause": map[string]any{"type": "string"}, "retryable": map[string]any{"const": false}, "requestId": map[string]any{"type": "string"},
	}), closedOpenAPIObject([]string{"error", "cause", "retryable"}, map[string]any{
		"error": map[string]any{"const": "stale-group-revision"}, "cause": map[string]any{"type": "string"}, "retryable": map[string]any{"const": false},
	}))
	paths["/api/v1/device-groups/{groupId}"] = map[string]any{"get": readCurrent, "delete": deleteGroup}
	paths["/api/v1/device-groups/{groupId}/revisions"] = map[string]any{"post": revise}
	paths["/api/v1/device-groups/{groupId}/revisions/{revision}"] = map[string]any{"get": readRevision}
	paths[deviceGroupAppRemovalsPath] = map[string]any{"post": deviceGroupAppRemovalsOpenAPI(groupID, ref)}
	addDeviceGroupAgentRolloutOpenAPI(document)
	inspectRule := waveSixBrowserOperation("Inspect the saved bounded dynamic membership rule", nil, ref("DynamicGroupRuleEnvelopeV1"), "200")
	inspectRule["parameters"] = []map[string]any{groupID}
	setRule := waveSixBrowserOperation("Save a bounded dynamic membership rule", ref("DynamicGroupRuleV1"), ref("DynamicGroupRuleSavedV1"), "200")
	setRule["parameters"] = []map[string]any{groupID}
	setRule["responses"].(map[string]any)["409"] = map[string]any{"description": "Conflict. agent-rollout-target: the rule takes in a group an automatic agent rollout adds agents to, and a secret is delivered to this group or one that uses it"}
	evaluateRule := waveSixBrowserOperation("Evaluate a dynamic rule into an immutable membership revision", closedOpenAPIObject([]string{}, map[string]any{}), ref("DynamicGroupEvaluationV1"), "200")
	evaluateRule["parameters"] = []map[string]any{groupID}
	paths["/api/v1/device-groups/rule/options"] = map[string]any{"get": waveSixBrowserOperation("List the dynamic-rule predicates accepted by this control plane", nil, ref("DynamicGroupPredicateOptionsV1"), "200")}
	paths["/api/v1/device-groups/{groupId}/rule"] = map[string]any{"get": inspectRule, "post": setRule}
	paths["/api/v1/device-groups/{groupId}/rule/evaluate"] = map[string]any{"post": evaluateRule}
	paths["/api/v1/device-groups/rule/preview"] = map[string]any{"post": waveSixBrowserOperation("Preview a dynamic rule's matching, non-matching and unknown subjects without saving", ref("DynamicGroupRuleV1"), ref("DynamicGroupPreviewV1"), "200")}
	for _, op := range []map[string]any{paths["/api/v1/device-groups"].(map[string]any)["post"].(map[string]any), revise, setRule, evaluateRule} {
		addCodeOwnedConflict(op)
	}
	reviseConflict := revise["responses"].(map[string]any)["409"].(map[string]any)
	reviseConflict["description"] = "State conflict, stale-group-revision when expectedRevision is no longer current, or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision"
	reviseConflictSchema := reviseConflict["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	reviseConflictSchema["oneOf"] = append(reviseConflictSchema["oneOf"].([]any), closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"error": map[string]any{"const": "stale-group-revision"}, "cause": map[string]any{"type": "string"}, "retryable": map[string]any{"const": false}, "requestId": map[string]any{"type": "string"},
	}))
	addBrowserSessionPaths(document, paths)
}

func addDeviceMetadataOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuid := map[string]any{"type": "string", "format": "uuid"}
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	nullableDateTime := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	schemas["DeviceCustodianAssignmentV1"] = closedOpenAPIObject([]string{"id", "deviceId", "label", "effectiveFrom", "effectiveUntil", "assignedByUserId", "recordedAt"}, map[string]any{"id": uuid, "deviceId": uuid, "label": map[string]any{"type": "string"}, "effectiveFrom": dateTime, "effectiveUntil": nullableDateTime, "assignedByUserId": uuid, "recordedAt": dateTime})
	schemas["DeviceDirectoryAssignmentV1"] = closedOpenAPIObject([]string{"id", "deviceId", "kind", "provider", "subjectId", "userName", "displayName", "directoryUserId", "label", "source", "verified", "startedAt", "endedAt", "endReason"}, map[string]any{"id": uuid, "deviceId": uuid, "kind": map[string]any{"enum": []string{"user", "shared", "label"}}, "provider": nullableString, "subjectId": nullableString, "userName": nullableString, "displayName": nullableString, "directoryUserId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}, "label": nullableString, "source": map[string]any{"enum": []string{"enrolment", "manual", "import"}}, "verified": map[string]any{"type": "boolean"}, "startedAt": dateTime, "endedAt": nullableDateTime, "endReason": map[string]any{"type": []string{"string", "null"}, "enum": []any{"reassigned", "retired", "cleared", nil}}})
	schemas["DeviceDirectoryViewV1"] = closedOpenAPIObject([]string{"holder", "current", "history"}, map[string]any{"holder": map[string]any{"enum": []string{"user", "shared", "label", "unassigned"}}, "current": map[string]any{"oneOf": []any{ref("DeviceDirectoryAssignmentV1"), map[string]any{"type": "null"}}}, "history": map[string]any{"type": "array", "items": ref("DeviceDirectoryAssignmentV1")}})
	schemas["DeviceCustodianPageV1"] = closedOpenAPIObject([]string{"deviceId", "items", "nextCursor", "directory"}, map[string]any{"deviceId": uuid, "items": map[string]any{"type": "array", "items": ref("DeviceCustodianAssignmentV1")}, "nextCursor": nullableString, "readOnlyFields": deviceReadOnlyFieldsSchema("directory", "custodian", "notes"), "directory": ref("DeviceDirectoryViewV1")})
	schemas["DeviceNoteRevisionV1"] = closedOpenAPIObject([]string{"id", "revisionNumber", "action", "actedByUserId", "actedAt"}, map[string]any{"id": uuid, "revisionNumber": map[string]any{"type": "integer", "minimum": 1}, "action": map[string]any{"enum": []string{"create", "supersede", "redact"}}, "actedByUserId": uuid, "actedAt": dateTime})
	schemas["DeviceNoteV1"] = closedOpenAPIObject([]string{"id", "deviceId", "createdByUserId", "createdAt", "redacted", "redactedAt", "redactedByUserId", "body", "currentRevision"}, map[string]any{"id": uuid, "deviceId": uuid, "createdByUserId": uuid, "createdAt": dateTime, "redacted": map[string]any{"type": "boolean"}, "redactedAt": nullableDateTime, "redactedByUserId": nullableString, "body": nullableString, "currentRevision": ref("DeviceNoteRevisionV1")})
	schemas["DeviceNotePageV1"] = closedOpenAPIObject([]string{"deviceId", "items", "nextCursor"}, map[string]any{"deviceId": uuid, "items": map[string]any{"type": "array", "items": ref("DeviceNoteV1")}, "nextCursor": nullableString})
	schemas["DeviceMetadataMutationReceiptV1"] = closedOpenAPIObject([]string{"action", "deviceId", "subjectId", "recordedAt", "replayed"}, map[string]any{"action": map[string]any{"enum": []string{"custodian.assign", "note.create", "note.supersede", "note.redact", "directory.assign", "directory.clear"}}, "deviceId": uuid, "subjectId": uuid, "recordedAt": dateTime, "replayed": map[string]any{"type": "boolean"}})
	schemas["DeviceCustodianInputV1"] = closedOpenAPIObject([]string{"label"}, map[string]any{"label": map[string]any{"type": "string"}})
	schemas["DeviceNoteInputV1"] = closedOpenAPIObject([]string{"body"}, map[string]any{"body": map[string]any{"type": "string"}})
	schemas["DeviceNoteSearchV1"] = closedOpenAPIObject([]string{"search"}, map[string]any{"search": map[string]any{"type": "string"}, "cursor": map[string]any{"type": "string"}})
	custodians := waveSixBrowserOperation("List effective-dated custodian assignments", nil, ref("DeviceCustodianPageV1"), "200")
	deviceID := map[string]any{"name": "deviceId", "in": "path", "required": true, "schema": uuid}
	noteID := map[string]any{"name": "noteId", "in": "path", "required": true, "schema": uuid}
	cursor := map[string]any{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}}
	custodians["parameters"] = []map[string]any{deviceID, cursor}
	assignCustodian := waveSixBrowserOperation("Assign a non-authoritative device custodian label", ref("DeviceCustodianInputV1"), ref("DeviceMetadataMutationReceiptV1"), "200")
	assignCustodian["parameters"] = []map[string]any{deviceID}
	paths["/api/v1/devices/{deviceId}/custodians"] = map[string]any{"get": custodians, "post": assignCustodian}
	schemas["DeviceDirectoryAssignmentInputV1"] = closedOpenAPIObject([]string{"action"}, map[string]any{"action": map[string]any{"enum": []string{"assign", "shared", "clear"}}, "userName": map[string]any{"type": "string"}})
	setDirectory := waveSixBrowserOperation("Assign a device to a directory user matched to exactly one active SCIM identity, mark it shared, or clear it. A routine owner write: no step-up. 422 means the user matched no identity or several; nothing is recorded", ref("DeviceDirectoryAssignmentInputV1"), ref("DeviceMetadataMutationReceiptV1"), "200")
	setDirectory["parameters"] = []map[string]any{deviceID}
	setDirectory["responses"].(map[string]any)["422"] = map[string]any{"description": "Directory user unresolved"}
	paths["/api/v1/devices/{deviceId}/directory"] = map[string]any{"post": setDirectory}
	notes := waveSixBrowserOperation("List console-only operator notes", nil, ref("DeviceNotePageV1"), "200")
	notes["parameters"] = []map[string]any{deviceID, cursor}
	createNote := waveSixBrowserOperation("Create a console-only operator note", ref("DeviceNoteInputV1"), ref("DeviceMetadataMutationReceiptV1"), "200")
	createNote["parameters"] = []map[string]any{deviceID}
	searchNotes := waveSixBrowserOperation("Search note bodies without placing private text in a URL", ref("DeviceNoteSearchV1"), ref("DeviceNotePageV1"), "200")
	searchNotes["parameters"] = []map[string]any{deviceID}
	supersedeNote := waveSixBrowserOperation("Supersede an operator note body", ref("DeviceNoteInputV1"), ref("DeviceMetadataMutationReceiptV1"), "200")
	supersedeNote["parameters"] = []map[string]any{deviceID, noteID}
	redactNote := waveSixBrowserOperation("Redact every presentation copy of an operator note body", nil, ref("DeviceMetadataMutationReceiptV1"), "200")
	redactNote["parameters"] = []map[string]any{deviceID, noteID}
	paths["/api/v1/devices/{deviceId}/notes"] = map[string]any{"get": notes, "post": createNote}
	paths["/api/v1/devices/{deviceId}/notes/search"] = map[string]any{"post": searchNotes}
	paths["/api/v1/devices/{deviceId}/notes/{noteId}/supersede"] = map[string]any{"post": supersedeNote}
	paths["/api/v1/devices/{deviceId}/notes/{noteId}/redact"] = map[string]any{"post": redactNote}
	addDirectoryUserOpenAPI(document)
	addNativeMetadataOpenAPI(document)
	addBrowserSessionPaths(document, paths)
}

func waveSixBrowserOperation(description string, requestSchema, responseSchema map[string]any, success string) map[string]any {
	operation := map[string]any{
		"description": description, "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"responses": map[string]any{success: map[string]any{"description": "Success", "headers": noStoreOpenAPIHeader()}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Unavailable"}},
	}
	if requestSchema != nil {
		operation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": requestSchema}}}
	}
	if responseSchema != nil {
		response := operation["responses"].(map[string]any)[success].(map[string]any)
		response["content"] = map[string]any{"application/json": map[string]any{"schema": responseSchema}}
	}
	return operation
}

func waveSixAgentOperation(description string, requestSchema, responseSchema map[string]any, success string) map[string]any {
	operation := map[string]any{
		"description": description, "security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": requestSchema}}},
		"responses": map[string]any{
			success: map[string]any{"description": "Success", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": responseSchema}}},
			"400":   map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Conflict"}, "503": map[string]any{"description": "Unavailable"},
		},
	}
	return operation
}
